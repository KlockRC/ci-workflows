import json
import shutil
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ci.security.coverage import CoverageError, build_import_plan, extract_artifact_zip
from ci.security.gate import evaluate


SHA = "a" * 40
STALE_SHA = "b" * 40
REPOSITORY = "KlockRC/diva-homelab"
RUN_ID = "123456"


class CoverageImportTests(unittest.TestCase):
    def _artifact(self, reports, files, *, source_sha=SHA, java_binaries=None):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        manifest = {"version": 1, "source_sha": source_sha, "reports": reports}
        if java_binaries is not None:
            manifest["java_binaries"] = java_binaries
        for relative, contents in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents, encoding="utf-8")
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return root

    def _plan(self, artifact_dir, *, artifact_repository=REPOSITORY, artifact_run_id=RUN_ID):
        return build_import_plan(
            artifact_dir,
            expected_repository=REPOSITORY,
            expected_run_id=RUN_ID,
            expected_sha=SHA,
            artifact_repository=artifact_repository,
            artifact_run_id=artifact_run_id,
        )

    def test_python_cobertura_uses_python_property(self):
        root = self._artifact(
            [{"language": "python", "path": "python/coverage.xml"}],
            {"python/coverage.xml": '<coverage line-rate="1" />'},
        )

        properties = self._plan(root).sonar_properties()

        self.assertEqual(properties["sonar.python.coverage.reportPaths"], str((root / "python/coverage.xml").resolve()))

    def test_java_jacoco_and_binaries_use_java_properties(self):
        root = self._artifact(
            [{"language": "java", "path": "java/jacoco.xml"}],
            {"java/jacoco.xml": '<report name="fixture" />'},
            java_binaries=["java/classes"],
        )
        (root / "java/classes").mkdir(parents=True)

        properties = self._plan(root).sonar_properties()

        self.assertEqual(properties["sonar.coverage.jacoco.xmlReportPaths"], str((root / "java/jacoco.xml").resolve()))
        self.assertEqual(properties["sonar.java.binaries"], str((root / "java/classes").resolve()))

    def test_go_profile_uses_go_property(self):
        root = self._artifact(
            [{"language": "go", "path": "go/coverage.out"}],
            {"go/coverage.out": "mode: set\nmodule/main.go:1.1,2.4 1 1\n"},
        )

        properties = self._plan(root).sonar_properties()

        self.assertEqual(properties["sonar.go.coverage.reportPaths"], str((root / "go/coverage.out").resolve()))

    def test_scala_scoverage_uses_scala_property(self):
        root = self._artifact(
            [{"language": "scala", "path": "scala/scoverage.xml"}],
            {"scala/scoverage.xml": "<scoverage><packages /></scoverage>"},
        )

        properties = self._plan(root).sonar_properties()

        self.assertEqual(properties["sonar.scala.coverage.reportPaths"], str((root / "scala/scoverage.xml").resolve()))

    def test_javascript_and_typescript_lcov_use_javascript_property(self):
        content = "TN:\nSF:src/index.ts\nDA:1,1\nend_of_record\n"
        root = self._artifact(
            [
                {"language": "javascript", "path": "web/lcov.info"},
                {"language": "typescript", "path": "web/lcov.info"},
            ],
            {"web/lcov.info": content},
        )

        plan = self._plan(root)

        self.assertEqual(
            plan.sonar_properties()["sonar.javascript.lcov.reportPaths"],
            str((root / "web/lcov.info").resolve()),
        )
        self.assertEqual(len(plan.properties["sonar.javascript.lcov.reportPaths"]), 1)

    def test_coverage_artifact_matches_current_run_and_source_sha(self):
        root = self._artifact(
            [{"language": "python", "path": "coverage.xml"}],
            {"coverage.xml": "<coverage />"},
        )

        current = self._plan(root)
        wrong_run = self._plan(root, artifact_run_id="654321")
        stale = self._artifact(
            [{"language": "python", "path": "coverage.xml"}],
            {"coverage.xml": "<coverage />"},
            source_sha=STALE_SHA,
        )
        wrong_sha = self._plan(stale)

        self.assertIn("sonar.python.coverage.reportPaths", current.properties)
        self.assertEqual(wrong_run.properties, {})
        self.assertIn("artifact_run_mismatch", wrong_run.warnings)
        wrong_repository = self._plan(root, artifact_repository="someone/else")
        self.assertEqual(wrong_repository.properties, {})
        self.assertIn("artifact_repository_mismatch", wrong_repository.warnings)
        self.assertEqual(wrong_sha.properties, {})
        self.assertIn("coverage_source_sha_mismatch", wrong_sha.warnings)

    def test_multiple_languages_map_to_properties_and_dedupe_lcov(self):
        root = self._artifact(
            [
                {"language": "python", "path": "python/coverage.xml"},
                {"language": "java", "path": "java/jacoco.xml"},
                {"language": "javascript", "path": "web/lcov.info"},
                {"language": "typescript", "path": "web/lcov.info"},
            ],
            {
                "python/coverage.xml": "<coverage />",
                "java/jacoco.xml": "<report />",
                "web/lcov.info": "SF:src/index.ts\nDA:1,1\nend_of_record\n",
            },
        )

        plan = self._plan(root)

        self.assertEqual(
            set(plan.properties),
            {
                "sonar.python.coverage.reportPaths",
                "sonar.coverage.jacoco.xmlReportPaths",
                "sonar.javascript.lcov.reportPaths",
            },
        )
        self.assertEqual(len(plan.properties["sonar.javascript.lcov.reportPaths"]), 1)
        self.assertEqual(plan.warnings, ())

    def test_missing_or_invalid_coverage_warns_without_blocking(self):
        missing = self._plan(None, artifact_repository=None, artifact_run_id=None)
        invalid = self._plan(Path(tempfile.gettempdir()) / "missing-coverage-fixture")
        gate = evaluate([], SHA, expected_tools=())

        self.assertEqual(missing.properties, {})
        self.assertIn("coverage_artifact_missing", missing.warnings)
        self.assertEqual(invalid.properties, {})
        self.assertIn("coverage_manifest_invalid", invalid.warnings)
        self.assertEqual(gate.status, "passed")

    def test_unsupported_language_and_external_path_are_rejected(self):
        root = self._artifact(
            [
                {"language": "rust", "path": "report.txt"},
                {"language": "python", "path": "../outside.xml"},
            ],
            {"report.txt": "ignored", "coverage.xml": "<coverage />"},
        )

        plan = self._plan(root)

        self.assertEqual(plan.properties, {})
        self.assertIn("report_1_unsupported_language", plan.warnings)
        self.assertIn("report_2_invalid_or_unsafe", plan.warnings)

    def test_xml_entities_and_lcov_source_traversal_are_rejected(self):
        xml = self._artifact(
            [{"language": "python", "path": "coverage.xml"}],
            {"coverage.xml": '<!DOCTYPE coverage [<!ENTITY x SYSTEM "file:///etc/passwd">]><coverage />'},
        )
        lcov = self._artifact(
            [{"language": "typescript", "path": "lcov.info"}],
            {"lcov.info": "SF:../outside.ts\nDA:1,1\nend_of_record\n"},
        )

        self.assertIn("report_1_invalid_or_unsafe", self._plan(xml).warnings)
        self.assertIn("report_1_invalid_or_unsafe", self._plan(lcov).warnings)

    def test_zip_extraction_rejects_traversal_and_symlink_members(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            traversal = root / "traversal.zip"
            with zipfile.ZipFile(traversal, "w") as archive:
                archive.writestr("../outside.txt", "data")
            destination = root / "unpacked-traversal"
            destination.mkdir()
            with self.assertRaises(CoverageError) as caught:
                extract_artifact_zip(traversal, destination)
            self.assertEqual(caught.exception.code, "artifact_path_unsafe")

            symlink_archive = root / "symlink.zip"
            info = zipfile.ZipInfo("coverage-link.xml")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(symlink_archive, "w") as archive:
                archive.writestr(info, "outside.xml")
            symlink_destination = root / "unpacked-symlink"
            symlink_destination.mkdir()
            with self.assertRaises(CoverageError) as caught:
                extract_artifact_zip(symlink_archive, symlink_destination)
            self.assertEqual(caught.exception.code, "artifact_link_rejected")

    def test_zip_extraction_enforces_entry_and_uncompressed_size_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            many = root / "many.zip"
            with zipfile.ZipFile(many, "w") as archive:
                archive.writestr("one.txt", "1")
                archive.writestr("two.txt", "2")
            destination = root / "unpacked-many"
            destination.mkdir()
            with patch("ci.security.coverage.MAX_ARCHIVE_ENTRIES", 1):
                with self.assertRaises(CoverageError) as caught:
                    extract_artifact_zip(many, destination)
            self.assertEqual(caught.exception.code, "artifact_entry_limit")

            sized = root / "sized.zip"
            with zipfile.ZipFile(sized, "w") as archive:
                archive.writestr("coverage.xml", "0123456789")
            size_destination = root / "unpacked-sized"
            size_destination.mkdir()
            with patch("ci.security.coverage.MAX_REPORT_BYTES", 5):
                with self.assertRaises(CoverageError) as caught:
                    extract_artifact_zip(sized, size_destination)
            self.assertEqual(caught.exception.code, "artifact_size_limit")

    def test_zip_extraction_imports_validated_report_as_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive_path = root / "coverage.zip"
            manifest = {
                "version": 1,
                "source_sha": SHA,
                "reports": [{"language": "python", "path": "python/coverage.xml"}],
            }
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("manifest.json", json.dumps(manifest))
                archive.writestr("python/coverage.xml", "<coverage />")
            destination = root / "extracted"
            destination.mkdir()

            extracted = extract_artifact_zip(archive_path, destination)
            plan = self._plan(extracted)

            self.assertEqual(
                plan.sonar_properties()["sonar.python.coverage.reportPaths"],
                str((extracted / "python/coverage.xml").resolve()),
            )

    def test_utf16_xml_entity_declaration_is_rejected(self):
        root = self._artifact(
            [{"language": "python", "path": "coverage.xml"}],
            {"coverage.xml": ""},
        )
        (root / "coverage.xml").write_bytes(
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE coverage [<!ENTITY x "expanded">]><coverage>&x;</coverage>'.encode("utf-16")
        )

        plan = self._plan(root)

        self.assertIn("report_1_invalid_or_unsafe", plan.warnings)


if __name__ == "__main__":
    unittest.main()
