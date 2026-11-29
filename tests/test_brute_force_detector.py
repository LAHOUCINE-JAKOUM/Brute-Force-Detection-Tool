import json
import tempfile
import unittest
from pathlib import Path

from brute_force_detector import (
    DEFAULT_LOG_PATH,
    analyze_logs,
    main,
    write_report,
)


class BruteForceDetectorTests(unittest.TestCase):
    def write_log(self, directory, content):
        path = Path(directory) / "events.log"
        path.write_text(content, encoding="utf-8")
        return path

    def test_bundled_sample_reports_expected_severity_bands(self):
        self.assertEqual(
            analyze_logs(DEFAULT_LOG_PATH),
            {
                "198.51.100.27": {
                    "failed_attempts": 10,
                    "severity": "High",
                },
                "203.0.113.55": {
                    "failed_attempts": 5,
                    "severity": "Medium",
                },
            },
        )

    def test_only_failed_logins_with_valid_ipv4_are_counted(self):
        content = (
            "Failed login from 203.0.113.10\n" * 5
            + "Successful login from 203.0.113.10\n" * 20
            + "Failed login from 192.168.1.999\n" * 5
        )
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_log(directory, content)
            self.assertEqual(
                analyze_logs(path),
                {
                    "203.0.113.10": {
                        "failed_attempts": 5,
                        "severity": "Medium",
                    }
                },
            )

    def test_threshold_must_be_positive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_log(directory, "")
            with self.assertRaises(ValueError):
                analyze_logs(path, threshold=0)

    def test_report_writer_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            write_report({"new": 1}, path)
            original = path.read_text(encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_report({"replacement": 2}, path)
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            self.assertEqual(json.loads(original), {"new": 1})

    def test_cli_requires_explicit_output_path_and_writes_temp_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            with self.assertRaises(SystemExit) as result:
                main(["--input", str(DEFAULT_LOG_PATH)])
            self.assertEqual(result.exception.code, 2)
            self.assertEqual(
                main(["--input", str(DEFAULT_LOG_PATH), "--output", str(output)]),
                0,
            )
            self.assertTrue(output.is_file())
            self.assertEqual(
                json.loads(output.read_text(encoding="utf-8"))["198.51.100.27"][
                    "severity"
                ],
                "High",
            )


if __name__ == "__main__":
    unittest.main()
