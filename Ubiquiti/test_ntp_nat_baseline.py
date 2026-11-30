"""Local tests of bounded capture only; never invoke the gateway inspection."""
import subprocess
import unittest
from pathlib import Path

SOURCE = Path(__file__).with_name('ntp-nat-baseline.sh').read_text()
PREFIX = SOURCE.split('\ndate -u\n', 1)[0]


class CaptureTests(unittest.TestCase):
    def run_capture(self, command):
        return subprocess.run(
            ['bash', '-c', PREFIX + '\n' + command + '\nexit "$failed"'],
            capture_output=True, timeout=25,
        )

    def test_success_preserves_both_streams(self):
        result = self.run_capture("bounded bash -c 'echo stdout; echo stderr >&2'")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'stdout\nstderr\n', result.stdout)
        self.assertIn(b'END command_rc=0 reader_rc=0', result.stdout)

    def test_partial_failure_is_retained(self):
        result = self.run_capture("bounded bash -c 'echo partial; echo failure >&2; exit 7'")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'partial\nfailure\n', result.stdout)
        self.assertIn(b'END command_rc=7 reader_rc=0', result.stdout)

    def test_output_limit_is_visible(self):
        result = self.run_capture("bounded bash -c 'head -c 3145728 /dev/zero'")
        self.assertEqual(result.stdout.count(b'\x00'), 2097153)
        self.assertLess(len(result.stdout), 2097400)
        self.assertIn(b'END command_rc=', result.stdout)
        # A section at this sentinel length is incomplete even if producer exits 0.

    def test_deadline_retains_partial_output(self):
        result = self.run_capture("bounded bash -c 'echo before_timeout; sleep 30'")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'before_timeout', result.stdout)
        self.assertIn(b'END command_rc=124', result.stdout)


if __name__ == '__main__':
    unittest.main()
