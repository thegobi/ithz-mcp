import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from ithz_mcp import native_archive_store as nas


class NativeUpdateTimeoutTests(unittest.TestCase):
    def _timeout(self, value):
        env = {} if value is None else {nas.NATIVE_UPDATE_TIMEOUT_ENV: value}
        with mock.patch.dict(os.environ, env, clear=False):
            if value is None:
                os.environ.pop(nas.NATIVE_UPDATE_TIMEOUT_ENV, None)
            return nas._native_update_timeout_seconds()

    def test_default_is_above_former_fixed_limit(self):
        self.assertEqual(self._timeout(None), nas.DEFAULT_NATIVE_UPDATE_TIMEOUT_SECONDS)
        self.assertGreater(nas.DEFAULT_NATIVE_UPDATE_TIMEOUT_SECONDS, 60.0)

    def test_env_override(self):
        self.assertEqual(self._timeout("120"), 120.0)
        self.assertEqual(self._timeout("12.5"), 12.5)

    def test_invalid_values_fall_back_to_default(self):
        for raw in ("", "abc", "0", "-5", "nan", "inf"):
            with self.subTest(raw=raw):
                self.assertEqual(self._timeout(raw), nas.DEFAULT_NATIVE_UPDATE_TIMEOUT_SECONDS)

    def test_value_is_capped(self):
        self.assertEqual(self._timeout("999999"), nas.MAX_NATIVE_UPDATE_TIMEOUT_SECONDS)

    def test_repack_fallback_uses_configured_timeout(self):
        seen = []

        def fake_run(args, native_exe, cwd=None, timeout=None):
            seen.append(timeout)
            return subprocess.CompletedProcess(args, 1, b"", b"stop")

        with mock.patch.dict(os.environ, {nas.NATIVE_UPDATE_TIMEOUT_ENV: "123"}), \
                mock.patch.object(nas, "_run_native_bytes", side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                nas._update_archive_files_by_repack(Path("missing.ithz"), {}, Path("ithz-native.exe"), "safe", "0" * 64, "test")
        self.assertEqual(seen, [123.0])


if __name__ == "__main__":
    unittest.main()
