from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from idasrv.settings import ServiceSettings, SettingsError, SettingsStore


class SettingsTests(unittest.TestCase):
    def test_environment_values(self) -> None:
        settings = ServiceSettings.from_environment(
            {
                "IDASRV_PORT": "14000",
                "IDASRV_MAX_BODY": "0x1000",
                "IDASRV_SSE_KEEPALIVE": "2.5",
                "IDASRV_DEBUG": "1",
                "IDASRV_IDA_MSG": "0",
            }
        )
        self.assertEqual(settings.port, 14000)
        self.assertEqual(settings.max_body, 4096)
        self.assertEqual(settings.sse_keepalive, 2.5)
        self.assertTrue(settings.debug)
        self.assertFalse(settings.ida_msg)

    def test_blank_port_uses_range(self) -> None:
        settings = ServiceSettings.from_environment(
            {"IDASRV_PORT": "", "IDASRV_PORT_BASE": "15000", "IDASRV_PORT_COUNT": "3"}
        )
        self.assertIsNone(settings.port)
        self.assertEqual(settings.candidate_ports(), [15000, 15001, 15002])

    def test_validation_rejects_invalid_port_range(self) -> None:
        with self.assertRaises(SettingsError):
            ServiceSettings(port_base=65535, port_count=2).validated()

    def test_store_persists_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "settings.json"
            store = SettingsStore(
                path,
                environ={"IDASRV_PORT_BASE": "14000", "IDASRV_PORT_COUNT": "4"},
            )
            self.assertEqual(store.get().candidate_ports(), [14000, 14001, 14002, 14003])
            store.update(port=14500, debug=True)

            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["settings"]["IDASRV_PORT"], 14500)
            self.assertEqual(payload["settings"]["IDASRV_DEBUG"], 1)

            reloaded = SettingsStore(
                path,
                environ={"IDASRV_PORT_BASE": "15000", "IDASRV_PORT_COUNT": "2"},
            )
            self.assertEqual(reloaded.get().port, 14500)
            self.assertTrue(reloaded.get().debug)

    def test_restart_required_does_not_include_logging_flags(self) -> None:
        old = ServiceSettings(debug=False, ida_msg=False)
        new = ServiceSettings(debug=True, ida_msg=True)
        self.assertFalse(old.restart_required(new))
        self.assertTrue(old.restart_required(ServiceSettings(max_body=1024)))


if __name__ == "__main__":
    unittest.main()
