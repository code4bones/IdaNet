from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


class PluginLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ui_requests = []
        self.database = self.instance()
        self.contexts = []
        kernwin = SimpleNamespace(
            UI_Hooks=type("UI_Hooks", (), {"hook": lambda self: True, "unhook": lambda self: True}),
            execute_ui_requests=self.schedule_ui_requests,
        )
        modules = {
            "ida_idaapi": SimpleNamespace(plugin_t=object, PLUGIN_KEEP=1, PLUGIN_HIDE=2),
            "ida_kernwin": kernwin,
            "idasrv.context": SimpleNamespace(AppContext=self.create_context),
            "idasrv.instance": SimpleNamespace(
                InstanceInfo=SimpleNamespace(build=lambda bridge: self.database),
            ),
            "idasrv.ui": SimpleNamespace(register_settings_action=Mock(), unregister_settings_action=Mock()),
        }
        path = Path(__file__).resolve().parents[1] / "idasrv" / "plugin.py"
        spec = importlib.util.spec_from_file_location("idasrv._plugin_for_test", path)
        module = importlib.util.module_from_spec(spec)
        dependencies = patch.dict(sys.modules, modules)
        dependencies.start()
        self.addCleanup(dependencies.stop)
        spec.loader.exec_module(module)
        with patch.object(module, "active_store"), patch.object(module, "set_active_store"):
            self.plugin = module.IdaSrvPlugin()
            self.plugin.init()
        self.addCleanup(self.plugin.term)
        self.hooks = self.plugin._database_hooks

    @staticmethod
    def instance(name: str = "") -> SimpleNamespace:
        return SimpleNamespace(
            dbctx_id=0, idb_path=f"/tmp/{name}.i64" if name else "",
            input_path=f"/tmp/{name}" if name else "", root_filename=name, port=13371,
        )

    def schedule_ui_requests(self, callbacks) -> bool:
        self.ui_requests.extend(callbacks)
        return True

    def create_context(self, **kwargs) -> SimpleNamespace:
        context = SimpleNamespace(instance=self.database, bridge=object(), started=True, start=Mock(), stop=Mock())
        self.contexts.append(context)
        return context

    def run_ui_request(self) -> None:
        self.assertEqual(len(self.ui_requests), 1)
        self.assertIs(self.ui_requests.pop()(), False)

    def test_database_open_rebinds_the_same_port(self) -> None:
        self.hooks.database_inited(False, None)
        self.database = self.instance("SampleApp")
        self.run_ui_request()
        self.contexts[0].stop.assert_called_once_with()
        self.contexts[1].start.assert_called_once_with(port=13371)
        self.assertIs(self.plugin.ctx.instance, self.database)

    def test_close_then_reopen_same_database_recreates_context(self) -> None:
        self.database = self.instance("SampleApp")
        previous = self.plugin.restart_service()
        self.hooks.database_closed()
        self.hooks.database_inited(False, None)
        self.run_ui_request()
        previous.stop.assert_called_once_with()
        self.assertIsNot(self.plugin.ctx, previous)

    def test_manual_stop_wins_over_pending_refresh(self) -> None:
        self.hooks.database_inited(False, None)
        self.plugin.stop_service()
        self.run_ui_request()
        self.assertIsNone(self.plugin.ctx)
        self.assertEqual(len(self.contexts), 1)
