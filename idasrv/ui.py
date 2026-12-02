"""Non-modal settings dialog and toolbar integration for idasrv."""

from __future__ import annotations

import base64
from typing import Any

import ida_kernwin

from .log import debug, log
from .settings import ServiceSettings, SettingsError


TOOLBAR_NAME = "C4B Tools"
ACTION_ID = "idasrv:settings"
ACTION_LABEL = "IDA RPC Service"

_ICON_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAcklEQVR42mNkgAKF6AX/GUgAD5Ym"
    "MDIwMDAwkaMZWQ8jOZqRARMDhWDgDWBB5tzIWwFna0yKwFDs0vgGzt5TL4LqAmTN2PjImpH5LPic"
    "d39JPJydereXNmGAkg7ICYPhkJBguYoc8GBpAiMTctYkJzsDAAx3LSoMPeZjAAAAAElFTkSuQmCC"
)

_plugins: list[Any] = []
_active_plugin: Any = None
_form: "SettingsForm | None" = None
_action_handler: Any = None
_action_registered = False
_action_icon = -1


def _ensure_toolbar() -> None:
    try:
        ida_kernwin.create_toolbar(TOOLBAR_NAME, TOOLBAR_NAME)
    except Exception as exc:
        debug("could not create toolbar %r: %r" % (TOOLBAR_NAME, exc))


def _register_action() -> None:
    global _action_handler, _action_registered, _action_icon
    if _action_registered:
        return
    _ensure_toolbar()
    _action_handler = _SettingsActionHandler()
    try:
        _action_icon = int(ida_kernwin.load_custom_icon(data=_ICON_PNG, format="png"))
    except Exception:
        _action_icon = -1
    desc = ida_kernwin.action_desc_t(
        ACTION_ID,
        ACTION_LABEL,
        _action_handler,
        "",
        "Open the local IDA RPC service settings",
        _action_icon,
    )
    ok = bool(ida_kernwin.register_action(desc))
    if not ok:
        try:
            ida_kernwin.unregister_action(ACTION_ID)
        except Exception:
            pass
        ok = bool(ida_kernwin.register_action(desc))
    if not ok:
        raise RuntimeError("IDA refused to register action %s" % ACTION_ID)
    try:
        ida_kernwin.attach_action_to_toolbar(TOOLBAR_NAME, ACTION_ID)
    except Exception as exc:
        log("could not attach %s to toolbar %s: %s" % (ACTION_ID, TOOLBAR_NAME, exc))
    _action_registered = True


def _unregister_action() -> None:
    global _action_handler, _action_registered, _action_icon
    if not _action_registered:
        return
    try:
        ida_kernwin.detach_action_from_toolbar(TOOLBAR_NAME, ACTION_ID)
    except Exception:
        pass
    try:
        ida_kernwin.unregister_action(ACTION_ID)
    except Exception as exc:
        debug("could not unregister %s: %r" % (ACTION_ID, exc))
    if _action_icon >= 0:
        try:
            ida_kernwin.free_custom_icon(_action_icon)
        except Exception:
            pass
    _action_handler = None
    _action_icon = -1
    _action_registered = False


class _SettingsActionHandler(ida_kernwin.action_handler_t):
    def activate(self, ctx: Any) -> int:
        show_settings_dialog()
        return 1

    def update(self, ctx: Any) -> int:
        return ida_kernwin.AST_ENABLE_ALWAYS


class SettingsForm(ida_kernwin.PluginForm):
    TITLE = "IDA RPC Service"

    def __init__(self, plugin: Any) -> None:
        super().__init__()
        self.plugin = plugin
        self._widget = None
        self._timer = None
        self._started_check = None
        self._state_label = None
        self._status_view = None
        self._fields: dict[str, Any] = {}
        self._suspend_events = False

    def OnCreate(self, form: Any) -> None:
        from PySide6 import QtCore, QtWidgets

        self._widget = ida_kernwin.PluginForm.FormToPyQtWidget(form)
        self._widget.setMinimumSize(620, 560)

        root = QtWidgets.QVBoxLayout(self._widget)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(8)

        header = QtWidgets.QHBoxLayout()
        self._started_check = QtWidgets.QCheckBox("Started")
        self._started_check.toggled.connect(self._on_started_toggled)
        self._state_label = QtWidgets.QLabel("Stopped")
        header.addWidget(self._started_check)
        header.addSpacing(12)
        header.addWidget(self._state_label)
        header.addStretch(1)
        root.addLayout(header)

        settings_group = QtWidgets.QGroupBox("IDASRV settings")
        form_layout = QtWidgets.QFormLayout(settings_group)
        form_layout.setFieldGrowthPolicy(QtWidgets.QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        self._fields["port"] = self._line_edit("blank = first free port in the range")
        self._fields["port_base"] = self._line_edit("13370")
        self._fields["port_count"] = self._line_edit("10")
        self._fields["max_body"] = self._line_edit("33554432")
        self._fields["sse_keepalive"] = self._line_edit("15")
        self._fields["bridge_timeout"] = self._line_edit("10")
        form_layout.addRow("IDASRV_PORT (exact)", self._fields["port"])
        form_layout.addRow("IDASRV_PORT_BASE", self._fields["port_base"])
        form_layout.addRow("IDASRV_PORT_COUNT", self._fields["port_count"])
        form_layout.addRow("IDASRV_MAX_BODY (bytes)", self._fields["max_body"])
        form_layout.addRow("IDASRV_SSE_KEEPALIVE (seconds)", self._fields["sse_keepalive"])
        form_layout.addRow("IDASRV_BRIDGE_TIMEOUT (seconds)", self._fields["bridge_timeout"])

        self._fields["debug"] = QtWidgets.QCheckBox("Log RPC requests to IDA Output (IDASRV_DEBUG)")
        self._fields["ida_msg"] = QtWidgets.QCheckBox("Mirror service logs to IDA Output (IDASRV_IDA_MSG)")
        form_layout.addRow("", self._fields["debug"])
        form_layout.addRow("", self._fields["ida_msg"])
        root.addWidget(settings_group)

        hint = QtWidgets.QLabel(
            "Listener values and bridge timeout are applied by restarting a running service. "
            "Debug and Output mirroring are applied immediately."
        )
        hint.setWordWrap(True)
        root.addWidget(hint)

        buttons = QtWidgets.QHBoxLayout()
        apply_button = QtWidgets.QPushButton("Apply")
        apply_button.clicked.connect(self._on_apply)
        refresh_button = QtWidgets.QPushButton("Refresh status")
        refresh_button.clicked.connect(self._refresh_status)
        buttons.addWidget(apply_button)
        buttons.addWidget(refresh_button)
        buttons.addStretch(1)
        root.addLayout(buttons)

        status_group = QtWidgets.QGroupBox("Status")
        status_layout = QtWidgets.QVBoxLayout(status_group)
        self._status_view = QtWidgets.QPlainTextEdit()
        self._status_view.setReadOnly(True)
        self._status_view.setLineWrapMode(QtWidgets.QPlainTextEdit.LineWrapMode.NoWrap)
        self._status_view.setStyleSheet("font-family: monospace; font-size: 11px;")
        status_layout.addWidget(self._status_view)
        root.addWidget(status_group, 1)

        self._timer = QtCore.QTimer(self._widget)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._refresh_status)
        self._timer.start()

        self._load_fields(self.plugin.settings_store.get())
        self._sync_started()
        self._refresh_status()

    def OnClose(self, form: Any) -> None:
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
        self._timer = None
        self._widget = None
        self._started_check = None
        self._state_label = None
        self._status_view = None
        self._fields = {}

    def show_form(self) -> None:
        self.Show(
            self.TITLE,
            ida_kernwin.PluginForm.WOPN_RESTORE | ida_kernwin.PluginForm.WOPN_PERSIST,
        )

    def close_form(self) -> None:
        try:
            self.Close(ida_kernwin.PluginForm.WCLS_SAVE | ida_kernwin.PluginForm.WCLS_CLOSE_LATER)
        except Exception:
            pass

    def set_plugin(self, plugin: Any) -> None:
        self.plugin = plugin
        if self._widget is not None:
            self._load_fields(plugin.settings_store.get())
            self._sync_started()
            self._refresh_status()

    @staticmethod
    def _line_edit(placeholder: str) -> Any:
        from PySide6 import QtWidgets

        edit = QtWidgets.QLineEdit()
        edit.setPlaceholderText(placeholder)
        return edit

    def _load_fields(self, settings: ServiceSettings) -> None:
        if not self._fields:
            return
        self._suspend_events = True
        try:
            self._fields["port"].setText("" if settings.port is None else str(settings.port))
            self._fields["port_base"].setText(str(settings.port_base))
            self._fields["port_count"].setText(str(settings.port_count))
            self._fields["max_body"].setText(str(settings.max_body))
            self._fields["sse_keepalive"].setText(str(settings.sse_keepalive))
            self._fields["bridge_timeout"].setText(str(settings.bridge_timeout))
            self._fields["debug"].setChecked(bool(settings.debug))
            self._fields["ida_msg"].setChecked(bool(settings.ida_msg))
        finally:
            self._suspend_events = False

    def _parse_fields(self) -> ServiceSettings:
        def integer(name: str, field: str) -> int:
            text = self._fields[field].text().strip()
            if not text:
                raise SettingsError("%s cannot be blank" % name)
            try:
                return int(text, 0)
            except ValueError as exc:
                raise SettingsError("%s must be an integer" % name) from exc

        port_text = self._fields["port"].text().strip()
        port = None
        if port_text:
            try:
                port = int(port_text, 0)
            except ValueError as exc:
                raise SettingsError("IDASRV_PORT must be an integer or blank") from exc

        def number(name: str, field: str) -> float:
            text = self._fields[field].text().strip()
            if not text:
                raise SettingsError("%s cannot be blank" % name)
            try:
                return float(text)
            except ValueError as exc:
                raise SettingsError("%s must be a number" % name) from exc

        return ServiceSettings(
            port=port,
            port_base=integer("IDASRV_PORT_BASE", "port_base"),
            port_count=integer("IDASRV_PORT_COUNT", "port_count"),
            max_body=integer("IDASRV_MAX_BODY", "max_body"),
            sse_keepalive=number("IDASRV_SSE_KEEPALIVE", "sse_keepalive"),
            bridge_timeout=number("IDASRV_BRIDGE_TIMEOUT", "bridge_timeout"),
            debug=bool(self._fields["debug"].isChecked()),
            ida_msg=bool(self._fields["ida_msg"].isChecked()),
        ).validated()

    def _save_fields(self) -> tuple[ServiceSettings, ServiceSettings]:
        old = self.plugin.settings_store.get()
        new = self._parse_fields()
        self.plugin.settings_store.set(new)
        if new.debug and not old.debug:
            debug("RPC request logging enabled from the settings dialog")
        return old, new

    def _on_apply(self) -> None:
        try:
            old, new = self._save_fields()
            if self.plugin.is_running and old.restart_required(new):
                self.plugin.restart_service()
            elif self._started_check.isChecked() and not self.plugin.is_running:
                self.plugin.start_service()
        except Exception as exc:
            self.plugin.last_error = str(exc)
        self._sync_started()
        self._refresh_status()

    def _on_started_toggled(self, checked: bool) -> None:
        if self._suspend_events:
            return
        try:
            if checked:
                old, new = self._save_fields()
                if self.plugin.is_running and old.restart_required(new):
                    self.plugin.restart_service()
                elif not self.plugin.is_running:
                    self.plugin.start_service()
            else:
                self.plugin.stop_service()
        except Exception as exc:
            self.plugin.last_error = str(exc)
            self._set_started(False)
        self._sync_started()
        self._refresh_status()

    def _set_started(self, checked: bool) -> None:
        if self._started_check is None:
            return
        self._suspend_events = True
        try:
            self._started_check.setChecked(bool(checked))
        finally:
            self._suspend_events = False

    def _sync_started(self) -> None:
        self._set_started(self.plugin.is_running)

    def _refresh_status(self) -> None:
        if self._status_view is None or self._state_label is None:
            return
        snapshot = self.plugin.status_snapshot()
        running = bool(snapshot.get("running"))
        self._state_label.setText("Running" if running else "Stopped")
        self._state_label.setStyleSheet(
            "color: #1a7f37; font-weight: bold;"
            if running
            else "color: #b42318; font-weight: bold;"
        )

        lines = ["State: %s" % ("RUNNING" if running else "STOPPED")]
        instance = snapshot.get("instance") or {}
        if instance:
            lines.append("Instance ID: %s" % instance.get("instance_id", "-"))
        if running:
            lines.append("Endpoint: http://%s:%s" % (instance.get("host", "?"), instance.get("port", "?")))
            lines.append(
                "PID: %s   DB context: %s   Methods: %s"
                % (instance.get("pid", "-"), instance.get("dbctx_id", "-"), snapshot.get("method_count", "-"))
            )
            debugger = snapshot.get("debugger") or {}
            if debugger:
                lines.append(
                    "Debugger: loaded=%s name=%s state=%s"
                    % (
                        debugger.get("loaded"),
                        debugger.get("name") or "-",
                        debugger.get("process_state_name") or "-",
                    )
                )
        else:
            lines.append("Endpoint: unavailable")

        current = snapshot.get("settings")
        context_settings = snapshot.get("context_settings")
        if running and current is not None and context_settings is not None:
            if current.restart_required(context_settings):
                lines.append("Restart pending: listener/bridge settings were changed")

        last_error = snapshot.get("last_error")
        if last_error:
            lines.append("Last error: %s" % last_error)
        lines.append("Settings file: %s" % snapshot.get("settings_path", "-"))
        self._status_view.setPlainText("\n".join(lines))


def register_settings_action(plugin: Any) -> None:
    global _active_plugin
    _active_plugin = plugin
    if plugin not in _plugins:
        _plugins.append(plugin)
    _register_action()
    if _form is not None:
        _form.set_plugin(plugin)


def show_settings_dialog(plugin: Any = None) -> bool:
    global _active_plugin, _form
    if plugin is not None:
        _active_plugin = plugin
    if _active_plugin is None:
        return False
    if _form is None:
        _form = SettingsForm(_active_plugin)
    else:
        _form.set_plugin(_active_plugin)
    _form.show_form()
    return True


def unregister_settings_action(plugin: Any) -> None:
    global _active_plugin, _form
    try:
        _plugins.remove(plugin)
    except ValueError:
        pass
    if _active_plugin is plugin:
        _active_plugin = _plugins[-1] if _plugins else None

    if _form is not None and _form.plugin is plugin:
        if _active_plugin is None:
            _form.close_form()
            _form = None
        else:
            _form.set_plugin(_active_plugin)

    if not _plugins:
        if _form is not None:
            _form.close_form()
            _form = None
        _unregister_action()


def close_settings_dialog() -> None:
    global _form
    if _form is not None:
        _form.close_form()
        _form = None
