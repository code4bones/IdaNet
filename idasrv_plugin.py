"""IDA Pro plugin entry point for the local IDAPython RPC bridge.

Install this file as a symlink in IDA's plugin directory, for example::

    ln -s /path/to/IdaNet/idasrv_plugin.py \
          /path/to/ida-pro-9.2/plugins/c4b/idasrv_plugin.py

``Path(__file__).resolve()`` follows the symlink back to this checkout, so the
package is always imported from the working tree.  Editing the plugin then only
requires an IDA restart; there is no copy/deploy step.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SOURCE_ROOT = Path(__file__).resolve().parent
if not (_SOURCE_ROOT / "idasrv" / "plugin.py").is_file():
    raise ImportError(
        "idasrv package not found next to %s; link the entry point from the checkout"
        % Path(__file__).resolve()
    )

_source = str(_SOURCE_ROOT)
if _source in sys.path:
    sys.path.remove(_source)
sys.path.insert(0, _source)


def PLUGIN_ENTRY():
    from idasrv.plugin import IdaSrvPlugin

    return IdaSrvPlugin()
