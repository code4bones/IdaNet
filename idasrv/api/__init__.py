"""Auto-discovered RPC method modules.

Every non-private module below this package exports one ``METHOD`` object.  The
registry walks this directory recursively, so adding a new API means adding a
new module with a unique method name.
"""

