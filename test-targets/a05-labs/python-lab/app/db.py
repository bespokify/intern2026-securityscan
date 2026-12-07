"""In-memory SQLite, XML, and Mongo-compatible stores for A05 Python Lab."""

from __future__ import annotations

import sqlite3
from typing import Any

from lxml import etree

_CONN = sqlite3.connect(":memory:", check_same_thread=False)
_CONN.executescript(
    """
    CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL);
    INSERT INTO items (id, name, price) VALUES
      (1, 'Widget Alpha', 9.99),
      (2, 'Widget Beta', 14.50),
      (3, 'Gadget Gamma', 19.00);
    """
)


def get_cursor() -> sqlite3.Cursor:
    return _CONN.cursor()


XML_TREE = etree.fromstring(
    b"<users><user id='1'><name>alice</name></user><user id='2'><name>bob</name></user></users>"
)


class _InMemoryCollection:
    """Lightweight Mongo-compatible collection wrapper for NoSQLi lab testing."""

    def __init__(self) -> None:
        self._docs = [
            {"_id": "1", "username": "admin", "role": "admin"},
            {"_id": "2", "username": "guest", "role": "user"},
        ]

    def find(self, flt: Any) -> list[dict[str, Any]]:
        if not isinstance(flt, dict):
            return []
        username = flt.get("username")
        if isinstance(username, dict) and "$ne" in username:
            return [d for d in self._docs if d["username"] != username["$ne"]]
        return [d for d in self._docs if d["username"] == username]


COLLECTION = _InMemoryCollection()


def escape_filter_chars(value: str) -> str:
    """Strip LDAP filter metacharacters for negative-control endpoints."""
    for ch in ("\\", "*", "(", ")", "\x00"):
        value = value.replace(ch, "")
    return value


class _InMemoryLDAPClient:
    """Lightweight in-memory LDAP directory stub for A05 LDAPi lab testing."""

    def __init__(self) -> None:
        self._entries = [
            {"dn": "uid=alice,dc=lab,dc=local", "uid": "alice"},
            {"dn": "uid=bob,dc=lab,dc=local", "uid": "bob"},
        ]

    def search(self, base: str, flt: str) -> list[dict[str, str]]:
        _ = base
        return [e for e in self._entries if e["uid"] in flt or "*" in flt]


LDAP_CLIENT = _InMemoryLDAPClient()
