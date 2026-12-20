"""Python binding of the PQC Agility library, over its C ABI (Blueprint Section 6.4).

Two handles, both usable from several threads and as context managers:

* :class:`Engine` - runtime role of one service: protect and open fields, blind-index queries.
* :class:`Provisioning` - provisioning or policy administration role: key versions, field
  policies, profile assignment, policy evaluation, audit-chain verification.

Both take a deployment configuration dictionary (``spec/interfaces/schemas/deployment-config-v1.schema.json``,
with examples in ``spec/interfaces/examples/deployment``); database
credentials come from the environment (``{env_prefix}_PASSWORD_FILE`` or ``{env_prefix}_PASSWORD``),
never from the configuration. Calls block; in an asyncio program run them with
``asyncio.to_thread``. Failures raise :class:`PqcaError` with a reason code and no secrets.

Opened plaintext is returned as ``bytes``; Python cannot wipe immutable objects, so keep
plaintext lifetimes short. The library wipes its own copies.
"""

from __future__ import annotations

import base64
import json
import threading
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from ._ffi import ffi, lib

__all__ = ["Actor", "Engine", "PqcaError", "Provisioning", "version"]


class PqcaError(Exception):
    """A failed call: ``reason`` is a stable code (e.g. ``key_not_found``, ``invalid_request``)."""

    def __init__(self, reason: str, message: str, correlation_id: Optional[str] = None):
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.message = message
        self.correlation_id = correlation_id


def version() -> str:
    """The library version."""
    return ffi.string(lib.pqca_version()).decode("utf-8")


def _take(p) -> Optional[str]:
    """Reads and frees (wipes) a string returned by the library."""
    if p == ffi.NULL:
        return None
    try:
        return ffi.string(p).decode("utf-8")
    finally:
        lib.pqca_string_free(p)


def _raise(code: int, error_p) -> None:
    text = _take(error_p)
    if text is None:
        raise PqcaError("internal", f"call failed with status {code}")
    e = json.loads(text)
    raise PqcaError(e.get("reason", "internal"), e.get("message", ""), e.get("correlation_id"))


def _cstr(s: str):
    return ffi.new("char[]", s.encode("utf-8"))


@dataclass(frozen=True)
class Actor:
    """Who acts, for audit and approvals (canonical lowercase UUIDs)."""

    actor_id: str
    correlation_id: str
    request_ref: Optional[str] = None

    def to_json(self) -> dict:
        return {
            "actor_id": self.actor_id,
            "correlation_id": self.correlation_id,
            "request_ref": self.request_ref,
        }


class _Handle:
    _open_fn: Any = None
    _close_fn: Any = None
    _call_fn: Any = None
    _ctype = ""

    def __init__(self, config: dict):
        out = ffi.new(f"{self._ctype} **")
        err = ffi.new("char **")
        code = type(self)._open_fn(_cstr(json.dumps(config)), out, err)
        if code != lib.PQCA_OK:
            _raise(code, err[0])
        self._handle = out[0]
        self._lock = threading.Lock()  # guards close only; calls run concurrently

    def call(self, operation: str, request: dict) -> dict:
        """Runs a named operation with a JSON-compatible request; returns the response."""
        handle = self._handle
        if handle is None:
            raise PqcaError("closed", "the handle is closed")
        resp = ffi.new("char **")
        err = ffi.new("char **")
        code = type(self)._call_fn(handle, _cstr(operation), _cstr(json.dumps(request)), resp, err)
        if code != lib.PQCA_OK:
            _take(resp[0])
            _raise(code, err[0])
        text = _take(resp[0])
        return json.loads(text) if text else {}

    def close(self) -> None:
        """Releases the handle; no call may be running on it."""
        with self._lock:
            if self._handle is not None:
                type(self)._close_fn(self._handle)
                self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - never raise from a finalizer
            pass


class Engine(_Handle):
    """The runtime engine of one service."""

    _open_fn = lib.pqca_engine_open
    _close_fn = lib.pqca_engine_close
    _call_fn = lib.pqca_engine_call
    _ctype = "pqca_engine"

    def protect_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        org_id: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Encrypts and signs a field value; returns the stored form (ciphertext, signature,
        blind index, key binding) for the application to write."""
        return self.call(
            "protect_field",
            {
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "org_id": org_id,
                "plaintext_b64": base64.b64encode(plaintext).decode("ascii"),
            },
        )

    def open_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Verifies, then decrypts a stored value of this record and column."""
        r = self.call(
            "open_field",
            {
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    def blind_index_query(
        self, table: str, column: str, value: str, org_id: Optional[str] = None
    ) -> list:
        """Blind indexes to search a column for ``value``, one per usable key version."""
        r = self.call(
            "blind_index_query", {"table": table, "column": column, "value": value, "org_id": org_id}
        )
        return list(r["blind_indexes"])


class Provisioning(_Handle):
    """The provisioning service (provisioning or policy administration credential)."""

    _open_fn = lib.pqca_provisioning_open
    _close_fn = lib.pqca_provisioning_close
    _call_fn = lib.pqca_provisioning_call
    _ctype = "pqca_provisioning"

    def add_key_version(
        self,
        key_label: str,
        actor: Actor,
        org_id: Optional[str] = None,
        encryption_algorithm: str = "AES-256-CTR",
        ds_algorithm: str = "ML-DSA-65",
        kem_algorithm: Optional[str] = None,
        blind_index_algorithm: Optional[str] = None,
        subject_kek: bool = False,
    ) -> dict:
        """Adds the next key version of a label (lock-step); returns its binding."""
        return self.call(
            "add_key_version",
            {
                "org_id": org_id,
                "key_label": key_label,
                "encryption_algorithm": encryption_algorithm,
                "kem_algorithm": kem_algorithm,
                "ds_algorithm": ds_algorithm,
                "blind_index_algorithm": blind_index_algorithm,
                "subject_kek": subject_kek,
                "actor": actor.to_json(),
            },
        )

    def change_key_status(
        self, key_label: str, key_version: int, status: str, reason: str, actor: Actor,
        org_id: Optional[str] = None,
    ) -> None:
        """Changes a key version's lifecycle status."""
        self.call(
            "change_key_status",
            {
                "org_id": org_id,
                "key_label": key_label,
                "key_version": key_version,
                "status": status,
                "reason": reason,
                "actor": actor.to_json(),
            },
        )

    def upsert_field_policy(self, actor: Actor, **policy: Any) -> None:
        """Inserts or updates a field policy (``service_name``, ``table_name``, ``column_name``,
        ``classification``, ``key_label``, and optional settings)."""
        self.call("upsert_field_policy", {**policy, "actor": actor.to_json()})

    def assign_profile(
        self, profile_name: str, effective_from: str, actor: Actor, org_id: Optional[str] = None
    ) -> str:
        """Assigns a policy profile to a tenant (or as the default when ``org_id`` is None)."""
        r = self.call(
            "assign_profile",
            {
                "profile_name": profile_name,
                "effective_from": effective_from,
                "org_id": org_id,
                "actor": actor.to_json(),
            },
        )
        return r["assignment_id"]

    def evaluate_policy(self, as_of: str, actor: Actor) -> dict:
        """Evaluates active key versions against their profiles; records transition actions."""
        return self.call("evaluate_policy", {"as_of": as_of, "actor": actor.to_json()})

    def verify_audit_chain(self) -> int:
        """Verifies the audit hash chain; returns the number of events."""
        return int(self.call("verify_audit_chain", {})["events"])
