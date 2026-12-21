"""Python binding of the PQC Agility library, over its C ABI (Blueprint Section 6.4).

Three handles, all usable from several threads and as context managers:

* :class:`Engine` - runtime role of one service: protect and open fields, blind-index queries;
  the library's adapters read keys and policies (``io = rust``).
* :class:`Provisioning` - provisioning or policy administration role: key versions, field
  policies, profile assignment, policy evaluation, audit-chain verification.
* :class:`Core` - the sans-I/O core (``io = native``): the application resolves keys with its own
  drivers and SDKs (for example asynchronously) and passes them in once; the core computes with
  no database, network, or file access.

All take a deployment configuration dictionary (``spec/interfaces/schemas/deployment-config-v1.schema.json``,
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

__all__ = ["Actor", "Core", "Engine", "PqcaError", "Provisioning", "version"]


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


    def protect_subject_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        data_subject_id: str,
        org_id: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Mode C: encrypts with the data subject's key (created on first use, wrapped by the
        configured key-encryption key) and signs with the purpose key version."""
        return self.call(
            "protect_subject_field",
            {"table": table, "column": column, "record_pk": list(record_pk), "row_version": row_version,
             "org_id": org_id, "data_subject_id": data_subject_id,
             "plaintext_b64": base64.b64encode(plaintext).decode("ascii")},
        )

    def open_subject_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        data_subject_id: str,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Mode C: verifies, then unwraps the subject key and decrypts. Fails with
        ``subject_erased`` once the data subject is erased."""
        r = self.call(
            "open_subject_field",
            {"table": table, "column": column, "record_pk": list(record_pk), "row_version": row_version,
             "value": value, "data_subject_id": data_subject_id},
        )
        return base64.b64decode(r["plaintext_b64"])

    def seal_wire(
        self,
        channel: str,
        org_id: str,
        payload: bytes,
        counterparty_id: Optional[str] = None,
        message_id: Optional[str] = None,
        endpoint: Optional[str] = None,
        session_id: Optional[str] = None,
        stream_id: Optional[int] = None,
        sequence: Optional[int] = None,
        internal_receiver_org_id: Optional[str] = None,
    ) -> str:
        """Seals an outbound message under the channel policy; returns the envelope JSON text."""
        return self.call(
            "seal_wire",
            {"channel": channel, "org_id": org_id, "counterparty_id": counterparty_id,
             "internal_receiver_org_id": internal_receiver_org_id, "message_id": message_id,
             "endpoint": endpoint, "session_id": session_id,
             "stream_id": None if stream_id is None else str(stream_id),
             "sequence": None if sequence is None else str(sequence),
             "payload_b64": base64.b64encode(payload).decode("ascii")},
        )["envelope"]

    def open_wire(self, envelope: str, channel: str, org_id: str, endpoint: Optional[str] = None) -> dict:
        """Opens an inbound envelope (Section 9.5 receiver order; replay state recorded only on
        success). Returns ``sender_org_id``, ``message_id``, ``sequence``, and ``payload``."""
        r = self.call("open_wire", {"envelope": envelope, "channel": channel, "org_id": org_id,
                                    "endpoint": endpoint})
        r["payload"] = base64.b64decode(r.pop("payload_b64"))
        return r

    def public_keys(self, key_label: str, key_version: int, org_id: Optional[str] = None) -> dict:
        """This organization's public keys of a key version, to give to partners."""
        return self.call("public_keys", {"org_id": org_id, "key_label": key_label, "key_version": key_version})

    def invalidate_counterparty(self, counterparty_id: str) -> None:
        """Drops cached records and keys of a counterparty."""
        self.call("invalidate_counterparty", {"counterparty_id": counterparty_id})

    def clear_wire_cache(self) -> None:
        """Drops every cached wire record and key."""
        self.call("clear_wire_cache", {})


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

    def register_counterparty(
        self, partner_org_id: str, display_name: str, actor: Actor, org_id: Optional[str] = None
    ) -> str:
        """Registers a partner organization; returns its ``counterparty_id``."""
        return self.call(
            "register_counterparty",
            {"org_id": org_id, "partner_org_id": partner_org_id, "display_name": display_name,
             "actor": actor.to_json()},
        )["counterparty_id"]

    def set_counterparty_status(self, counterparty_id: str, status: str, reason: str, actor: Actor) -> None:
        """Suspends, reactivates, or offboards a counterparty."""
        self.call("set_counterparty_status", {"counterparty_id": counterparty_id, "status": status,
                                              "reason": reason, "actor": actor.to_json()})

    def import_counterparty_keys(
        self,
        counterparty_id: str,
        key_label: str,
        key_version: int,
        actor: Actor,
        encryption: Optional[dict] = None,
        signature: Optional[dict] = None,
    ) -> None:
        """Registers a partner's public keys: ``encryption`` (``cipher``, ``kem_algorithm``,
        ``public_key_b64``) and/or ``signature`` (``algorithm``, ``public_key_b64``), as
        :meth:`Engine.public_keys` returns them."""
        self.call(
            "import_counterparty_keys",
            {"counterparty_id": counterparty_id, "key_label": key_label, "key_version": key_version,
             "encryption": encryption, "signature": signature, "actor": actor.to_json()},
        )

    def upsert_wire_channel_policy(self, actor: Actor, **policy: Any) -> None:
        """Inserts or updates a wire channel policy (``org_id``, ``counterparty_id``, ``channel``,
        ``direction``, ``signer_key_label``, ``recipient_key_label``, ``replay_window_seconds``)."""
        self.call("upsert_wire_channel_policy", dict(policy, actor=actor.to_json()))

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


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _read_exact(src, n: int) -> bytes:
    """Reads up to ``n`` bytes, fewer only at the end of the stream."""
    parts, have = [], 0
    while have < n:
        b = src.read(n - have)
        if not b:
            break
        parts.append(b)
        have += len(b)
    return b"".join(parts)


class Core(_Handle):
    """The sans-I/O core: same byte formats and rules as :class:`Engine`, keys supplied by the
    application.

    A key set is the resolved keys of one key version: ``encryption`` (``binding``, ``status``,
    ``cipher``, and ``mode`` ``symmetric`` with ``key_b64``, or ``kem`` with ``algorithm``,
    ``public_key_b64`` and, to read, ``private_key_b64``), ``authentication`` (``binding``,
    ``status``, ``algorithm``, ``secret_b64`` and/or ``public_key_b64``), and optional
    ``blind_index`` keys. Material is in the stored formats of Blueprint Section 9.2, Base64.
    """

    _open_fn = lib.pqca_core_open
    _close_fn = lib.pqca_core_close
    _call_fn = lib.pqca_core_call
    _ctype = "pqca_core"

    def import_field_keys(
        self, encryption: dict, authentication: dict, blind_index: Optional[list] = None
    ) -> str:
        """Imports one key set; returns its ``keys_id``. Private keys given with their public
        key are checked against it."""
        req: dict = {"encryption": encryption, "authentication": authentication}
        if blind_index:
            req["blind_index"] = blind_index
        return self.call("import_field_keys", req)["keys_id"]

    def release_keys(self, keys_id: str) -> bool:
        """Drops a key set (its material is wiped); returns whether it was held."""
        return bool(self.call("release_keys", {"keys_id": keys_id})["released"])

    def protect_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        normalized_for_index: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Encrypts and signs a field value; returns ``binding``, ``ciphertext_b64``,
        ``signature_b64``, ``blind_index_b64``, and ``row_version``."""
        return self.call(
            "protect_field",
            {
                "keys_id": keys_id,
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "plaintext_b64": _b64(plaintext),
                "normalized_for_index": normalized_for_index,
            },
        )

    def open_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Verifies, then decrypts a value of this record and column."""
        r = self.call(
            "open_field",
            {
                "keys_id": keys_id,
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    def blind_indexes(self, keys_id: str, table: str, column: str, normalized: str) -> list:
        """Blind indexes of a normalized value, one per usable blind-index key."""
        r = self.call(
            "blind_indexes",
            {"keys_id": keys_id, "table": table, "column": column, "normalized": normalized},
        )
        return [base64.b64decode(b) for b in r["blind_indexes_b64"]]

    def protect_log_field(
        self, keys_id: str, log_stream: str, field_name: str, log_event_id: str, plaintext: bytes
    ) -> dict:
        """Encrypts and signs a log field (Blueprint Section 9.7)."""
        return self.call(
            "protect_log_field",
            {
                "keys_id": keys_id,
                "log_stream": log_stream,
                "field_name": field_name,
                "log_event_id": log_event_id,
                "plaintext_b64": _b64(plaintext),
            },
        )

    def open_log_field(
        self, keys_id: str, log_stream: str, field_name: str, log_event_id: str, value: dict
    ) -> bytes:
        """Verifies, then decrypts a log field."""
        r = self.call(
            "open_log_field",
            {
                "keys_id": keys_id,
                "log_stream": log_stream,
                "field_name": field_name,
                "log_event_id": log_event_id,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    # Files (Blueprint Section 9.4): constant memory; the application moves the bytes.

    def seal_file(self, keys_id: str, file_id: str, src, dst, chunk_size: int = 1024 * 1024) -> dict:
        """Seals the readable binary stream ``src`` into ``dst``; returns ``file_id``,
        ``binding``, ``file_signature_b64``, ``chunk_count``, and ``plaintext_length``.
        ``chunk_size`` is a multiple of 16, at most 8 MiB."""
        start = self.call("seal_file_start", {"keys_id": keys_id, "file_id": file_id, "chunk_size": chunk_size})
        state = start["file_state_id"]
        try:
            dst.write(base64.b64decode(start["prefix_b64"]))
            chunk = _read_exact(src, chunk_size)
            while True:
                nxt = _read_exact(src, chunk_size) if len(chunk) == chunk_size else b""
                final = len(nxt) == 0
                if chunk or final:
                    r = self.call("seal_file_chunk", {"file_state_id": state, "plaintext_b64": _b64(chunk),
                                                      "is_final": final})
                    dst.write(base64.b64decode(r["ciphertext_b64"]))
                if final:
                    break
                chunk = nxt
            r = self.call("seal_file_finish", {"file_state_id": state})
        except BaseException:
            self.call("file_close", {"file_state_id": state})
            raise
        dst.write(base64.b64decode(r.pop("suffix_b64")))
        return r

    def open_file(self, keys_id: str, src, dst) -> int:
        """Verifies and opens a sealed object from the seekable binary stream ``src`` into
        ``dst``; returns the plaintext length. The file signature is verified before any
        decryption, and each chunk is checked before its plaintext is written."""
        src.seek(0)
        head = src.read(8)
        plen = self.call("file_prefix_length", {"head_b64": _b64(head)})["length"]
        end = src.seek(0, 2)
        src.seek(end - 8)
        flen = int(self.call("file_footer_length", {"tail_b64": _b64(src.read(8))})["length"])
        src.seek(0)
        prefix = src.read(plen)
        src.seek(end - 8 - flen)
        footer = src.read(flen)
        info = self.call("open_file_start", {"keys_id": keys_id, "prefix_b64": _b64(prefix),
                                             "footer_b64": _b64(footer)})
        state = info["file_state_id"]
        try:
            for index in range(int(info["chunk_count"])):
                loc = self.call("file_chunk_location", {"file_state_id": state, "index": index})
                src.seek(int(loc["offset"]))
                ct = src.read(int(loc["length"]))
                r = self.call("open_file_chunk", {"file_state_id": state, "index": index, "ciphertext_b64": _b64(ct)})
                dst.write(base64.b64decode(r["plaintext_b64"]))
        finally:
            self.call("file_close", {"file_state_id": state})
        return int(info["plaintext_length"])

    # Mode C subject fields (Blueprint Section 9.2): the subject key is unwrapped by the
    # application, and only after verify_subject_field succeeds.

    def protect_subject_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        data_subject_id: str,
        subject_key_id: str,
        subject_key: bytes,
        plaintext: bytes,
        normalized_for_index: Optional[str] = None,
    ) -> dict:
        """Encrypts with the subject key and signs with the purpose key version."""
        return self.call(
            "protect_subject_field",
            {"keys_id": keys_id, "table": table, "column": column, "record_pk": list(record_pk),
             "data_subject_id": data_subject_id, "subject_key_id": subject_key_id,
             "subject_key_b64": _b64(subject_key), "plaintext_b64": _b64(plaintext),
             "normalized_for_index": normalized_for_index},
        )

    def verify_subject_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        data_subject_id: str,
        subject_key_id: str,
        value: dict,
    ) -> str:
        """Verifies a Mode C value; returns a single-use ``verified_id``."""
        return self.call(
            "verify_subject_field",
            {"keys_id": keys_id, "table": table, "column": column, "record_pk": list(record_pk),
             "data_subject_id": data_subject_id, "subject_key_id": subject_key_id, "value": value},
        )["verified_id"]

    def decrypt_subject_field(self, verified_id: str, subject_key: bytes) -> bytes:
        """Decrypts a verified Mode C value with the (now unwrapped) subject key."""
        r = self.call(
            "decrypt_subject_field",
            {"verified_id": verified_id, "subject_key_b64": _b64(subject_key)},
        )
        return base64.b64decode(r["plaintext_b64"])

    # Wire envelopes (Blueprint Section 9.5).

    def import_wire_keys(self, signer: dict, recipient: dict) -> str:
        """Imports the signer key (authentication shape) and the recipient key (encryption
        shape); returns a ``keys_id``."""
        return self.call("import_wire_keys", {"signer": signer, "recipient": recipient})["keys_id"]

    def parse_wire(self, envelope: str) -> dict:
        """Checks an envelope (receiver step 1); returns its header, naming the keys to resolve."""
        return self.call("parse_wire", {"envelope": envelope})["header"]

    def seal_wire(self, keys_id: str, header: dict, payload: bytes) -> str:
        """Seals a payload; returns the envelope JSON text."""
        return self.call(
            "seal_wire", {"keys_id": keys_id, "header": header, "payload_b64": _b64(payload)}
        )["envelope"]

    def open_wire(
        self,
        keys_id: str,
        envelope: str,
        receiver_org_id: str,
        channel: str,
        now_epoch_ms: int,
        window_ms: int,
        message_id_seen: bool = False,
        last_sequence: Optional[int] = None,
        endpoint: Optional[str] = None,
    ) -> dict:
        """Opens an envelope in the Section 9.5 receiver order. Record ``message_id`` or
        ``sequence`` in the replay store only after this returns."""
        r = self.call(
            "open_wire",
            {"keys_id": keys_id, "envelope": envelope, "receiver_org_id": receiver_org_id,
             "channel": channel, "now_epoch_ms": str(now_epoch_ms), "window_ms": str(window_ms),
             "message_id_seen": message_id_seen,
             "last_sequence": None if last_sequence is None else str(last_sequence),
             "endpoint": endpoint},
        )
        r["payload"] = base64.b64decode(r.pop("payload_b64"))
        return r

    # Provider form: single primitives, keys in their stored formats (Blueprint Section 9.2).

    def generate_key(self, algorithm: str) -> tuple:
        """A new key: (secret in its stored format, public key or None)."""
        r = self.call("generate_key", {"algorithm": algorithm})
        pk = r.get("public_key_b64")
        return base64.b64decode(r["secret_b64"]), (base64.b64decode(pk) if pk else None)

    def kem_encapsulate(self, algorithm: str, public_key: bytes) -> tuple:
        """(ciphertext, shared secret); X25519MLKEM768 returns the ML-KEM then the X25519 secret."""
        r = self.call("kem_encapsulate", {"algorithm": algorithm, "public_key_b64": _b64(public_key)})
        return base64.b64decode(r["ciphertext_b64"]), base64.b64decode(r["shared_secret_b64"])

    def kem_decapsulate(self, algorithm: str, private_key: bytes, ciphertext: bytes) -> bytes:
        """The shared secret."""
        r = self.call(
            "kem_decapsulate",
            {"algorithm": algorithm, "private_key_b64": _b64(private_key), "ciphertext_b64": _b64(ciphertext)},
        )
        return base64.b64decode(r["shared_secret_b64"])

    def sign(self, algorithm: str, private_key: bytes, message: bytes, context: bytes = b"") -> bytes:
        """A signature (ML-DSA, SLH-DSA, or an RFC 10073 composite)."""
        r = self.call(
            "sign",
            {"algorithm": algorithm, "private_key_b64": _b64(private_key), "message_b64": _b64(message),
             "context_b64": _b64(context)},
        )
        return base64.b64decode(r["signature_b64"])

    def verify(self, algorithm: str, public_key: bytes, message: bytes, signature: bytes,
               context: bytes = b"") -> bool:
        """Whether the signature is valid."""
        r = self.call(
            "verify",
            {"algorithm": algorithm, "public_key_b64": _b64(public_key), "message_b64": _b64(message),
             "signature_b64": _b64(signature), "context_b64": _b64(context)},
        )
        return bool(r["valid"])

    def mac(self, algorithm: str, key: bytes, data: bytes) -> bytes:
        """A MAC tag (HMAC-SHA256/384/512, KMAC256)."""
        r = self.call("mac", {"algorithm": algorithm, "key_b64": _b64(key), "data_b64": _b64(data)})
        return base64.b64decode(r["tag_b64"])

    def digest(self, algorithm: str, data: bytes) -> bytes:
        """A SHA-2 digest."""
        return base64.b64decode(self.call("digest", {"algorithm": algorithm, "data_b64": _b64(data)})["digest_b64"])

    def random_bytes(self, length: int) -> bytes:
        """Random bytes from the core's first provider."""
        return base64.b64decode(self.call("random_bytes", {"length": length})["bytes_b64"])
