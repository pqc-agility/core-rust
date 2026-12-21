"""Tests of the Python binding over the C ABI.

Without a database: the declarations match the C header, versions and errors work. With
``PQCA_TEST_PG_HOST`` and ``PQCA_TEST_PG_PORT`` (a disposable PostgreSQL 19 server loaded as in
the ``postgres`` CI job): provisioning and the engine end to end, each under its own role.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
import time
import unittest
from pathlib import Path

import pqc_agility
from pqc_agility import Actor, Core, Engine, PqcaError, Provisioning
from pqc_agility._ffi import CDEF

HEADER = Path(__file__).resolve().parents[3] / "crates" / "pqc-agility-ffi" / "include" / "pqc_agility.h"
ACTOR_ID = "0190f1a2-0000-7000-8000-000000000001"


def uuid7() -> str:
    """A canonical lowercase UUIDv7 (Python 3.12 has no uuid.uuid7)."""
    ms = int(time.time() * 1000)
    rand = bytearray(secrets.token_bytes(10))
    rand[0] = 0x70 | (rand[0] & 0x0F)
    rand[2] = 0x80 | (rand[2] & 0x3F)
    b = ms.to_bytes(6, "big") + bytes(rand)
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def declarations(text: str) -> set:
    return set(re.findall(r"\b(pqca_[a-z_]+)\s*\(", text))


class WithoutDatabase(unittest.TestCase):
    def test_declarations_match_the_header(self):
        header = HEADER.read_text(encoding="utf-8")
        self.assertEqual(declarations(CDEF), declarations(header))
        self.assertEqual(len(declarations(CDEF)), 11)

    def test_version(self):
        self.assertRegex(pqc_agility.version(), r"^\d+\.\d+\.\d+")

    def test_configuration_errors(self):
        with self.assertRaises(PqcaError) as e:
            Engine({"service_name": "x"})
        self.assertEqual(e.exception.reason, "invalid_config")
        production = config("PQCA_UNSET", service_name="x")
        production["profile"] = "production"
        with self.assertRaises(PqcaError) as e:
            Engine(production)
        self.assertIn("development", e.exception.message)

    def test_spec_deployment_examples(self):
        examples = HEADER.parents[3] / "spec" / "interfaces" / "examples" / "deployment"
        invalid = sorted((examples / "invalid").glob("*.json"))
        self.assertGreaterEqual(len(invalid), 4)
        for path in invalid:
            with self.assertRaises(PqcaError, msg=path.name) as e:
                Engine(json.loads(path.read_text(encoding="utf-8")))
            self.assertEqual(e.exception.reason, "invalid_config", path.name)

    def test_uuid7_helper(self):
        u = uuid7()
        self.assertRegex(u, r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


HOST = os.environ.get("PQCA_TEST_PG_HOST")
PG_CA = os.environ.get("PQCA_TEST_PG_CA_FILE")
AWS_SM = os.environ.get("PQCA_TEST_AWS_SM_ENDPOINT")
PORT = os.environ.get("PQCA_TEST_PG_PORT")


def role_env(prefix: str, user: str, password: str) -> None:
    os.environ.update(
        {
            f"{prefix}_HOST": HOST or "",
            f"{prefix}_PORT": PORT or "",
            f"{prefix}_DATABASE": "pqca",
            f"{prefix}_USER": user,
            f"{prefix}_PASSWORD": password,
            f"{prefix}_ACTOR_ID": ACTOR_ID,
            f"{prefix}_APP_SCHEMA": "app_service_example",
        }
    )
    # Verified TLS when the test server has a certificate (required by the production profile).
    if PG_CA:
        os.environ.update({f"{prefix}_REQUIRE_TLS": "true", f"{prefix}_CA_FILE": PG_CA})
    else:
        os.environ[f"{prefix}_REQUIRE_TLS"] = "false"


def config(prefix: str, required=None, **extra) -> dict:
    """A deployment configuration (spec interfaces/schemas/deployment-config-v1.schema.json)."""
    crypto = {"backend": "auto", "core_providers": ["aws-lc", "rustcrypto"]}
    if required:
        crypto["required_algorithms"] = required
    return {
        "config_version": 1,
        "profile": "development",
        "crypto": crypto,
        "io": "rust",
        "database": {"kind": "postgresql", "env_prefix": prefix},
        "secrets": {"kind": "dev_database", "schema": "security_keys_dev"},
        **extra,
    }


def actor(ref: str = "PY-1") -> Actor:
    return Actor(actor_id=uuid7(), correlation_id=uuid7(), request_ref=ref)


@unittest.skipUnless(HOST and PORT, "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set")
class WithPostgreSQL(unittest.TestCase):
    def test_provision_protect_search_open(self):
        role_env("PQCA_PY_POL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_PROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_RT", "pqca_rt", "rt-test-only")
        org, service = uuid7(), f"py-{uuid7()[24:]}"

        # Policy administration: the tenant follows NIST_FIPS.
        with Provisioning(config("PQCA_PY_POL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)

        # Provisioning: a searchable label and its field policy, checked against the profile.
        with Provisioning(config("PQCA_PY_PROV")) as prov:
            b = prov.add_key_version(
                "py-contact", actor(), org_id=org, ds_algorithm="ML-DSA-65",
                blind_index_algorithm="HMAC-SHA512",
            )
            self.assertEqual((b["org_id"], b["key_label"], b["key_version"]), (org, "py-contact", 1))
            with self.assertRaises(PqcaError) as e:
                prov.add_key_version("py-weak", actor(), org_id=org, ds_algorithm="SLH-DSA-SHA2-128s")
            self.assertEqual(e.exception.reason, "policy_refused")
            prov.upsert_field_policy(
                actor(),
                service_name=service,
                table_name="customers",
                column_name="email",
                classification="sensitive_searchable",
                key_label="py-contact",
                blind_index_mode="standalone",
                normalization_rule="nfc_trim_lower",
            )
            self.assertGreaterEqual(prov.verify_audit_chain(), 2)

        # Runtime: protect, search, open; tampering and record substitution fail closed.
        with Engine(config("PQCA_PY_RT", required=["AES-256-CTR", "ML-DSA-65", "HMAC-SHA512"], service_name=service)) as engine:
            row = uuid7()
            stored = engine.protect_field("customers", "email", [row], b"Alice@Example.com", org_id=org)
            self.assertEqual(stored["key_label"], "py-contact")
            self.assertTrue(stored["blind_index"])
            q = engine.blind_index_query("customers", "email", "  ALICE@example.COM ", org_id=org)
            self.assertIn(stored["blind_index"], q)
            self.assertEqual(engine.open_field("customers", "email", [row], stored), b"Alice@Example.com")

            other = uuid7()
            with self.assertRaises(PqcaError):
                engine.open_field("customers", "email", [other], stored)
            tampered = dict(stored, signature=stored["signature"][:-2] + ("AA" if not stored["signature"].endswith("AA") else "BB"))
            with self.assertRaises(PqcaError) as e:
                engine.open_field("customers", "email", [row], tampered)
            self.assertNotIn("Alice", e.exception.message)
            with self.assertRaises(PqcaError) as e:
                engine.call("no_such_operation", {})
            self.assertEqual(e.exception.reason, "invalid_request")

            # The handle is shared by threads.
            results, errors = [], []

            def worker(i: int) -> None:
                try:
                    pk = [uuid7()]
                    v = engine.protect_field("customers", "email", pk, f"u{i}@example.com".encode(), org_id=org)
                    results.append(engine.open_field("customers", "email", pk, v))
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertEqual(sorted(results), sorted(f"u{i}@example.com".encode() for i in range(8)))

        with self.assertRaises(PqcaError) as e:
            engine.protect_field("customers", "email", ["x"], b"x")
        self.assertEqual(e.exception.reason, "closed")



VAULT_ADDR = os.environ.get("PQCA_TEST_VAULT_TLS_ADDR")
VAULT_TOKEN = os.environ.get("PQCA_TEST_VAULT_TOKEN")
VAULT_CA = os.environ.get("PQCA_TEST_VAULT_CA_FILE")


@unittest.skipUnless(
    HOST and PORT and PG_CA and VAULT_ADDR and VAULT_TOKEN and VAULT_CA,
    "PostgreSQL and a TLS-enabled OpenBao or Vault (PQCA_TEST_VAULT_TLS_ADDR, _TOKEN, _CA_FILE) not set",
)
class ProductionProfileWithVaultKv(unittest.TestCase):
    """The production profile end to end: key material in OpenBao KV over TLS, never in the
    database; the development store is refused."""

    def test_production_keys_in_vault_kv(self):
        role_env("PQCA_PY_POL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_PROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_RT", "pqca_rt", "rt-test-only")
        os.environ.update({"PQCA_PY_KV_ADDR": VAULT_ADDR, "PQCA_PY_KV_TOKEN": VAULT_TOKEN, "PQCA_PY_KV_CA_FILE": VAULT_CA})
        org, service = uuid7(), f"py-prod-{uuid7()[24:]}"

        def production(prefix: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["profile"] = "production"
            c["secrets"] = {"kind": "vault_kv", "env_prefix": "PQCA_PY_KV", "path_prefix": "pqc-agility-ci"}
            return c

        # The development store is refused in production.
        with self.assertRaises(PqcaError) as e:
            Engine(dict(config("PQCA_PY_RT", service_name=service), profile="production"))
        self.assertIn("development", e.exception.message)

        # A database connection without TLS is refused in production.
        os.environ["PQCA_PY_RT_REQUIRE_TLS"] = "false"
        with self.assertRaises(PqcaError) as e:
            Engine(production("PQCA_PY_RT", service_name=service))
        self.assertIn("REQUIRE_TLS", e.exception.message)
        os.environ["PQCA_PY_RT_REQUIRE_TLS"] = "true"

        with Provisioning(production("PQCA_PY_POL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(production("PQCA_PY_PROV")) as prov:
            b = prov.add_key_version("py-prod", actor(), org_id=org, ds_algorithm="ML-DSA-65",
                                     blind_index_algorithm="HMAC-SHA512")
            self.assertEqual(b["key_version"], 1)
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="accounts", column_name="iban",
                classification="sensitive_searchable", key_label="py-prod",
                blind_index_mode="standalone", normalization_rule="nfc_trim_lower",
            )
        with Engine(production("PQCA_PY_RT", service_name=service)) as engine:
            row = uuid7()
            stored = engine.protect_field("accounts", "iban", [row], b"DE89370400440532013000", org_id=org)
            self.assertEqual(engine.open_field("accounts", "iban", [row], stored), b"DE89370400440532013000")
            q = engine.blind_index_query("accounts", "iban", "de89370400440532013000", org_id=org)
            self.assertIn(stored["blind_index"], q)

        # A wrong token cannot read the key material: opening fails closed.
        os.environ["PQCA_PY_KV_TOKEN"] = "not-the-token"
        with Engine(production("PQCA_PY_RT", service_name=service)) as engine:
            with self.assertRaises(PqcaError):
                engine.open_field("accounts", "iban", [row], stored)


@unittest.skipUnless(
    HOST and PORT and PG_CA and VAULT_ADDR and VAULT_TOKEN and VAULT_CA,
    "PostgreSQL and OpenBao with the database secrets engine not set",
)
class ProductionProfileWithDynamicDatabaseUsers(unittest.TestCase):
    """No database password anywhere: each handle's database user is issued by the OpenBao
    database secrets engine (60-second lease), renewed transparently, with key material in KV."""

    def test_dynamic_database_users(self):
        for prefix in ("PQCA_PY_DPOL", "PQCA_PY_DPROV", "PQCA_PY_DRT"):
            role_env(prefix, "", "")
            del os.environ[f"{prefix}_USER"]
            del os.environ[f"{prefix}_PASSWORD"]
        for prefix in ("PQCA_PY_KV", "PQCA_PY_DBC"):
            os.environ.update({f"{prefix}_ADDR": VAULT_ADDR, f"{prefix}_TOKEN": VAULT_TOKEN, f"{prefix}_CA_FILE": VAULT_CA})
        org, service = uuid7(), f"py-dyn-{uuid7()[24:]}"

        def production(prefix: str, role: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["profile"] = "production"
            c["database"] = {
                "kind": "postgresql", "env_prefix": prefix, "authentication": "vault_dynamic",
                "credentials": {"env_prefix": "PQCA_PY_DBC", "role": role},
            }
            c["secrets"] = {"kind": "vault_kv", "env_prefix": "PQCA_PY_KV", "path_prefix": "pqc-agility-ci"}
            return c

        with Provisioning(production("PQCA_PY_DPOL", "pqca-policy")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(production("PQCA_PY_DPROV", "pqca-provisioning")) as prov:
            prov.add_key_version("py-dyn", actor(), org_id=org, ds_algorithm="ML-DSA-65")
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="mrn",
                classification="sensitive", key_label="py-dyn",
            )
        with Engine(production("PQCA_PY_DRT", "pqca-runtime", service_name=service, cache={"key_ttl_seconds": 0})) as engine:
            row = uuid7()
            stored = engine.protect_field("patients", "mrn", [row], b"MRN-0001", org_id=org)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")
            # After two thirds of the lease the pool retires its connections and the next ones use
            # newly issued credentials; the old user is revoked when its lease ends.
            time.sleep(45)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")
            stored2 = engine.protect_field("patients", "mrn", [uuid7()], b"MRN-0002", org_id=org)
            self.assertEqual(stored2["key_label"], "py-dyn")

        # A role the secrets engine does not have is refused.
        with self.assertRaises(PqcaError):
            with Engine(production("PQCA_PY_DRT", "no-such-role", service_name=service)) as engine:
                engine.protect_field("patients", "mrn", [uuid7()], b"x", org_id=org)


@unittest.skipUnless(HOST and PORT and AWS_SM, "PostgreSQL and the Secrets Manager emulator not set")
class KeysInAwsSecretsManager(unittest.TestCase):
    """Key material in AWS Secrets Manager (moto emulator, plain HTTP, so the development profile);
    the production profile refuses a plain-HTTP endpoint."""

    def test_keys_in_secrets_manager(self):
        role_env("PQCA_PY_SPOL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_SPROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_SRT", "pqca_rt", "rt-test-only")
        os.environ.update({
            "PQCA_PY_SM_REGION": "eu-west-2", "PQCA_PY_SM_ENDPOINT": AWS_SM,
            "PQCA_PY_SM_ALLOW_PLAIN_HTTP": "true",
            "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "emulator-only",
        })
        org, service = uuid7(), f"py-sm-{uuid7()[24:]}"

        def with_sm(prefix: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["secrets"] = {"kind": "aws_secrets_manager", "env_prefix": "PQCA_PY_SM", "name_prefix": "pqc-agility-ci/"}
            return c

        with self.assertRaises(PqcaError) as e:
            Engine(dict(with_sm("PQCA_PY_SRT", service_name=service), profile="production"))
        self.assertIn("plain HTTP", e.exception.message)

        with Provisioning(with_sm("PQCA_PY_SPOL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(with_sm("PQCA_PY_SPROV")) as prov:
            prov.add_key_version("py-sm", actor(), org_id=org, ds_algorithm="ML-DSA-65")
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="mrn",
                classification="sensitive", key_label="py-sm",
            )
        with Engine(with_sm("PQCA_PY_SRT", service_name=service)) as engine:
            row = uuid7()
            stored = engine.protect_field("patients", "mrn", [row], b"MRN-0001", org_id=org)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")


class SansIoCore(unittest.TestCase):
    """The sans-I/O core: keys resolved by the application, no database."""

    def test_fields_blind_indexes_log_fields_and_release(self):
        b = {"org_id": uuid7(), "key_label": "py-core", "key_version": 1}
        enc = {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
               "key_b64": base64.b64encode(secrets.token_bytes(32)).decode()}
        auth = {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                "secret_b64": base64.b64encode(secrets.token_bytes(64)).decode()}
        bi = [{"binding": b, "status": "active", "algorithm": "HMAC-SHA256",
               "key_b64": base64.b64encode(secrets.token_bytes(32)).decode()}]
        with self.assertRaises(PqcaError) as e:
            Core({"config_version": 1, "profile": "development", "io": "rust"})
        self.assertIn("engine form", e.exception.message)
        with Core({"config_version": 1, "profile": "development", "io": "native"}) as core:
            keys = core.import_field_keys(enc, auth, bi)
            row = [uuid7()]
            v = core.protect_field(keys, "patients", "mrn", row, b"MRN-0001", normalized_for_index="mrn-0001")
            self.assertEqual(core.open_field(keys, "patients", "mrn", row, v), b"MRN-0001")
            self.assertEqual(core.blind_indexes(keys, "patients", "mrn", "mrn-0001"),
                             [base64.b64decode(v["blind_index_b64"])])
            with self.assertRaises(PqcaError) as e:
                core.open_field(keys, "patients", "mrn", [uuid7()], v)
            self.assertEqual(e.exception.reason, "mac_invalid")

            log_id = uuid7()
            lv = core.protect_log_field(keys, "api", "email", log_id, b"a@b.example")
            self.assertEqual(core.open_log_field(keys, "api", "email", log_id, lv), b"a@b.example")

            # Calls from several threads share the handle.
            results = []
            def work():
                results.append(core.open_field(keys, "patients", "mrn", row, v))
            threads = [threading.Thread(target=work) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results, [b"MRN-0001"] * 8)

            self.assertTrue(core.release_keys(keys))
            with self.assertRaises(PqcaError) as e:
                core.open_field(keys, "patients", "mrn", row, v)
            self.assertEqual(e.exception.reason, "key_not_found")


class ProviderForm(unittest.TestCase):
    """Single primitives through the core handle (for a native backend running auto)."""

    def test_kem_signature_mac_digest(self):
        with Core({"config_version": 1, "profile": "development"}) as core:
            sk, pk = core.generate_key("X25519MLKEM768")
            ct, ss = core.kem_encapsulate("X25519MLKEM768", pk)
            self.assertEqual(core.kem_decapsulate("X25519MLKEM768", sk, ct), ss)
            self.assertEqual(len(ss), 64)
            sk, pk = core.generate_key("MLDSA65-Ed25519-SHA512")
            sig = core.sign("MLDSA65-Ed25519-SHA512", sk, b"message")
            self.assertTrue(core.verify("MLDSA65-Ed25519-SHA512", pk, b"message", sig))
            self.assertFalse(core.verify("MLDSA65-Ed25519-SHA512", pk, b"other", sig))
            self.assertEqual(len(core.mac("HMAC-SHA512", secrets.token_bytes(64), b"d")), 64)
            self.assertEqual(core.digest("SHA-256", b"abc").hex()[:8], "ba7816bf")
            self.assertEqual(len(core.random_bytes(16)), 16)
            with self.assertRaises(PqcaError) as e:
                core.generate_key("Ed25519")
            self.assertEqual(e.exception.reason, "algorithm_not_served")



def _b64s(b: bytes) -> str:
    return base64.b64encode(b).decode()


class SansIoWireAndModeC(unittest.TestCase):
    """Wire envelopes and Mode C subject fields through the core handle."""

    def test_wire_and_subject_fields(self):
        with Core({"config_version": 1, "profile": "development"}) as core:
            sender, receiver = uuid7(), uuid7()
            ds_sk, ds_pk = core.generate_key("ML-DSA-65")
            kem_sk, kem_pk = core.generate_key("ML-KEM-768")
            sb = {"org_id": sender, "key_label": "pay-sign", "key_version": 1}
            rb = {"org_id": receiver, "key_label": "pay-in", "key_version": 1}

            def recipient(private: bool) -> dict:
                e = {"binding": rb, "status": "active", "cipher": "AES-256-CTR", "mode": "kem",
                     "algorithm": "ML-KEM-768", "public_key_b64": _b64s(kem_pk)}
                if private:
                    e["private_key_b64"] = _b64s(kem_sk)
                return e

            def signer(secret: bool) -> dict:
                a = {"binding": sb, "status": "active", "algorithm": "ML-DSA-65",
                     "public_key_b64": _b64s(ds_pk)}
                if secret:
                    a["secret_b64"] = _b64s(ds_sk)
                return a

            out_keys = core.import_wire_keys(signer(True), recipient(False))
            in_keys = core.import_wire_keys(signer(False), recipient(True))
            now = int(time.time() * 1000)
            header = {"channel": "b2b", "sender_org_id": sender, "receiver_org_id": receiver,
                      "signer_key_label": "pay-sign", "signer_key_version": 1,
                      "recipient_key_label": "pay-in", "recipient_key_version": 1,
                      "message_id": uuid7(), "endpoint": "POST /v1/payments", "timestamp_epoch_ms": now}
            payload = json.dumps({"amount": "10.00"}).encode()
            env = core.seal_wire(out_keys, header, payload)
            self.assertEqual(core.parse_wire(env)["signer_key_label"], "pay-sign")
            opened = core.open_wire(in_keys, env, receiver, "b2b", now, 300_000, endpoint="POST /v1/payments")
            self.assertEqual(opened["payload"], payload)
            with self.assertRaises(PqcaError) as e:
                core.open_wire(in_keys, env, receiver, "b2b", now, 300_000, message_id_seen=True)
            self.assertEqual(e.exception.reason, "replay_detected")

            pb = {"org_id": uuid7(), "key_label": "records", "key_version": 1}
            purpose = core.import_field_keys(
                {"binding": pb, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": pb, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            subject_key, _ = core.generate_key("AES-256-CTR")
            row, ds, sk_id = [uuid7()], uuid7(), uuid7()
            v = core.protect_subject_field(purpose, "records", "diagnosis", row, ds, sk_id, subject_key, b"flu")
            vid = core.verify_subject_field(purpose, "records", "diagnosis", row, ds, sk_id, v)
            self.assertEqual(core.decrypt_subject_field(vid, subject_key), b"flu")
            with self.assertRaises(PqcaError) as e:
                core.decrypt_subject_field(vid, subject_key)
            self.assertEqual(e.exception.reason, "not_verified")


class SansIoFiles(unittest.TestCase):
    """Files through the core handle: streamed sealing and verified opening."""

    def test_seal_and_open_streams(self):
        import io as _io
        with Core({"config_version": 1, "profile": "development"}) as core:
            b = {"org_id": uuid7(), "key_label": "docs", "key_version": 1}
            keys = core.import_field_keys(
                {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            for size in (0, 15, 4096, 4096 * 3 + 7):
                data = secrets.token_bytes(size)
                sealed = _io.BytesIO()
                info = core.seal_file(keys, uuid7(), _io.BytesIO(data), sealed, chunk_size=4096)
                self.assertEqual(int(info["plaintext_length"]), size)
                out = _io.BytesIO()
                self.assertEqual(core.open_file(keys, sealed, out), size)
                self.assertEqual(out.getvalue(), data)
            obj = bytearray(sealed.getvalue())
            obj[200] ^= 1
            with self.assertRaises(PqcaError):
                core.open_file(keys, _io.BytesIO(bytes(obj)), _io.BytesIO())


@unittest.skipUnless(HOST and PORT, "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set")
class EngineModeCAndWire(unittest.TestCase):
    """Mode C subject fields and wire envelopes through the engine form (Rust adapters do the I/O)."""

    def test_subject_fields_and_wire_between_two_organizations(self):
        role_env("PQCA_PY_WPROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_WRT", "pqca_rt", "rt-test-only")
        sender, receiver, service = uuid7(), uuid7(), f"py-w-{uuid7()[24:]}"
        with Provisioning(config("PQCA_PY_WPROV")) as prov:
            prov.add_key_version("py-subj", actor(), org_id=sender, subject_kek=True)
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="diagnosis",
                classification="sensitive", key_label="py-subj", data_subject_scope=True,
            )
            prov.add_key_version("py-out", actor(), org_id=sender)
            prov.add_key_version("py-in", actor(), org_id=receiver, kem_algorithm="ML-KEM-768")

        with Engine(config("PQCA_PY_WRT", service_name=service)) as engine:
            # Mode C: a per-subject key, verified before it is unwrapped.
            row, subject = [uuid7()], uuid7()
            v = engine.protect_subject_field("patients", "diagnosis", row, b"flu", subject, org_id=sender)
            self.assertEqual(engine.open_subject_field("patients", "diagnosis", row, v, subject), b"flu")
            with self.assertRaises(PqcaError):
                engine.open_subject_field("patients", "diagnosis", row, v, uuid7())

            # Each organization publishes its public keys and registers the other as a counterparty.
            sign_pub = engine.public_keys("py-out", 1, org_id=sender)
            kem_pub = engine.public_keys("py-in", 1, org_id=receiver)
            self.assertIsNotNone(sign_pub["signature"])
            self.assertEqual(kem_pub["encryption"]["kem_algorithm"], "ML-KEM-768")

        with Provisioning(config("PQCA_PY_WPROV")) as prov:
            to_receiver = prov.register_counterparty(receiver, "Receiver Bank", actor(), org_id=sender)
            prov.import_counterparty_keys(to_receiver, "py-in", 1, actor(), encryption=kem_pub["encryption"])
            prov.upsert_wire_channel_policy(
                actor(), org_id=sender, counterparty_id=to_receiver, channel="b2b", direction="outbound",
                signer_key_label="py-out", recipient_key_label="py-in", replay_window_seconds=300,
            )
            from_sender = prov.register_counterparty(sender, "Sender Bank", actor(), org_id=receiver)
            prov.import_counterparty_keys(from_sender, "py-out", 1, actor(), signature=sign_pub["signature"])
            prov.upsert_wire_channel_policy(
                actor(), org_id=receiver, counterparty_id=from_sender, channel="b2b", direction="inbound",
                signer_key_label="py-out", recipient_key_label="py-in", replay_window_seconds=300,
            )

        with Engine(config("PQCA_PY_WRT", service_name=service)) as engine:
            message_id = uuid7()
            env = engine.seal_wire("b2b", sender, b'{"amount":"10.00"}', counterparty_id=to_receiver,
                                   message_id=message_id, endpoint="POST /v1/payments")
            opened = engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/payments")
            self.assertEqual(opened["payload"], b'{"amount":"10.00"}')
            self.assertEqual((opened["sender_org_id"], opened["message_id"]), (sender, message_id))
            with self.assertRaises(PqcaError) as e:
                engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/payments")
            self.assertEqual(e.exception.reason, "replay_detected")
            with self.assertRaises(PqcaError) as e:
                engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/refunds")
            self.assertEqual(e.exception.reason, "context_mismatch")


if __name__ == "__main__":
    unittest.main()
