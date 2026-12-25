/*
 * PQC Agility library: C ABI (crate pqc-agility-ffi). Apache-2.0.
 * Design notes (handles, strings, fork, and what was learned from UniFFI): the crate's DESIGN.md.
 *
 * Four kinds of handle, each driven by named operations with JSON requests and responses, so
 * new operations never change this ABI. Every handle also answers "operations" with
 * {"abi": "MAJOR.MINOR", "operations": [...]}, its list below; any other name is refused.
 *   - engine (the Rust adapters perform I/O): protect_field, open_field, blind_index_query,
 *     protect_subject_field, open_subject_field, seal_wire, open_wire, public_keys,
 *     invalidate_counterparty, clear_wire_cache; rotation batches: rotate_batch, validate_batch,
 *     count_subject_values
 *   - provisioning: add_key_version, change_key_status, upsert_field_policy, assign_profile,
 *     evaluate_policy, list_actions, set_action_state, verify_audit_chain, export_cbom,
 *     register_counterparty, set_counterparty_status, import_counterparty_keys,
 *     upsert_wire_channel_policy; rotation
 *     jobs: plan_rotation, approve_rotation, start_rotation, cancel_rotation, record_checks,
 *     complete_validation, cut_over; signed audit checkpoints: write_checkpoint, checkpoints,
 *     generate_checkpoint_key
 *   - erasure (the erasure operator's database user): set_retention, record_trigger,
 *     release_retention, set_legal_hold, release_legal_hold, request_erasure, process_due,
 *     cancel_request, reinstate
 *   - core (sans-I/O: the host performs I/O and passes resolved keys): import_field_keys,
 *     import_wire_keys, release_keys, protect_field, open_field, blind_indexes,
 *     protect_log_field, open_log_field, protect_subject_field, verify_subject_field,
 *     decrypt_subject_field, parse_wire, seal_wire, open_wire; files: file_prefix_length,
 *     file_footer_length, seal_file_start, seal_file_chunk, seal_file_finish, open_file_start,
 *     open_file_chunk, file_chunk_location, file_chunks_for_range, verify_file_start,
 *     verify_file_chunk, verify_file_finish, file_close; and the provider form (single
 *     primitives for native backends running auto): random_bytes, generate_key, digest, mac,
 *     mac_verify, encrypt, decrypt, kem_encapsulate, kem_decapsulate, sign, verify
 *
 * Status codes: PQCA_OK; PQCA_ERROR (*error_json = {"reason", "message", "correlation_id"});
 * PQCA_INVALID_ARGUMENT (null pointer or text that is not UTF-8).
 *
 * Requests are JSON objects (strict: a name twice in one object is refused). A field the
 * operation does not read is refused before the operation runs, with reason "invalid_request"
 * and message "request: unknown key <name>" (of several, the smallest name by bytes).
 *
 * Handles are numbers, not pointers; 0 is never a handle and numbers are never reused. A closed
 * or unknown handle is refused with reason "closed", another kind's handle with
 * "invalid_handle", and a handle opened before fork() and used in the child with "forked";
 * closing it in the child releases nothing the parent uses (a core handle's keys are wiped from
 * the child's memory). Closing an unknown or closed handle does nothing.
 *
 * Strings: inputs are NUL-terminated UTF-8. Every string returned through an output pointer must
 * be released once with pqca_string_free, which wipes it first (responses may hold plaintext);
 * a pointer it did not return is ignored, and so is a second free until the address is reused.
 * Output pointers are set to NULL when nothing is returned.
 *
 * Threads: a handle may be used from several threads at once, and closed while calls run on it:
 * it is released when the last of them ends.
 *
 * The caller's remaining duties: string arguments point to NUL-terminated text, and output
 * arguments to writable storage, for the length of the call; each returned string is freed once.
 *
 * Database credentials come from the environment ({env_prefix}_PASSWORD_FILE or
 * {env_prefix}_PASSWORD), never from the configuration string.
 *
 * This file is the source of truth for the exported functions; a test in the crate checks that it
 * declares exactly the functions src/abi.rs exports, as reviewed in the crate's abi.txt.
 */
#ifndef PQC_AGILITY_H
#define PQC_AGILITY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI version: MINOR rises when a function is added; MAJOR when one is removed or changed. The
 * operations named in JSON are not covered by these numbers. */
#define PQCA_ABI_MAJOR 2
#define PQCA_ABI_MINOR 0

#define PQCA_OK 0
#define PQCA_ERROR 1
#define PQCA_INVALID_ARGUMENT 2

typedef uint64_t pqca_engine;
typedef uint64_t pqca_provisioning;
typedef uint64_t pqca_erasure;
typedef uint64_t pqca_core;

/* The library version (static; do not free). */
const char *pqca_version(void);

/* The library's PQCA_ABI_MAJOR: a binding built for another major version must not use it. */
int pqca_abi_major(void);

/* Engine (runtime role of one service). */
int pqca_engine_open(const char *config_json, pqca_engine *out, char **error_json);
void pqca_engine_close(pqca_engine engine);
int pqca_engine_call(pqca_engine engine, const char *operation, const char *request_json,
                     char **response_json, char **error_json);

/* Provisioning (provisioning or policy administration role). */
int pqca_provisioning_open(const char *config_json, pqca_provisioning *out, char **error_json);
void pqca_provisioning_close(pqca_provisioning handle);
int pqca_provisioning_call(pqca_provisioning handle, const char *operation,
                           const char *request_json, char **response_json, char **error_json);

/* Retention-aware erasure (erasure operator role). */
int pqca_erasure_open(const char *config_json, pqca_erasure *out, char **error_json);
void pqca_erasure_close(pqca_erasure handle);
int pqca_erasure_call(pqca_erasure handle, const char *operation, const char *request_json,
                      char **response_json, char **error_json);

/* Sans-I/O core: no database, network, file, or clock access. Key sets imported with
 * import_field_keys are held under an opaque keys_id until release_keys or pqca_core_close, which
 * wipe them. */
int pqca_core_open(const char *config_json, pqca_core *out, char **error_json);
void pqca_core_close(pqca_core core);
int pqca_core_call(pqca_core core, const char *operation, const char *request_json,
                   char **response_json, char **error_json);

/* Wipes and frees a string returned by this library, once (NULL and foreign pointers are ignored). */
void pqca_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* PQC_AGILITY_H */
