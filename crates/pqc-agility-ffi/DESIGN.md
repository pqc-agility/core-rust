# C ABI design notes: what we learned from UniFFI

The C ABI (`include/pqc_agility.h`, version 2.0) is how Python, PHP, and later languages call the Rust core. Before
version 2.0 we studied [UniFFI](https://github.com/mozilla/uniffi-rs), Mozilla's generator of foreign-language
bindings for Rust (version 0.33.0, November 2026), to see what a widely used Rust boundary does about memory safety.
This note records what we took from it, where we chose differently, and the limits both share.

## Why we did not adopt UniFFI

UniFFI generates bindings for Kotlin, Swift, Python, and Ruby, and others maintain bindings for C#, Go, Dart,
JavaScript, and more. It is a good choice when a project wants typed, generated APIs in those languages.

We kept our own C ABI for three reasons:
* **PHP.** UniFFI has no PHP bindings, and PHP is one of our first two packages (PHP FFI).
* **A small, stable surface.** Every operation is a JSON request through one `call` function per handle kind:
  15 functions in all (`abi.txt`). Any language with a C FFI can call them without generated code, and a new
  operation adds no function.
* **One contract for every language.** The header and `abi.txt` are the contract; CI checks that they match the
  library's exports, and each package tests its declarations against the header.

## What we took from UniFFI

| UniFFI | Our C ABI |
| :--- | :--- |
| Each call clones the object's reference count, so the object lives until the call returns. | Each call takes its own `Arc` from the handle table, so closing a handle while other threads call it is safe: it is released when the last call ends. |
| `0` is reserved as the invalid handle. | `0` is never issued; passing it is refused. |
| The generated Python bindings check at load that they match the library (a contract version and a checksum per function), unless the checks are turned off. | `pqca_abi_major()` is checked when a package loads; a library with another major version is refused. |
| Panics are caught with `catch_unwind` and returned as an unexpected error. | Every exported function runs inside `catch_unwind`; library code also denies panics through Clippy lints, and release builds unwind (a panic set to abort could not be caught). |

## Where we go further

* **Handles are checked numbers, not pointers.** In UniFFI an object handle is the object's `Arc` pointer cast to
  a 64-bit number; Rust trusts it, and safety rests on the generated code using it correctly. Our handles are numbers
  that name entries in a table the library owns (`src/registry.rs`, no `unsafe` code). A closed, unknown,
  invented, or other-kind handle is refused with an error (`closed`, `invalid_handle`) instead of reaching memory.
  Numbers are never reused.
* **fork().** After a fork, a child gets fresh tables. The parent's handles answer `forked` there, closing them
  releases nothing the parent uses, and inherited core keys are wiped from the child's memory. UniFFI's
  documentation does not discuss fork.
* **Strings.** The library records every string it returns; `pqca_string_free` frees only those, wipes them, and
  ignores any other pointer.
* **Checks.** The boundary is tested under Miri, ThreadSanitizer, AddressSanitizer, and LeakSanitizer, and fuzzed
  with random sequences of opens, calls, closes, and frees (`fuzz/fuzz_targets/c_abi.rs`).

## Limits both share, and what we do about them

A C boundary cannot check everything a caller passes. These limits apply to UniFFI's generated code and to our
packages alike:

* **Pointers from the caller.** Request strings must be NUL-terminated UTF-8, and output arguments must point to
  writable storage. The library cannot verify a pointer it is given. Our packages make every call through one
  wrapper, and the fuzz target exercises the functions directly.
* **Freeing a returned string once.** A second free is ignored only until the allocator reuses the address, so each
  string must be freed exactly once. Both packages free in a single place, right after copying the result.
* **Object lifetime in garbage-collected languages.** UniFFI's Python bindings free in `__del__`; its Kotlin
  bindings ask for an explicit `close()`. Our packages offer `close()` (and `with` in Python), with a finalizer as a
  backstop; copies, pickling, cloning, and serialising of handles are refused.

## Where UniFFI is stronger

* **Typed APIs.** Generated Kotlin and Swift types are checked by the compiler; our JSON requests are checked at
  runtime (strict schemas, unknown keys refused), and each call pays for encoding the JSON.
* **Async and callbacks.** UniFFI supports Rust futures and foreign implementations of Rust traits. Our calls are
  blocking; packages run them on their own threads or worker processes.
* **Reach.** One definition gives bindings in many languages; we write each package by hand.

If a future language package would benefit from typed, generated APIs, UniFFI remains an option for it. The checked
handle table would stay underneath.

## References

* UniFFI: [repository](https://github.com/mozilla/uniffi-rs);
  [object references](https://mozilla.github.io/uniffi-rs/latest/internals/object_references.html);
  [lifting and lowering](https://mozilla.github.io/uniffi-rs/latest/internals/lifting_and_lowering.html);
  [Rust calls and panics](https://mozilla.github.io/uniffi-rs/latest/internals/rust_calls.html).
