# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

zerohour is an integration spike exploring how [zerolease](https://github.com/ceejbot/zerolease) (a lease-based credential vault) could serve as the credential backend for [Zeroclaw](https://github.com/zeroclaw-labs/zeroclaw) (a Rust AI agent orchestration platform). It replaces static credential storage with per-request, lease-based credential acquisition that zeroizes and revokes on drop.

## Build Commands

This project uses [just](https://github.com/casey/just) as a command runner (recipes in `.justfile`):

```bash
just test          # Run all unit tests using cargo-nextest
just fmt           # Run nightly formatter (cargo +nightly fmt)
just ci            # Run test + fmt + clippy + doc tests
just setup         # Install required tools (cargo-nextest, tomato, semver-bump, nightly)
```

To run a single test: `cargo nextest run <test_name>`

To run the spike demo:
```bash
export ZEROLEASE_SPIKE_KEY=$(openssl rand -hex 32)
cargo run -p zerohour-spike
```

## Workspace Structure

Two crates in a Cargo workspace (edition 2024, resolver 3):

- **`zerohour-provider`** — Reusable library. The `CredentialProvider` trait and `CredentialGuard` type that could ship as a standalone crate.
- **`zerohour-spike`** — Runnable demo. Stands up an in-process zerolease vault and exercises the full credential lifecycle with a simulated Jira tool.

## Architecture

The core abstraction is `CredentialProvider` (async trait):
- Tools call `provider.acquire(CredentialRequest)` at execution time — no credentials stored on tool structs.
- Returns a `CredentialGuard` wrapping `secrecy::SecretString`. Non-Clone, non-Serializable by design.
- Guard exposes the secret only through a closure: `guard.expose(|secret| { ... })`.
- On drop, the guard zeroizes memory and sends the lease ID over an mpsc channel for background revocation by a tokio task.

`ProviderError` is intentionally vague (Unavailable, ConnectionFailed, InvalidUtf8) to avoid leaking vault internals.

`ZeroleaseProvider` connects to a zerolease vault over Unix domain sockets, creating per-request vault connections (spike pattern; production would pool).

## Conventions

- **Rust edition 2024** (nightly required for formatting)
- `.unwrap()` is denied via clippy lint — use `?` or explicit error handling
- `unsafe` code is denied
- Formatter config in `.rustfmt.toml`: max width 120, module-level import granularity, std/external/crate grouping
