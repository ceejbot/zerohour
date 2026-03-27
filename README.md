# zerohour

An integration spike exploring how [zerolease](https://github.com/ceejbot/zerolease) (a lease-based credential vault) could serve as the credential backend for [Zeroclaw](https://github.com/zeroclaw-labs/zeroclaw) (a Rust AI agent orchestration platform).

## The problem

Zeroclaw's current credential model is static: secrets are decrypted from config at startup into plain `String` fields on tool structs, where they live for the entire process lifetime. A `JiraTool` holds `api_token: String` from construction until process exit. There are no leases, no domain scoping, no per-request resolution, no zeroize-on-drop, and no credential access audit trail.

This means a compromised or misbehaving tool has unrestricted, permanent access to every credential it was configured with.

## The proposal

Replace static credential fields with a `CredentialProvider` trait that tools call at execution time. Instead of storing an API token forever, a tool asks the provider for a credential scoped to a specific domain, receives a guard that zeroizes and revokes on drop, and uses the credential only for the duration of that single tool call.

## What the spike demonstrates

The spike stands up an in-process zerolease vault and runs a simulated Jira tool through the full credential lifecycle:

```
$ export ZEROLEASE_SPIKE_KEY=$(openssl rand -hex 32)
$ cargo run -p zerohour-spike
```

**Step 1 — Admin stores a secret.** A Jira API token is stored in the vault, encrypted at rest.

**Step 2 — Tool acquires credential per-request.** The `JiraTool` has no credential fields — just a `base_url`. At execution time, it calls `provider.acquire()` with the secret name, target domain, and agent identity. The vault checks policy, creates a 15-minute lease scoped to `*.atlassian.net`, and returns the secret wrapped in a `CredentialGuard`. When the guard drops at the end of `execute()`, the secret is zeroized from memory and the lease is revoked.

**Step 3 — Domain scoping.** Attempting to use the Jira token against `github.com` is denied at the vault level. The policy only grants access for `*.atlassian.net`.

**Step 4 — Agent identity.** A `rogue-agent` attempting to access the same secret is denied. The policy only grants access to `jira-agent`.

**Step 5 — Guard semantics.** The `CredentialGuard` redacts the secret in `Debug` output, exposes the value only through a closure (`expose(|secret| { ... })`), and triggers lease revocation on drop.

## Structure

```
crates/
  zerohour-provider/     # Reusable library
    src/
      provider.rs        # CredentialProvider trait + CredentialRequest
      credential.rs      # CredentialGuard (zeroize-on-drop, revoke-on-drop)
      zerolease_provider.rs  # Implementation backed by VaultClient over UDS
      error.rs           # ProviderError (does not leak vault internals)
  zerohour-spike/        # Runnable demo
    src/
      tool.rs            # Simulated Zeroclaw Tool trait + JiraTool
      main.rs            # Full lifecycle demo
```

`zerohour-provider` is the piece that could ship as a standalone crate. `zerohour-spike` is the proof-of-concept.

## Key design decisions

**CredentialProvider trait over hook-based injection.** Zeroclaw's `before_tool_call` hook can intercept tool calls, but it passes credentials through untyped `serde_json::Value` — impossible to zeroize, fragile arg name conventions. The trait gives tools typed, scoped, auditable credential access.

**Per-request acquisition over config-level swap.** Replacing Zeroclaw's `SecretStore` backend with zerolease would add audit logging, but credentials would still be decrypted at startup into static strings. Per-request acquisition is the only approach that gets time-bounding and domain scoping.

**Revoke-on-drop via background channel.** The `CredentialGuard` sends the lease ID over an mpsc channel on drop. A background tokio task handles revocation asynchronously. If revocation fails, the lease expires on its own via TTL — defense in depth.

## What Zeroclaw would need to adopt this

**Non-breaking:**

1. Add `CredentialProvider` trait to `src/credentials.rs`
2. Ship a `StaticProvider` that wraps today's behavior (returns pre-loaded plaintext) — nothing breaks
3. Pass the provider through runtime context to tools that opt in

**Breaking (major version):**

4. Add `ToolContext` parameter to `Tool::execute()` carrying the provider, agent identity, and request ID
5. Replace plaintext credential fields in tools (`api_token: String`) with `CredentialRef` (secret name + target domain), resolved through the provider at execution time
6. Use `secrecy::SecretString` for any credential that passes through memory

**Plugin system:**

7. Map WASM `PluginPermission::HttpClient` (currently boolean) to domain scopes via zerolease's `DomainScope`

## License

Apache-2.0
