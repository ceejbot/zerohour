//! zerohour-provider: a `CredentialProvider` trait for AI agent tools.
//!
//! Instead of storing credentials as static `String` fields for the
//! process lifetime, tools call `provider.acquire()` at execution time
//! and receive a `CredentialGuard` that is time-bounded, domain-scoped,
//! and zeroized on drop.
//!
//! The `ZeroleaseProvider` implementation connects to a zerolease vault
//! server over UDS. Other backends (static config, HashiCorp Vault, etc.)
//! can implement the same trait.

pub mod credential;
pub mod error;
pub mod provider;
pub mod zerolease_provider;

pub use credential::CredentialGuard;
pub use error::ProviderError;
pub use provider::{CredentialProvider, CredentialRequest};
pub use zerolease_provider::ZeroleaseProvider;
