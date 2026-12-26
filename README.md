# Pubky Dispatch

Pubky Dispatch is an inbox and coordination service for Pubky identities. One Dispatch can serve many identities. Each identity names its current Dispatch in its signed `identity.json`.

An identity's apps read signed, encrypted messages from one ordered feed. They share records and use claims to agree on which app acts on an obligation and to record the outcome of each attempt.

The Dispatch cannot read message contents or shared record values. Each protocol defines its own scopes, message kinds and collections. The first such protocol, [Paykit](https://github.com/pubky/paykit-rs), handles payments between Pubky identities.

> **Status:** in development, and not yet safe for real keys or funds. [`docs/known-issues.md`](docs/known-issues.md) lists the known issues and what will still change.

## What the Dispatch does

- **Inbox** messages arrive in envelopes sealed to the recipient apps' current receive keys. Each app tracks its position in the feed with a cursor.
- **Admission** allows peers kept by a managing app, peers with a reply grant and holders of an invite code to send messages. An app can grant a reply when it writes to a peer or invites one to write first. An identity can also let strangers ask to connect. Deny lists, quotas and per-sender shares limit what each sender can do.
- **Claims and shared records** change in batches of signed operations. The Dispatch applies each batch in full or rejects it. It signs the head of the identity's hash chain and a transition proof for each operation it adds to the chain.
- **The directory** serves the latest `identity.json`, current app records, receive keys and key bundles.
- **Identity management** covers enrollment, app approval and revocation, handover to another signer and account erasure.
- **[Recovery after provider loss](spec/spec.md#126-provider-loss-o-unreachable-or-hostile)** lets an identity resume at a new Dispatch if the old provider is unavailable or untrusted. The service does not yet support [cooperative moves](spec/spec.md#125-moving-to-another-provider-cooperative) between providers.
- **Push notifications** use signed webhooks with no message content. Each app registers its own push relay.

Apps rely on the Dispatch for ordering, time, availability and delivery. Operators must make each write durable before acknowledging it and must never resume service from a restored backup.

## Specification

- The [specification](spec/spec.md) defines behaviour.
- The [wire format](spec/wire-format.md) defines encodings, signatures, records, operations, the HTTP API, push, limits, export and import.
- [Account binding](spec/account-binding.md) covers account discovery, enrollment intent and retry association.
- Every implementation must reproduce the [test vectors](spec/vectors/) byte for byte.

To embed Dispatch, start with the [app host guide](docs/app-host-guide.md) or the
[signer host guide](docs/signer-host-guide.md).

## Repository layout

| Path | What it is |
|---|---|
| `crates/pubky-dispatch-core` | Shared formats, encodings, signatures and verification. |
| `crates/pubky-dispatch-client` | Client library for apps that act for an identity. |
| `crates/pubky-dispatch-signer` | Identity management for the signer that holds the identity key. |
| `crates/pubky-dispatch-signer-ffi` | Kotlin and Swift bindings for the signer, generated with UniFFI. |
| `crates/pubky-dispatch-store-sqlite` | Optional encrypted SQLite implementation of `StateStore` for hosts. |
| `crates/pubky-dispatch` | Dispatch service, including storage, the HTTP API and operations. |
| `crates/pubky-dispatch-harness` | Tests that compare client and signer flows against the service and a scripted Dispatch. |

## Running

```sh
cargo run -p pubky-dispatch -- --config config.example.toml
docker build -t pubky-dispatch .
```

[`docs/configuration.md`](docs/configuration.md) describes the configuration file, the container image, the health endpoints and the metrics.

## Building

You need Rust 1.91.1 or later.

```sh
cargo build --workspace
cargo test --workspace
```

Before a pull request, run the same checks as CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

## License

MIT. See [LICENSE](LICENSE).
