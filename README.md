# VaultGuard — Secret Masker & Local AES-256-GCM Encryption for Obsidian

Protect sensitive API keys, database URLs, JWTs, and private notes inside your Obsidian vault — **100% locally** with zero cloud dependencies.

## Free Features
- **Instant Note Secret Scanner:** Detects AWS keys, Stripe live keys, OpenAI tokens, GitHub PATs, database URIs, JWTs, and private key blocks in Markdown notes.
- **1-Click Safe Redaction:** Replaces leaked secrets in-place with `[REDACTED:rule-id]` while keeping your Markdown structure intact.

## Optional Pro Features ($9 Lifetime — One-Time Purchase)
- **AES-256-GCM Local Block Encryption:** Encrypt & decrypt sensitive note blocks with PBKDF2-SHA256 (`120,000` iterations) using your own passphrase — stored as clean Markdown comments (`<!--VAULTGUARD:...-->`).
- **Full Vault Secret Audit:** Scan every Markdown note across your vault in seconds.
