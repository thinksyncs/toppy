# Audit logging: operations and threat model notes

This note covers how audit logs are written, verified, and optionally shipped.

## Local audit log

- Format: JSONL with a hash chain per entry.
- Location (default): `~/.local/share/toppy/audit.jsonl`.
- Override (highest priority):
  1. `TOPPY_AUDIT_LOG`
  2. `audit_log_path` in `config.toml`

## Optional HMAC signing

- Configure `TOPPY_AUDIT_SIGNING_KEY` or `audit_signing_key`.
- Each entry includes a signature over the entry hash (HMAC-SHA256).
- Verification requires the same key:
  - `toppy audit verify --signing-key <key>`

### Key management guidance

- Store the signing key in a secret manager or restricted env var.
- Rotate keys by switching to a new log file path.
- Keep keys out of shell history or shared config files.

## Optional remote shipping

- Configure `TOPPY_AUDIT_SHIP_URL` or `audit_ship_url`.
- Optional `TOPPY_AUDIT_SHIP_TOKEN` / `audit_ship_token` (Bearer).
- Optional `TOPPY_AUDIT_SHIP_TIMEOUT` / `audit_ship_timeout_secs` (seconds; default 3).
- Optional `TOPPY_AUDIT_SHIP_RETRIES` (default 2).
- Optional `TOPPY_AUDIT_SHIP_BACKOFF_MS` (default 250).
- Optional `TOPPY_AUDIT_SHIP_BATCH_SIZE` for `toppy audit ship` replay (default 100).

### Delivery and recovery

When a destination is configured, the CLI records a pending marker after local append and before sending. Live delivery sends one JSON object at a time. A full replay with `toppy audit ship` first marks the selected log for delivery, then sends JSON arrays in sequence order. Use `toppy audit ship --pending` after a restart to drain only that destination's outstanding entries. The next live append also retries pending entries. There is no background service. The replay result is a separate event on the configured audit log. A successful replay sends this event through normal live delivery. A failed replay queues its result for later, preserving sequence continuity without immediately repeating a failed request. The replay count excludes this new event.

The sibling directory `<log>.outbox-<SHA-256 of exact URL>` contains empty markers keyed by sequence and a digest of the serialized entry. It holds no second copy of events, URL or bearer token. On Unix the directory must be private and owned by the log owner. Keep the log and its outbox together and drain before rotation. Changing the URL selects a different queue. Restore the former URL to drain the original queue only to the intended receiver.

A process lock serializes drains. Missing or changed log records stop delivery with markers retained. Only an affirmative acknowledgement permits removal. A crash after server commit and before removal can duplicate a request. A crash between append and enqueue, a full disk, or a failed enqueue can leave a log record without a marker. Inspect errors and perform explicit full replay when recovery requires it. The transport is synchronous. Each drain reads the local log into memory, so bound log size and provision space for the markers. The outbox does not coordinate multiple writers to a log.

### Receiver protocol

1. Authenticate the sender before accepting a body. Use HTTPS and a separate durable chain head per authenticated log. Do not route requests by an untrusted event field. The client does not follow redirects.
2. Limit the body to 8 MiB. Use `toppy_core::audit::validate_delivery` with the last committed `AuditHead` and the configured signing key. The first entry starts at sequence 1. Any skipped interval needs an explicitly verified predecessor. For a signed chain every entry must verify. For an unsigned chain pass no key. Reject mismatched signatures, sequence gaps and digest changes.
3. Deduplicate per sender and log using entry sequence and hash. The client includes an `Idempotency-Key` equal to the SHA-256 of the request body. Recompute it and compare with stored results before validating against the current head. A replay may use different batch boundaries, so check any repeated prefix against already stored entries as well. Reject a different hash at a committed sequence. Validate only the new suffix against the current head.
4. Persist new entries, the head and the receipt atomically before returning success. Return the same receipt on an exact retry. Persisting these records is the receiver application's responsibility. A hash chain alone does not authenticate an unsigned sender.

A successful ship response needs a 2xx HTTP status and JSON with `ok` set to true. A successful remote verification needs `verified` set to true. An explicit false in either field fails the operation. Bodies above 16 KiB, empty replies and unstructured responses fail. Existing receivers sending only the relevant affirmative flag still work. Upgrade receivers that relied on a bare 2xx before rolling out this client.

For a bound receipt, return all three fields `count`, `last_seq` and `last_hash` for the submitted batch. If any of these fields is present, the client checks all three. `validate_delivery` returns an `AuditReceipt` with those fields. An optional short `message` is for display only. Never return credentials in a message.

## Optional remote verification

- Configure `TOPPY_AUDIT_VERIFY_URL` or pass `toppy audit remote-verify --url <url>`.
- Optional `TOPPY_AUDIT_VERIFY_TOKEN` (Bearer).
- Optional `TOPPY_AUDIT_VERIFY_TIMEOUT` (seconds; default 5).
- Optional `TOPPY_AUDIT_VERIFY_RETRIES` (default 2).
- Optional `TOPPY_AUDIT_VERIFY_BACKOFF_MS` (default 250).

`toppy audit remote-verify` submits the entire nonempty local chain as a JSON array under the same 8 MiB limit. The reply must meet the verification requirements above. A receipt identifies the submitted records. It is not an independent attestation of server retention.

## Threat model notes

- Hash chains detect local tampering after the fact.
- HMAC signing helps detect tampering across shipping boundaries.
- A fully compromised client can still forge events; this is not a remote attestation system.
