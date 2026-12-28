# Roadmap

Implementation progress toward parity with [go-wallet-toolbox](https://github.com/bsv-blockchain/go-wallet-toolbox) and [wallet-toolbox](https://github.com/bsv-blockchain/wallet-toolbox) (TypeScript).

## Implemented

- [x] Core wallet lifecycle (init, identity key derivation, deinit)
- [x] `createAction` / `signAction` / `abortAction`
- [x] `listOutputs` / `listActions`
- [x] Signature creation and verification (`createSignature`, `verifySignature`)
- [x] BRC-103/104 mutual authentication (`AuthFetch`, peer sessions, nonce exchange)
- [x] Request/response payload serialization (compatible with Go/TS)
- [x] Signed responses + per-request nonce rotation (fresh client nonce per request, server rotates and the client adopts it; stale nonce → 401 → one transparent re-handshake retry)
- [x] Session storage owns its strings (no dangling nonces across handshake/update)
- [x] Remote storage client (JSON-RPC over authenticated HTTP)
- [x] `WalletStorageManager` with active + backup providers
- [x] `WalletStorageProvider` vtable interface
- [x] `OneSatServices` integration (Chaintracks, Arcade, BEEF, TXO)
- [x] Chain height, block header, merkle path, raw tx lookups
- [x] UTXO status queries
- [x] BEEF retrieval and transaction broadcast via Arcade
- [x] Transaction status checks (Arcade + BEEF fallback)
- [x] Signer types (`CreateActionArgs`, `SignActionArgs`, options)
- [x] Signable data extraction and signed input construction
- [x] HTTP client and JSON-RPC request/response handling
- [x] E2e test against live `api.1sat.app` services (soft network check; storage lifecycle runs locally by default, remote via `WALLET_STORAGE_URL`)

## Storage

- [x] Local storage provider (in-memory HashMap via LocalStorageClient)
- [x] SQLite-backed local storage provider (file persistence, WAL mode, concurrent + crash-recovery capable)
- [x] Entity model (users, transactions, outputs, output baskets, labels, tags, known_txs, tx_notes, commissions, certificates, key_value) — schema + idempotent migrations
- [x] Typed argument views at the storage boundary (`storage.args`: `ListOutputsArgs`, `ListActionsArgs` with `fromJson`/`toJson`)
- [x] CRUD query builder with typed conditions, filters, pagination (`storage.query`: `Select`/`Update`/`Delete`, used by `listOutputs`/`listActions`)
- [x] Storage server (HTTP server hosting wallet storage for remote clients) with per-request BRC-103 signature verification, session nonce checks and request-id replay protection
- [x] Output tags persisted (`tags`/`output_tags`) and filterable in `listOutputs` (ALL semantics; pagination applied after filtering); `listOutputs` returns `totalOutputs`
- [x] Input reservations: `createAction` reserves selected outpoints in `user_utxos`, `processAction` consumes them, `abortAction` releases them
- [x] Real action assembly in the SQLite backend: input selection (explicit outpoints first, then spendable outputs smallest-first), fee estimation (`fee_sats_per_kb`), change output, unsigned txid stored on the transaction
- [x] `processAction` rebuilds the action tx, applies unlocking scripts/sequences, recomputes the signed txid and records it
- [x] `internalizeAction` records only the outputs declared in `args.outputs` (BRC-100 `outputIndex`)
- [x] BEEF verification in storage layer (internalizeAction: `spv.verifyBeef` ancestor walk + chain-tracked merkle roots via `ChaintracksChainTracker`; strict by default, per-call `trustUnverified` opt-out; fails closed without services)
- [x] Script verification in storage layer (`spv.verifyScripts` on the internalized tx inputs; result reported as `scriptsVerified`)

## Monitor

- [x] Background monitor (`monitor.Monitor` + `monitor.Daemon` loop) with Go-parity tasks:
  - [x] checkForProofs (chain-verified merkle proof -> completed + proof/height recorded)
  - [x] sendWaiting (broadcast aged unprocessed txs, per-tx attempt cap)
  - [x] failAbandoned (stale unprocessed -> failed)
  - [x] unfailChecker ('unfail' recheck: mined -> completed, known -> unprocessed, unknown -> failed)
- [x] Reorg handling (`checkForReorgs`: stored proof re-verified against the chain; mismatch -> 'unproven' + proof cleared; unreachable chain is never treated as a reorg)
- [ ] External broadcaster SSE events (Arcade push instead of polling)
- [x] Lease locking for multi-daemon deployments (`settings.monitor_lease`, renewed per pass, released on exit)
- [ ] Per-transaction history notes

## Certificates

- [x] Certificate entity model (`TableCertificate`, `TableCertificateField`) with v4 schema columns + versioned migration
- [x] Certificate acquisition/storage (`acquireCertificate` on local, SQLite and remote backends; `storage.certificates.Certificate` wire type)
- [ ] Certificate issuance (certifier-side signing)
- [x] Certificate listing and filtering (by certifier/type, paginated)
- [x] Certificate relinquishing
- [ ] Certifier server

## Key Management

- [x] Protocol-based key derivation within wallet context (BRC-42/43)
- [x] `PrivilegedKeyManager` equivalent with Shamir secret sharing (BRC-42 privileged key split into threshold shares via `bsvz.primitives.keyshares`, persisted in the `key_shares` SQLite table)
- [x] Wallet-level encrypt/decrypt operations (privileged key → AES-GCM via `bsvz.primitives.symmetric`)

## Wallet API Completeness

- [x] `internalizeAction` (BEEF parse, outputs recorded, inputs marked spent, known_txs upsert; SQLite backend; tests)
- [x] `listFailedActions` (spec-op label, wire-compatible with TS/Go; `unfail` transitions for Monitor recovery)
- [x] `relinquishOutput` (clear basket membership; SQLite + remote RPC; tests)
- [x] `getBalance` (pages through all spendable outputs; no 1000-output cap)
- [ ] `requestSyncChunk` / sync state management
- [x] Pending sign actions local repo (SQLite-backed, TTL expiry)

## Domain Model

- [x] Typed argument views and typed `listOutputs`/`listActions` result views (`storage.args`, `storage.results`)
- [ ] Typed results for action mutation methods (`createAction`, `signAction`, `abortAction`, `internalizeAction`)
- [ ] Typed error set with structured error codes
- [ ] Output entity with basket, tags, spend status
- [ ] Transaction entity with labels, status, proof
- [ ] Commission entity and tracking
- [ ] `AuthId` with full storage identity key support

## Services

- [x] Owned service responses (`ArcadeStatusResponse`, `PostBeefResult`) with explicit `deinit`/`freePostBeefResults`
- [x] Exchange rate service (fiat conversion): WhatsOnChain `/v1/bsv/{network}/exchangerate`, exposed as BRC-100 `getFiatExchangeRate` / `getFiatAmount`
- [x] Script hash history (`getScriptHashHistory`): WhatsOnChain confirmed (paged) + unconfirmed history, exposed through `WalletServices`
- [x] BRC-29 payment address templates (`services.brc29`: sender/recipient key derivation + P2PKH script)
- [x] WhatsOnChain integration as an alternative TXO backend (`services.WocTxoClient`, selectable via `OneSatServices.setTxoBackend(.whats_on_chain)`; note the WOC tx document does not expose per-output spend status, so confirmed outpoints are reported not-UTXO and documented)

## Infrastructure

- [x] Ownership contract for storage results (fully owned by the caller allocator, released with `freeResult`) with leak-checked tests under `std.testing.allocator`
- [x] Pluggable randomizer interface for deterministic testing (`random.Randomizer`, `SeededRandom`, test override honored by every `util.randomBytes` consumer)
- [ ] OpenTelemetry tracing
- [x] Structured logging beyond `std.log.scoped` (`logging.scoped(.scope)` with key=value fields; adopted across wallet, storage, server and services)
- [x] Permissions manager v1 (per-app, per-protocol/basket/certificate/label/spending access control with normalized originators, expiry, admin bypass, reserved-name protection, approval callback, grant/revoke/list APIs and originator-aware `PermissionedWallet` wrapper; in-memory grants)
- [ ] Permissions v2: persistent / on-chain PushDrop permission tokens, manifest delegation and calendar-month spending budgets
- [x] Mock HTTP server for offline service tests (`tests/mock_http_server.zig`; chaintracks/txo/beef/arcade covered under `testing.allocator`)
- [x] CI workflow (GitHub Actions; Zig 0.16.0 and 0.17.0 required, Zig master nightly non-blocking)
- [x] Examples directory (`examples/wallet_demo.zig`, run with `zig build example`)
