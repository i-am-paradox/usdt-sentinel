# USDT Guardian Pro — Threat Model & Security Architecture

**Document Version:** 1.0.0  
**Status:** Approved & Verified (Phase 8 Production Hardening)  
**Classification:** Watch-Only Payment Verification & Ledger Integrity System  
**Blockchain Target:** BNB Smart Chain (BSC - BEP-20 USDT)  
**Contract Address:** `0x55d398326f99059fF775485246999027B3197955` (18 Decimals)  

---

## 1. System Overview & Security Principles

USDT Guardian Pro is an enterprise-grade, read-only transaction verification and payment ledger engine for BNB Smart Chain (BSC). It acts as an automated, tamper-resistant clearinghouse for merchant invoices paid via genuine Tether USD (USDT).

### Core Security Invariants

1. **Watch-Only (Zero Private Keys):**  
   The application never holds, generates, accesses, or signs transactions with private keys. It is mathematically impossible for the engine to transfer funds or authorize outward transactions.
2. **Dual-RPC Consensus Invariant:**  
   Every transaction receipt, block header, and transfer event log must be independently retrieved and byte-for-byte verified across two distinct, unsynchronized RPC providers. If providers disagree on receipt status, block hash, confirmation depth, or log topics, the system **fails closed** (`UNVERIFIABLE` / `DUAL_RPC_DISAGREEMENT`).
3. **Canonical Token Verification:**  
   Only logs originating strictly from the verified BSC USDT contract (`0x55d398326f99059fF775485246999027B3197955`) are evaluated. Tokens with identical symbols or names (e.g., ERC-20 USDT on other chains or scam BEP-20 clones) are immediately rejected (`INVALID_TOKEN_CONTRACT`).
4. **Finality-First Settlement:**  
   No invoice payment can be marked `PAID` until the containing block is verified to exceed the strict finality depth threshold (minimum 15 blocks on BSC) from current tip on both RPC providers.
5. **ACID Ledger Idempotency & Exclusion Locking:**  
   PostgreSQL unique indexes (`(tx_hash, log_index)`) and row-level exclusion locks (`SELECT ... FOR UPDATE`) guarantee that each individual on-chain transfer event can pay at most one invoice, completely preventing double-spend and concurrent allocation race conditions.

---

## 2. Threat Actor Profiles

| Threat Actor | Capabilities | Motivation | Target Assets |
| :--- | :--- | :--- | :--- |
| **Untrusted Customer / Attacker** | Can broadcast arbitrary BSC transactions, deploy fake BEP-20 tokens, manipulate transaction parameters, send zero-value transfers, and issue concurrent webhook/bot requests. | Obtain merchant goods/services without paying real USDT. | Invoice status, merchant balance. |
| **Hostile Telegram User** | Can message the Telegram bot, spoof update payloads, execute IDOR attacks on callbacks, inject SQL/XSS strings. | Unauthorized admin access, viewing invoices, triggering fraudulent manual allocations. | Bot administration, invoice data, audit logs. |
| **Compromised RPC Node / Man-in-the-Middle** | Can forge, delay, or truncate JSON-RPC responses (receipts, block numbers, log arrays). | Falsely mark fraudulent transactions as valid or disrupt payment processing. | Verification integrity, service availability. |
| **System Operator / Insider** | Possesses limited bot operator access or server console view. | Abuse privileges or inspect environment. | API credentials, bot tokens, sensitive user records. |

---

## 3. Comprehensive STRIDE & CWE Threat Matrix (16 Scenarios)

### Threat 01: Fake / Spoofed BEP-20 Token Contract
- **Classification:** Spoofing / CWE-20 (Improper Input Validation) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Vulnerable Component:** `guardian.verification.service.TransactionVerificationEngine`
- **Attack Vector:** Attacker creates a custom BEP-20 token contract named "Tether USD" with symbol "USDT" and transfers 100 fake tokens to the merchant's deposit wallet, then submits the transaction hash for invoice clearance.
- **Technical Impact:** Merchant releases inventory against counterfeit tokens of zero market value.
- **System Defense:** Strict address comparison against `APPROVED_USDT_CONTRACT` (`0x55d398326f99059fF775485246999027B3197955`). Event logs from any other contract address trigger immediate rejection with error code `INVALID_TOKEN_CONTRACT`.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_02_fake_usdt_contract_fails` & `test_case_03_wrong_contract_identical_symbol_fails`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 02: Concurrent Allocation Race Condition / Double-Spend Against Single Invoice
- **Classification:** Tampering / CWE-362 (Race Condition / Concurrent Execution using Shared Resource)
- **Vulnerable Component:** `guardian.storage.payment_service.PaymentService.allocate_payment`
- **Attack Vector:** Attacker broadcasts two simultaneous allocation requests using the same transaction hash against the same pending invoice in parallel worker threads to exploit race windows.
- **Technical Impact:** Potential double-credit, corrupted ledger balance, or duplicate fulfillment webhooks.
- **System Defense:** Pessimistic row locking via `SELECT ... FOR UPDATE` on the targeted invoice row, combined with atomic state transition validation (`PaymentStatus.PENDING -> PAID`) and PostgreSQL transaction isolation. Exactly one request succeeds; the concurrent request observes state change and returns the existing allocation idempotently.
- **Verification Test:** `tests/security/test_adversarial_ledger.py::test_case_16_concurrent_allocation_race_condition`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 03: Event Log Replay Attack Across Distinct Invoices
- **Classification:** Repudiation / CWE-294 (Authentication Bypass by Capture-replay)
- **Vulnerable Component:** PostgreSQL Database Schema (`payment_allocations` table) & `PaymentService`
- **Attack Vector:** Attacker completes one genuine 100 USDT payment for Invoice A, then immediately attempts to use the same `tx_hash` (and `log_index`) to pay Invoice B.
- **Technical Impact:** Attacker receives credit for two separate invoices while only paying once on-chain.
- **System Defense:** Unique compound index `ix_allocations_tx_log_unique UNIQUE (blockchain_tx_hash, blockchain_log_index)` in PostgreSQL. Attempting to allocate an already-consumed event log to a different invoice raises `EventAlreadyAllocatedError` and rolls back the transaction.
- **Verification Test:** `tests/security/test_adversarial_ledger.py::test_case_15_duplicate_allocation_different_invoices_fails`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 04: Blockchain Reorganization (Reorg) / Shallow Fork Invalidation
- **Classification:** Information Disclosure / Tampering / CWE-664 (Improper Control of a Resource Through its Lifetime)
- **Vulnerable Component:** `guardian.verification.finality.FinalityEngine`
- **Attack Vector:** Attacker submits a transaction included in block $N$. Prior to block finality, a temporary network fork or validator reorg orphans block $N$, replacing it with block $N'$ which excludes the transfer.
- **Technical Impact:** Merchant fulfills order for a transaction that ceases to exist in the canonical chain.
- **System Defense:** Strict finality threshold requirement ($D \ge 15$ confirmations on BSC) evaluated against both primary and secondary RPC block numbers. Furthermore, if block hashes for block $N$ differ between providers, the system raises `REORG_DETECTED` and rejects settlement.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_13_unfinalized_transaction_fails_finality` & `test_case_14_chain_reorg_detected_different_block_hashes`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 05: Malicious / Compromised Single RPC Node
- **Classification:** Spoofing / Tampering / CWE-345 (Insufficient Verification of Data Authenticity)
- **Vulnerable Component:** `guardian.blockchain.client.BSCProviderClient` & `DualRPCLogDiscovery`
- **Attack Vector:** A public RPC endpoint is compromised or spoofed by DNS poisoning to return fake transaction receipts containing fabricated logs.
- **Technical Impact:** Execution of unauthorized ledger allocations.
- **System Defense:** Every receipt, block header, and log query is dispatched concurrently to two completely independent RPC providers (`PROVIDER_PRIMARY` and `PROVIDER_SECONDARY`). Consensus verification computes canonical hashes across provider responses. Any discrepancy aborts verification.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_11_rpc_disagreement_receipts_fails_closed`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 06: Byzantine RPC Disagreement / Inconsistent Log Counts
- **Classification:** Tampering / CWE-345 / Consensus Failure
- **Vulnerable Component:** `guardian.monitoring.log_discovery.DualRPCLogDiscovery`
- **Attack Vector:** Primary RPC returns logs for an address while Secondary RPC returns empty logs or different log counts due to node desynchronization or malicious filtering.
- **Technical Impact:** Missing incoming deposits or scanning unverified ranges.
- **System Defense:** `DualRPCLogDiscovery` compares log counts and computes canonical log signatures (address, topics, data, blockNumber, txHash, logIndex). If signatures diverge, `DualRPCLogDisagreementError` is raised, wallet scan halts, and cursor advancement is blocked.
- **Verification Test:** `tests/security/test_adversarial_monitoring.py::test_case_23_provider_log_mismatch_halts_scan`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 07: RPC Node Denial of Service / Total Outage
- **Classification:** Denial of Service / CWE-400 (Uncontrolled Resource Consumption)
- **Vulnerable Component:** `guardian.blockchain.client.BSCProviderClient`
- **Attack Vector:** Primary or secondary RPC provider suffers network timeout, rate-limiting (HTTP 429), or complete downtime.
- **Technical Impact:** Verification failure, worker blockage, or crash.
- **System Defense:** Resilient HTTP connection pooling, bounded timeouts (15s default), exponential backoff with cryptographic jitter (`secrets.SystemRandom`), and fail-closed error handling. If either provider fails to respond after max retries, verification returns `RPC_UNAVAILABLE`.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_12_rpc_unavailable_fails_closed`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 08: Zero-Value Token Transfer Spam
- **Classification:** Tampering / CWE-20 (Improper Input Validation)
- **Vulnerable Component:** `guardian.verification.service.TransactionVerificationEngine`
- **Attack Vector:** Attacker invokes `transfer(merchant_wallet, 0)` using the genuine USDT contract and claims invoice payment.
- **Technical Impact:** Zero-dollar transactions polluting invoice ledger or prematurely marking invoices paid.
- **System Defense:** Amount decoding asserts `amount > 0` and validates against `expected_amount_usdt`. Zero-value transfers are flagged with `INVALID_AMOUNT` and rejected.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_06_zero_value_transfer_fails`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 09: Truncated / Under-Payment Amount Manipulation
- **Classification:** Tampering / CWE-20 (Improper Input Validation)
- **Vulnerable Component:** `guardian.verification.service.TransactionVerificationEngine`
- **Attack Vector:** Invoice requires 100 USDT. Attacker sends 10 USDT and attempts verification.
- **Technical Impact:** Merchant accepts partial payment as complete settlement.
- **System Defense:** Exact decimal precision verification. Token amounts are decoded using full 18-decimal precision (`Decimal(raw_amount) / Decimal(10**18)`). `result.is_amount_matching` must be `True`; otherwise returns `AMOUNT_MISMATCH`.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_05_wrong_amount_fails`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 10: Wrong Receiving Wallet Substitution / Typo
- **Classification:** Tampering / CWE-284 (Improper Access Control)
- **Vulnerable Component:** `guardian.verification.service.TransactionVerificationEngine`
- **Attack Vector:** Attacker sends genuine 100 USDT to their own personal wallet or another merchant's wallet, then submits the transaction hash against this merchant's invoice.
- **Technical Impact:** Attacker steals invoice credit using unrelated on-chain activity.
- **System Defense:** Checksummed address verification. Topic 2 (`to` address) is decoded and compared case-insensitively against the invoice's assigned wallet address. Mismatches trigger `RECEIVER_MISMATCH`.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_04_wrong_receiver_fails`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 11: Multi-Transfer Log Ambiguity & Topic Collision
- **Classification:** Tampering / CWE-20 / CWE-703 (Improper Check or Handling of Exceptional Conditions)
- **Vulnerable Component:** `guardian.verification.service.TransactionVerificationEngine`
- **Attack Vector:** A single transaction (e.g. batch transfer contract or DEX aggregator) emits multiple `Transfer` event logs to the merchant wallet without the caller providing an explicit `log_index`.
- **Technical Impact:** Arbitrary selection of event log, resulting in misallocated amounts or missed payments.
- **System Defense:** Deterministic log selection. When multiple matching candidate logs exist and no `log_index` is specified, the engine strictly refuses to guess and fails closed with `AMBIGUOUS_TRANSFER_LOGS`.
- **Verification Test:** `tests/security/test_adversarial_blockchain.py::test_case_10_multiple_transfer_logs_ambiguous`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 12: Telegram Bot Unauthorized Access / Privilege Escalation
- **Classification:** Elevation of Privilege / CWE-285 (Improper Authorization)
- **Vulnerable Component:** `apps.telegram_bot.middleware.auth.TelegramAuthMiddleware`
- **Attack Vector:** Non-registered Telegram user sends `/admin`, `/status`, or `/allocate` commands to manipulate bot settings or view payment records.
- **Technical Impact:** Unauthorized viewing of financial transactions, merchant wallets, or triggering unauthorized allocations.
- **System Defense:** Fail-closed RBAC middleware. User Telegram ID is validated against `TelegramUser` database records and `TELEGRAM_ADMIN_IDS` configuration. Users without active roles are rejected with "Access Denied" and logged to audit trails.
- **Verification Test:** `tests/security/test_adversarial_telegram.py::test_case_18_unauthorized_user_command_denied`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 13: Telegram Callback Query Parameter Tampering / IDOR
- **Classification:** Elevation of Privilege / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Vulnerable Component:** `apps.telegram_bot.middleware.auth.TelegramAuthMiddleware` & Callback Handlers
- **Attack Vector:** Low-privilege user inspects inline keyboard callback data format (`inv_view:<id>`) and crafts callback queries targeting invoices belonging to other entities.
- **Technical Impact:** Unauthorized inspection or alteration of invoice state.
- **System Defense:** Every callback query is intercepted by auth middleware. The user role is validated before callback handler dispatch, and invoice lookups enforce merchant scoping. Unauthorized callbacks are rejected immediately.
- **Verification Test:** `tests/security/test_adversarial_telegram.py::test_case_19_unauthorized_callback_query_denied`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 14: Secret & Credential Exposure in Logs and Traces
- **Classification:** Information Disclosure / CWE-532 (Insertion of Sensitive Information into Log File) / CWE-209
- **Vulnerable Component:** `guardian.core.config.Settings`, Logging Formatters, Exception Handlers
- **Attack Vector:** An exception occurs during RPC or database calls; full error trace including basic auth credentials in RPC URLs or DB connection string is output to standard logging or user Telegram screens.
- **Technical Impact:** Leaked credentials allow unauthorized database or RPC access.
- **System Defense:** Secrets defined as Pydantic `SecretStr` (auto-masked to `**********`). Custom `sanitize_rpc_url` helper strips username and password from network locators. Exception handlers sanitize output to return generic error messages to clients.
- **Verification Test:** `tests/security/test_adversarial_monitoring.py::test_case_26_secrets_never_leak_in_logs`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 15: Database Transaction Rollback & State Preservation
- **Classification:** Tampering / CWE-664 (Improper Control of a Resource Through its Lifetime)
- **Vulnerable Component:** `guardian.storage.payment_service.PaymentService`
- **Attack Vector:** In-flight exception occurs during audit log generation after invoice status was set to `PAID` in memory, or database connection is severed mid-transaction.
- **Technical Impact:** Inconsistent database state where invoice is marked paid without corresponding allocation record or audit trail.
- **System Defense:** Full atomic transaction context (`async with session.begin()`). Any exception causes an immediate SQL `ROLLBACK`. Invoice status reverts to `PENDING` with no orphan records.
- **Verification Test:** `tests/security/test_adversarial_ledger.py::test_case_17_database_rollback_preserves_unpaid_state`.
- **Status:** **MITIGATED & VERIFIED**

---

### Threat 16: Worker Crash & Notification Outbox Durability
- **Classification:** Reliability / Denial of Service / CWE-703
- **Vulnerable Component:** `guardian.monitoring.outbox_worker.OutboxDeliveryWorker`
- **Attack Vector:** Background worker claimed an outbox notification record and abruptly crashes (SIGKILL, OOM, container restart) before delivery is acknowledged.
- **Technical Impact:** Permanent loss of merchant notifications or stuck outbox rows.
- **System Defense:** Pessimistic row claims with lease timeouts (`claim_expires_at`). On startup and every polling cycle, `recover_expired_claims()` resets stale `SENDING` rows back to `PENDING` for redelivery up to `max_delivery_attempts`.
- **Verification Test:** `tests/security/test_adversarial_monitoring.py::test_case_25_notification_failure_triggers_bounded_recovery`.
- **Status:** **MITIGATED & VERIFIED**
