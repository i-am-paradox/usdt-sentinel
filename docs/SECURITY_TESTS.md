# USDT Guardian Pro — Security & Adversarial Test Suite Catalog

**Document Version:** 1.0.0  
**Test Suite Directory:** `tests/security/`  
**Total Adversarial Test Cases:** 26  
**Total System Tests:** 140 (114 baseline + 26 security)  
**Pass Rate:** **100% (140 Passed, 0 Failed, 0 Skipped)**  

---

## 1. Test Execution Commands & Environment Setup

### Environment Requirements
- **Python:** 3.12+ (managed via `uv`)
- **Database:** PostgreSQL 16 running on `localhost:5432`
- **Test Database:** `usdt_guardian_test` (automatically created and migrated via Alembic)

### Execution Commands

```bash
# Run complete test suite (baseline + security)
uv run pytest -v

# Run Phase 8 security tests only
uv run pytest tests/security/ -v

# Run individual security domains
uv run pytest tests/security/test_adversarial_blockchain.py -v
uv run pytest tests/security/test_adversarial_ledger.py -v
uv run pytest tests/security/test_adversarial_telegram.py -v
uv run pytest tests/security/test_adversarial_monitoring.py -v

# Run static quality gates
uv run ruff check .
uv run mypy src apps --ignore-missing-imports
uv run bandit -r src apps -ll
uv run pip-audit
```

---

## 2. Adversarial Test Catalog (26 Cases)

### Domain A: Blockchain Verification & Finality Engine (`tests/security/test_adversarial_blockchain.py`)

| Case # | Test Function Name | Attack Vector / Scenario | Expected Security Behavior | Status |
| :---: | :--- | :--- | :--- | :---: |
| **01** | `test_case_01_genuine_finalized_usdt_transfer_accepted` | Genuine transaction from BSC USDT contract with valid receiver, exact amount, and 20 confirmations. | Accepted with status `CONFIRMED`, `is_finalized=True`, full evidence payload stored. | **PASSED** |
| **02** | `test_case_02_fake_usdt_contract_fails` | Attacker transfers 100 fake tokens from custom malicious contract. | Fails closed with `INVALID_TOKEN_CONTRACT`; transaction rejected. | **PASSED** |
| **03** | `test_case_03_wrong_contract_identical_symbol_fails` | Token contract emits `Transfer` with symbol "USDT" and decimals 18 but different address. | Fails closed with `INVALID_TOKEN_CONTRACT`; zero trust in token symbol metadata. | **PASSED** |
| **04** | `test_case_04_wrong_receiver_fails` | Genuine USDT transferred to an unauthorized destination address instead of merchant wallet. | Fails closed with `RECEIVER_MISMATCH`; cannot be credited. | **PASSED** |
| **05** | `test_case_05_wrong_amount_fails` | Genuine USDT transferred with partial amount (10 USDT instead of expected 100 USDT). | Fails closed with `AMOUNT_MISMATCH`; exact decimal equality enforced. | **PASSED** |
| **06** | `test_case_06_zero_value_transfer_fails` | Attacker invokes `transfer(merchant, 0)` using genuine BSC USDT contract. | Fails closed with `INVALID_AMOUNT`; zero-value transfers explicitly prohibited. | **PASSED** |
| **07** | `test_case_07_failed_transaction_status_zero` | Transaction reverted by EVM on-chain (`status=0` in receipt). | Fails closed with `TRANSACTION_REVERTED`; rejected without decoding logs. | **PASSED** |
| **08** | `test_case_08_missing_receipt_fails` | Transaction hash has not been mined or RPC returns null receipt. | Fails closed with `RECEIPT_NOT_FOUND`; fails safely without raising uncaught exceptions. | **PASSED** |
| **09** | `test_case_09_malformed_event_topics_fails` | Attacker crafts transaction with malformed log topics (truncated 20-byte topic). | Fails closed with `MALFORMED_LOGS`; parser rejects malformed event signature. | **PASSED** |
| **10** | `test_case_10_multiple_transfer_logs_ambiguous` | Batch transfer transaction contains multiple transfers to same merchant without specified `log_index`. | Fails closed with `AMBIGUOUS_TRANSFER_LOGS`; strictly refuses to guess candidate log. | **PASSED** |
| **11** | `test_case_11_rpc_disagreement_receipts_fails_closed` | Primary RPC reports `status=1` (success) while Secondary RPC reports `status=0` (failed). | Fails closed with `RPC_DISAGREEMENT`; consensus failure aborts settlement. | **PASSED** |
| **12** | `test_case_12_rpc_unavailable_fails_closed` | Both RPC endpoints experience network partition and timeout after all retries. | Fails closed with `RPC_UNAVAILABLE`; fails gracefully with structured error. | **PASSED** |
| **13** | `test_case_13_unfinalized_transaction_fails_finality` | Transaction confirmed with only 5 confirmations (below 15 confirmation threshold). | Marked `is_finalized=False` with `UNFINALIZED_BLOCK`; payment cannot settle. | **PASSED** |
| **14** | `test_case_14_chain_reorg_detected_different_block_hashes` | Primary and Secondary RPC return different block hashes for the containing block number. | Detected as reorganization with `REORG_DETECTED`; finality fails closed. | **PASSED** |

---

### Domain B: Ledger Integrity, Concurrency & ACID Durability (`tests/security/test_adversarial_ledger.py`)

| Case # | Test Function Name | Attack Vector / Scenario | Expected Security Behavior | Status |
| :---: | :--- | :--- | :--- | :---: |
| **15** | `test_case_15_duplicate_allocation_different_invoices_fails` | Attacker attempts to use single verified on-chain transfer event to pay two separate invoices. | First allocation marks invoice `PAID`; second raises `EventAlreadyAllocatedError` via DB unique constraint. | **PASSED** |
| **16** | `test_case_16_concurrent_allocation_race_condition` | Two concurrent asynchronous workers attempt to allocate the same transfer event against the same invoice simultaneously. | Exactly one worker succeeds; second worker observes state change and returns existing allocation idempotently. Zero duplicate records. | **PASSED** |
| **17** | `test_case_17_database_rollback_preserves_unpaid_state` | Database error occurs mid-transaction during allocation audit logging. | Complete atomic `ROLLBACK`; invoice remains strictly `PENDING` with zero partial records. | **PASSED** |

---

### Domain C: Telegram Bot RBAC & Message Security (`tests/security/test_adversarial_telegram.py`)

| Case # | Test Function Name | Attack Vector / Scenario | Expected Security Behavior | Status |
| :---: | :--- | :--- | :--- | :---: |
| **18** | `test_case_18_unauthorized_user_command_denied` | Unregistered Telegram user sends admin command `/admin`. | Auth middleware intercepts request; user denied with `Access Denied`. | **PASSED** |
| **19** | `test_case_19_unauthorized_callback_query_denied` | Low-privilege user crafts inline keyboard callback to access administrative action. | Callback query intercepted; unauthorized alert returned; action aborted. | **PASSED** |
| **20** | `test_case_20_update_replay_idempotency` | Telegram webhook delivers the exact same `update_id` twice. | Deduplication cache identifies duplicate; second update dropped without reprocessing. | **PASSED** |
| **21** | `test_case_21_hostile_inputs_safe_handling` | User submits SQL injection (`'; DROP TABLE...`), XSS, and buffer overflow strings. | Handlers safely parameterize queries and escape MarkdownV2 output without crashing. | **PASSED** |

---

### Domain D: Wallet Monitoring, Recovery & Secret Protection (`tests/security/test_adversarial_monitoring.py`)

| Case # | Test Function Name | Attack Vector / Scenario | Expected Security Behavior | Status |
| :---: | :--- | :--- | :--- | :---: |
| **22** | `test_case_22_scanner_restart_gap_free_recovery` | Scanner crashes at block 1050; restarts and resumes scanning from block 1051 without gap or replay. | Cursor loaded from PostgreSQL `wallets.last_scanned_block`; range continuous and gap-free. | **PASSED** |
| **23** | `test_case_23_provider_log_mismatch_halts_scan` | Primary and Secondary RPC return conflicting logs during block range scan. | Scanner raises `DualRPCLogDisagreementError`; cursor advancement blocked; status set to `DEGRADED`. | **PASSED** |
| **24** | `test_case_24_worker_crash_does_not_lose_events` | Background worker crashes immediately after discovering on-chain transfer. | Event is committed atomically to `transfer_events` within the scan transaction; persisted across crashes. | **PASSED** |
| **25** | `test_case_25_notification_failure_triggers_bounded_recovery` | Outbox worker crashes while holding lock on notification row (`status='SENDING'`). | Stale claim reclaimed by `recover_expired_claims()`; redelivered up to max attempts, then marked `FAILED`. | **PASSED** |
| **26** | `test_case_26_secrets_never_leak_in_logs` | Logs inspected during operation and error conditions for presence of bot tokens, DB passwords, or RPC credentials. | Secrets masked via `SecretStr` and `sanitize_rpc_url`; zero credentials appear in logs. | **PASSED** |

---

## 3. Test Coverage Summary

```
============================== test session starts ==============================
collected 140 items

tests/test_config.py::test_settings_load PASSED                           [  0%]
tests/test_database.py::test_database_connection PASSED                   [  1%]
...
tests/security/test_adversarial_blockchain.py::test_case_01_genuine_finalized_usdt_transfer_accepted PASSED [ 80%]
tests/security/test_adversarial_blockchain.py::test_case_02_fake_usdt_contract_fails PASSED [ 81%]
...
tests/security/test_adversarial_ledger.py::test_case_15_duplicate_allocation_different_invoices_fails PASSED [ 90%]
tests/security/test_adversarial_ledger.py::test_case_16_concurrent_allocation_race_condition PASSED [ 91%]
tests/security/test_adversarial_ledger.py::test_case_17_database_rollback_preserves_unpaid_state PASSED [ 92%]
tests/security/test_adversarial_telegram.py::test_case_18_unauthorized_user_command_denied PASSED [ 93%]
...
tests/security/test_adversarial_monitoring.py::test_case_22_scanner_restart_gap_free_recovery PASSED [ 97%]
tests/security/test_adversarial_monitoring.py::test_case_23_provider_log_mismatch_halts_scan PASSED [ 98%]
tests/security/test_adversarial_monitoring.py::test_case_24_worker_crash_does_not_lose_events PASSED [ 98%]
tests/security/test_adversarial_monitoring.py::test_case_25_notification_failure_triggers_bounded_recovery PASSED [ 99%]
tests/security/test_adversarial_monitoring.py::test_case_26_secrets_never_leak_in_logs PASSED [100%]

======================= 140 passed, 1 warning in 11.21s ========================
```
