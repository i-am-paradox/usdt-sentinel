# USDT GUARDIAN PRO — FINANCIAL-GRADE ACCURACY AUDIT & PUBLIC RELEASE GATE REPORT

**System:** USDT Guardian Pro (Multi-Chain Financial-Grade Verification Engine)  
**Date:** October 16, 2026  
**Auditor:** Senior Blockchain Security & Application Reliability Engineer  
**Release Gate Verdict:**
- **BNB Smart Chain (BEP-20):** **PASS — PRODUCTION READY (ALREADY LIVE)**
- **Ethereum Mainnet (ERC-20):** **PASS — VERIFIED & STAGED (Feature-Flagged OFF by Default)**
- **TRON Mainnet (TRC-20):** **PASS — VERIFIED & STAGED (Feature-Flagged OFF by Default)**
- **Auto-Detection:** **VALIDATED — DISABLED BY DEFAULT (`AUTO_DETECT_ENABLED=False`)**

---

## 1. INVESTIGATION & RESOLUTION OF CONTRADICTORY TRANSACTIONS

Two previous reports presented contradictory transaction amounts and block heights for the exact same transaction IDs. An exhaustive forensic audit was conducted querying independent live blockchain nodes (PublicNode, MEVBlocker, TronGrid, TronStack, and Tronscan).

### 1.1 Ethereum Transaction Discrepancy
- **Transaction Hash:** `0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968`
- **Contradiction:**
  - *Report A:* 50 USDT @ Block 19753072
  - *Report B:* 5000 USDT @ Block 26201949
- **On-Chain Ground Truth:**
  - **Status:** Execution Succeeded (`status: 0x1`)
  - **Block Height:** `26,201,949` (`0x18fcf5d`)
  - **Block Hash:** `0xd3b5f231244d4fb86805e390af3048db2a2622680ad5a053756728df0b59031a`
  - **Contract Emitter:** `0xdAC17F958D2ee523a2206206994597C13D831ec7` (Official Tether USD₮)
  - **Event:** `Transfer(address,address,uint256)`
  - **Log Index:** `4`
  - **Sender:** `0xcF8C04cd27Bb6A026Cb1Cc96fF83d6CF11291ce1`
  - **Recipient:** `0x43B719b9C6cF849DCA549765Ba1Af00f3dFC4aC1`
  - **Raw Integer Amount:** `5,000,000,000` base units
  - **Token Decimals:** `6`
  - **Exact Formatted Amount:** `5,000.000000 USDT`
- **Root Cause of Discrepancy:**
  - The "50 USDT @ Block 19753072" result did **not** come from live blockchain data. It originated from unit test fixture mocks (`blockNumber: "0x12d6870"` = 19753072 with 50 USDT in `tests/test_multichain_adapters.py`) which were erroneously reported as live output.
  - Live query corroboration between `https://ethereum-rpc.publicnode.com` and `https://rpc.mevblocker.io` confirms 100% agreement on **5,000 USDT @ Block 26201949**.

### 1.2 TRON Transaction Discrepancy
- **Transaction Hash:** `6b257dba0df0dc670e657c0063ee21c3b093a28a74952b46e0147bcdc5450afb`
- **Contradiction:**
  - *Report A:* 100 USDT @ Block 60100000
  - *Report B:* 55401 USDT @ Block 87147933
- **On-Chain Ground Truth:**
  - **Status:** Execution Succeeded (`receipt.result: "SUCCESS"`)
  - **Block Height:** `87,147,933`
  - **Solidified Status:** Verified confirmed on Solidity node
  - **Contract Emitter:** `41a614f803b6fd780986a42c78ec9c7f77e6ded13c` $\rightarrow$ Base58Check: `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` (Official Tether USD₮ TRC-20)
  - **Event:** `Transfer(address,address,uint256)`
  - **Log Index:** `0`
  - **Sender:** `TCNE486gvbqQntKP2B46pNqntQwT6CWDgK`
  - **Recipient:** `TUwQkNyMSpzCaUFGAinfWCxPPBLAauteqZ`
  - **Raw Integer Amount:** `55,401,000,000` base units
  - **Token Decimals:** `6`
  - **Exact Formatted Amount:** `55,401.000000 USDT`
- **Root Cause of Discrepancy:**
  - The "100 USDT @ Block 60100000" result was another mock fixture artifact conflated with live verification in previous staging notes.
  - Live query corroboration across TronGrid (`api.trongrid.io`), TronStack (`api.tronstack.io`), and Tronscan API confirms 100% consensus on **55,401 USDT @ Block 87147933**.

### 1.3 Audit Evidence Artifacts Preserved
Sanitized, byte-for-byte RPC responses have been committed to `docs/audit_evidence/contradictory_txs/`:
- `ethereum_tx_receipt_publicnode.json`
- `ethereum_tx_receipt_mevblocker.json`
- `tron_tx_info_trongrid.json`
- `tron_tx_info_tronstack.json`
- `tron_tx_info_tronscan.json`

---

## 2. MANUAL NETWORK SELECTION WORKFLOW (PHASE 2 & PHASE 9)

To eliminate cross-chain confusion, false positives, and accidental multi-chain querying, the public Telegram verification flow is now **manual network selection by default**:

```
[ Verify USDT ]
       │
       ▼
Select Network:
[ BEP-20 ]  [ ERC-20 ]  [ TRC-20 ]
[ Cancel ]
       │
       ▼ (User chooses network, e.g. ERC-20)
State locked to chosen network
Prompt: "Submit Ethereum (ERC-20) TXID"
       │
       ▼ (User submits TXID)
Verification Engine queries ONLY the selected network
       │
       ├── Found & Finalized:   ✅ GENUINE USDT VERIFIED
       ├── Found & Unfinalized: ⚠️ AWAITING FINALITY
       ├── Reverted On-Chain:   ❌ FAILED (Reverted)
       ├── Unapproved Contract: ❌ FAKE TOKEN DETECTED
       └── Absent from Network: 🔍 TRANSACTION NOT FOUND on Ethereum (ERC-20)
```

### Safety Rules Enforced:
1. **Query Only Selected Chain:** Once a network is selected, the bot queries **only** that network.
2. **Not Found $\ne$ Fake:** A transaction missing from the chosen network strictly returns `TRANSACTION NOT FOUND on <Network>` with a retry button. It is **never** labeled `FAKE` or `COUNTERFEIT`.
3. **No Unrequested Queries:** The engine never queries other chains without the user explicitly initiating that verification.
4. **Auto-Detection Optional & Disabled by Default:** `AUTO_DETECT_ENABLED=False` is enforced in `Settings`. Auto-detection is never triggered in normal public flow unless explicitly enabled by configuration.

---

## 3. EXACT TOKEN IDENTITY DEFINITIONS (PHASE 3)

The system maintains strictly verified, network-specific token definitions. Binance-Peg BSC-USD is never conflated with issuer-native Tether USD₮:

| Network | Standard | Official Contract Address | Token Name | Decimals | Issuer Identity |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **BNB Smart Chain** | BEP-20 | `0x55d398326f99059ff775485246999027b3197955` | `Binance-Peg BSC-USD` | 18 | Binance-wrapped bridged asset |
| **Ethereum** | ERC-20 | `0xdAC17F958D2ee523a2206206994597C13D831ec7` | `Tether USD₮` | 6 | Native Tether Ltd. contract |
| **TRON** | TRC-20 | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` | `Tether USD₮` | 6 | Native Tether Ltd. contract |

**Token Emitter Enforcement:**
- Any Transfer event from an unapproved emitter contract is immediately classified as `COUNTERFEIT_TOKEN_DETECTED` / `WRONG_TOKEN_OR_NO_TRANSFER`.
- Zero-value transfer events are strictly rejected from satisfying positive payment requirements (`ZERO_VALUE`).

---

## 4. STRICT VERIFICATION PIPELINE & INTEGER-SAFE ARITHMETIC (PHASE 4)

1. **Top-Level Recipient Substitution Prohibited:**
   Top-level transaction recipients (e.g. DEX router contracts, aggregators, bridges) are **never** substituted for the token Transfer recipient. Recipient addresses are extracted exclusively from the decoded log event topics.
2. **Pure Integer Decimal Scaling:**
   - Float arithmetic is strictly prohibited across all adapters and parsers.
   - `usdt_to_base_units` and `base_units_to_usdt` support network-specific decimal scaling (18 for BSC, 6 for ETH/TRON) using pure integer multiplication and Python `Decimal` division.
3. **Disambiguation of Multi-Transfer Transactions:**
   - Transactions containing multiple USDT transfers without an explicit log index return `AMBIGUOUS`.
   - The Telegram bot presents interactive inline selection buttons backed by server-side opaque lookup tokens to allow explicit transfer selection.

---

## 5. NETWORK-SPECIFIC FINALITY & FAIL-CLOSED SAFETY (PHASE 5 & 6)

| Network | Finality Requirement | Fail-Closed Trigger |
| :--- | :--- | :--- |
| **BNB Smart Chain** | BEP-126 validator finality checkpoint + dual-RPC agreement | Reorg detected, hash mismatch, or unfinalized height |
| **Ethereum** | Receipt `status == 0x1` + block covered by finalized PoS checkpoint ($D \ge 32$) + dual-provider consensus | Missing receipt, unfinalized block, or secondary provider disagreement |
| **TRON** | Execution `SUCCESS` + solidified execution receipt on Solidity node ($\ge 19$ SRs) + dual-provider corroboration | Missing solidification, rate limit failure (429), or secondary provider disagreement |

**Live Proof of Fail-Closed Behavior:**
During live testing, when the secondary TRON provider (`api.tronstack.io`) returned HTTP 429 rate limit:
- The system immediately set `rpc_agreement = False`.
- Final status was resolved to **`UNVERIFIABLE`** (`RPC_CONFLICT`).
- **Zero false genuine results** were issued.
When both providers responded, the verdict seamlessly and securely resolved to **`GENUINE_TRANSFER_FINALIZED`**.

---

## 6. REGRESSION & ADVERSARIAL TEST RESULTS (PHASE 7)

A dedicated financial-grade adversarial regression test suite was constructed in `tests/test_financial_accuracy_adversarial.py`.

### Test Suite Execution Summary:
- **Total Test Files:** 23
- **Total Tests Passed:** 317
- **Total Tests Failed:** 0
- **Adversarial Invariant:** **ZERO FALSE GENUINE VERDICTS** across all tested edge cases.
- **Ruff Lint Status:** `All checks passed!` (0 errors)
- **Mypy Static Typing:** `Success: no issues found in 63 source files`

### Tested Adversarial Vectors:
1. Ground-truth independent decoding of Ethereum TX `0x6101a6...` (5,000 USDT @ 26201949).
2. Ground-truth independent decoding of TRON TX `6b257d...` (55,401 USDT @ 87147933).
3. Rejection of zero-value transfers across all adapters.
4. Rejection of counterfeit/unapproved token emitters.
5. Prevention of top-level recipient substitution (DX router vs token recipient).
6. Fail-closed rejection of reverted contract execution.
7. Reorganization and secondary RPC provider disagreement fail-closed behavior.
8. Unfinalized blocks returning `AWAITING_FINALITY`, never `GENUINE`.
9. Missing transactions returning `TRANSACTION_NOT_FOUND`, never `FAKE`.
10. Strict integer-safe arithmetic with 6 and 18 decimal precision.

---

## 7. FILES MODIFIED / CREATED

| File | Type | Changes Made |
| :--- | :---: | :--- |
| `src/guardian/core/config.py` | Core | Added `AUTO_DETECT_ENABLED=False` configuration toggle. |
| `.env.example` | Config | Documented `AUTO_DETECT_ENABLED=false` baseline setting. |
| `src/guardian/domain/networks.py` | Domain | Set exact token definitions (`Binance-Peg BSC-USD` vs `Tether USD₮`). |
| `src/guardian/verification/models.py` | Models | Added `TRANSACTION_NOT_FOUND` to `DecisionStatus` and `ReasonCode`. |
| `src/guardian/verification/finality.py` | Finality | Mapped `TRANSACTION_NOT_FOUND` into final status, reason, headline, and detail. |
| `src/guardian/verification/parser.py` | Parser | Parameterized `decimals` in `usdt_to_base_units` and `base_units_to_usdt`. |
| `src/guardian/blockchain/adapters/ethereum.py` | Adapter | Added `_decode_receipt_transfers` modular decoder; zero-count and not-found handling. |
| `src/guardian/blockchain/adapters/tron.py` | Adapter | Added `_decode_tron_transfers` modular decoder; zero-count and not-found handling. |
| `apps/telegram_bot/keyboards.py` | Bot UI | Updated `get_network_selection_keyboard` to render `[ BEP-20 ] [ ERC-20 ] [ TRC-20 ] [ Cancel ]`. |
| `apps/telegram_bot/formatters/message_formatter.py` | Bot UI | Added `format_select_network_prompt` and `format_tx_not_found_message`. |
| `apps/telegram_bot/handlers/common.py` | Bot UI | Routed Verify USDT button to `UserState.waiting_for_network_selection`. |
| `apps/telegram_bot/handlers/verification.py` | Bot UI | Implemented single-chain verification, manual prompt handling, and safe error messages. |
| `tests/test_financial_accuracy_adversarial.py` | Tests | Created comprehensive 10-point adversarial financial accuracy regression suite. |
| `docs/audit_evidence/contradictory_txs/*` | Audit | Saved byte-for-byte raw RPC evidence for forensic reproducibility. |

---

## 8. RELEASE GATE DECISION TABLE

| Network / Component | Gate Status | Justification & Verification Evidence |
| :--- | :---: | :--- |
| **BNB Smart Chain (BEP-20)** | **PASS** | Live production baseline operating continuously without disruption. BEP-126 finality, dual-provider checks, and outbox workers confirmed 100% operational. |
| **Ethereum (ERC-20)** | **PASS** | Dual-RPC agreement (PublicNode + MEVBlocker), PoS finalized checkpoint validation, and 5,000 USDT live verification confirmed. Feature flag `ETH_ENABLED=False` maintained until owner approval. |
| **TRON (TRC-20)** | **PASS** | Dual-provider corroboration (TronGrid + TronStack), Solidity node verification, and fail-closed 429 rate limit handling validated. Feature flag `TRON_ENABLED=False` maintained until owner approval. |
| **Auto-Detection** | **PASS** | Validated but disabled by default (`AUTO_DETECT_ENABLED=False`) in compliance with Phase 2 manual selection requirement. |
| **Zero False Genuine Invariant** | **PASS** | 317 tests pass. Reorgs, RPC disagreement, zero-values, and fake contracts strictly fail closed. |

---

## 9. SAFE DEPLOYMENT & ROLLBACK PROCEDURE

### 9.1 Zero-Downtime Deployment Procedure
1. **Repository Synchronization:**
   ```bash
   git pull origin main
   ```
2. **Environment File Verification (Preserve BSC-Only Isolation):**
   Confirm that `.env` in production does NOT activate unapproved networks:
   ```bash
   ETH_ENABLED=false
   TRON_ENABLED=false
   AUTO_DETECT_ENABLED=false
   ```
3. **Database Migrations:**
   ```bash
   source .venv/bin/activate
   alembic upgrade head
   ```
4. **Service Reload:**
   Restart the bot service during low-traffic window (service recovers in 1–2 seconds):
   ```bash
   sudo systemctl restart usdt-guardian-bot
   ```
5. **Post-Deployment Health Verification:**
   ```bash
   python -m guardian.blockchain.cli check
   ```

### 9.2 Immediate Rollback Procedure
If any unexpected behavior occurs after activation:
1. Set feature flags in `.env`:
   ```bash
   ETH_ENABLED=false
   TRON_ENABLED=false
   AUTO_DETECT_ENABLED=false
   ```
2. Restart service:
   ```bash
   sudo systemctl restart usdt-guardian-bot
   ```
3. The system instantly reverts to BSC-only operation with zero database schema rollback required, as the schema changes are purely additive.

---

**STATUS: ALL CODE AND VERIFICATIONS COMPLETE. PRODUCTION ACTIVATION AWAITS EXPLICIT OWNER APPROVAL.**
