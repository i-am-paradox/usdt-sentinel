"""Secure, sanitized HTML message formatters for USDT Guardian Pro Telegram Bot."""

import html
from decimal import Decimal
from typing import Any

from guardian.blockchain.balance import BalanceResult
from guardian.domain.networks import SupportedNetwork, is_valid_tron_address
from guardian.security.address_poisoning import is_dust_or_zero_transfer
from guardian.storage.models import ChainEvent, TelegramUser, TelegramUserRole, VerificationEvidence
from guardian.storage.payment_service import (
    AllocationResult,
    PaymentResponse,
    PaymentServiceOutcome,
)
from guardian.verification.finality import FinalityStatus, FinalizedVerificationResult
from guardian.verification.models import DecisionStatus, DecodedTransfer, ReasonCode
from guardian.verification.parser import base_units_to_usdt

DIVIDER = "━━━━━━━━━━━━━━━━━━━━━━━━━━"


def _truncate_addr(addr: str | None) -> str:
    """Safely format an EVM or TRON address as 0x1234...5678 or T12345...6789."""
    if not addr or len(addr) < 10:
        return html.escape(str(addr or "N/A"))
    return f"{html.escape(addr[:6])}...{html.escape(addr[-4:])}"


def _get_network_display_name(network: Any = None, chain_id: int | None = None) -> str:
    """Return standardized display name for a blockchain network."""
    net_str = str(network or "").lower()
    if net_str == "ethereum" or chain_id == 1:
        return "Ethereum (ERC-20)"
    if net_str == "tron" or chain_id == 728126428:
        return "TRON (TRC-20)"
    return "BNB Smart Chain (BSC)"


def format_start_message(
    user_id: int = 0,
    role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> str:
    """Format welcome /start message.

    For public users, displays minimal, professional layout per Section 2:
    USDT GUARDIAN PRO
    Verify your USDT transactions and check wallet balances securely on BNB Smart Chain.
    """
    if role == TelegramUserRole.PUBLIC:
        return (
            "<b>USDT GUARDIAN PRO</b>\n\n"
            "Verify your USDT transactions and check wallet balances securely "
            "across BNB Smart Chain, Ethereum, and TRON."
        )

    role_icon = (
        "👑"
        if role == TelegramUserRole.OWNER
        else ("🛡" if role == TelegramUserRole.ADMIN else "👤")
    )
    return (
        "🛡 <b>USDT GUARDIAN PRO</b>\n"
        f"{DIVIDER}\n"
        "<i>Private Blockchain Payment Verification & Ledger</i>\n\n"
        f"👤 <b>Telegram ID:</b> <code>{user_id}</code>\n"
        f"{role_icon} <b>Authorized Role:</b> <b>{role.value}</b>\n"
        "🔒 <b>Operating Mode:</b> Watch-Only (Zero Private Keys)\n"
        "🌐 <b>Network:</b> BSC Mainnet (Chain ID 56)\n"
        f"{DIVIDER}\n"
        "👇 <b>Select an action from the menu below or send a TXID / Address directly:</b>"
    )


def format_help_message(role: TelegramUserRole = TelegramUserRole.PUBLIC) -> str:
    """Format /help message dynamically listing only commands permitted for this role."""
    if role == TelegramUserRole.PUBLIC:
        return (
            "<b>HELP &amp; SUPPORT</b>\n\n"
            "Verify your USDT transactions and check wallet balances securely on "
            "BNB Smart Chain.\n\n"
            "• <b>Verify USDT:</b> Send a BSC transaction ID (TXID) to check whether the transfer "
            "is genuine and finalized.\n"
            "• <b>Check Balance:</b> Send a BSC wallet address to check its current verified USDT "
            "balance (up to 10 checks per day).\n\n"
            "<i>All verifications require dual-RPC consensus and BEP-126 finality.</i>"
        )

    lines = [
        "🛡 <b>COMMANDS & NAVIGATION</b>",
        DIVIDER,
        f"<i>Current Role: {role.value}</i>\n",
    ]

    # Verification commands
    lines.append("🔍 <b>Verification & Queries:</b>")
    lines.append("• Send any 66-character <b>TXID</b> directly to verify")
    lines.append("• Send any 42-character <b>Address</b> to check balance")
    lines.append("• <code>/verify &lt;tx_hash&gt; [amount]</code> — Verify BSC USDT transfer")
    lines.append("• <code>/balance [address]</code> — Check dual-RPC verified USDT balance")

    # Payment commands
    if role in (TelegramUserRole.OWNER, TelegramUserRole.ADMIN, TelegramUserRole.OPERATOR):
        lines.append("\n🧾 <b>Invoices & Settlement:</b>")
        lines.append("• <code>/invoice &lt;amount&gt;</code> — Create a new payment invoice")
        lines.append(
            "• <code>/allocate &lt;invoice_id&gt; &lt;tx_hash&gt; &lt;log_index&gt;</code> "
            "— Bind payment to invoice"
        )
        lines.append("• <code>/pending</code> — View invoices awaiting payment")
        lines.append("• <code>/history</code> — View recent payment and allocation records")

    # Report
    if role != TelegramUserRole.PUBLIC:
        lines.append("\n📑 <b>Auditing & Evidence:</b>")
        lines.append(
            "• <code>/report &lt;tx_hash&gt;</code> — View cryptographic verification evidence"
        )

    # Admin commands
    if role in (TelegramUserRole.OWNER, TelegramUserRole.ADMIN):
        lines.append("\n⚙️ <b>System Administration:</b>")
        lines.append("• <code>/health</code> — Check dual-RPC, database, and system status")

    if role == TelegramUserRole.OWNER:
        lines.append("• <code>/admins</code> — Manage authorized bot users and RBAC roles")

    lines.append(DIVIDER)
    lines.append("ℹ️ <i>All verifications require dual-RPC consensus and BEP-126 finality.</i>")
    return "\n".join(lines)


def format_verify_prompt() -> str:
    """Format Verify USDT prompt message."""
    return (
        "<b>VERIFY USDT</b>\n\n"
        "Send your transaction ID (TXID).\n"
        "We'll check supported networks automatically."
    )


def format_check_balance_prompt() -> str:
    """Format Check USDT Balance prompt message."""
    return "<b>CHECK USDT BALANCE</b>\n\nSend a BSC wallet address, Ethereum, or TRON address."


def format_invalid_wallet_message(raw_input: str | None = None) -> str:
    """Format message when submitted wallet address is invalid."""
    snippet = f"\n\nReceived: <code>{html.escape(raw_input[:64])}</code>" if raw_input else ""
    return (
        "<b>INVALID WALLET ADDRESS</b>\n\n"
        "Please send a valid EVM address (0x...) or TRON address (T...)."
        f"{snippet}"
    )


def format_invalid_txid_message(raw_input: str | None = None) -> str:
    """Format message when submitted TXID is invalid."""
    snippet = f"\n\nReceived: <code>{html.escape(raw_input[:64])}</code>" if raw_input else ""
    return (
        "<b>INVALID TRANSACTION ID</b>\n\n"
        "Please send a valid 64-character hexadecimal transaction hash (TXID)."
        f"{snippet}"
    )


def format_daily_limit_reached_message() -> str:
    """Format message when daily balance limit is exhausted."""
    return (
        "<b>DAILY LIMIT REACHED</b>\n\n"
        "Daily balance limit reached (10/10). Your allowance resets at 00:00 UTC."
    )


def format_verification_result(
    final_res: FinalizedVerificationResult,
    invoice_status_str: str = "NOT ALLOCATED",
) -> str:
    """Format comprehensive on-chain verification report for administrative operators."""
    v_res = final_res.verification_result
    f_evi = final_res.finality_evidence

    # Determine authoritative verdict banner strictly from final_res
    display_status = final_res.verdict_headline
    status_detail = final_res.verdict_detail

    # Transfer details
    matched = final_res.primary_matched_transfer
    if matched:
        amount_str = f"<b>{matched.amount_usdt} USDT</b>"
        receiver_str = f"<code>{_truncate_addr(matched.to_address)}</code>"
        sender_str = f"<code>{_truncate_addr(matched.from_address)}</code>"
        contract_matched = "✅ MATCHED (0x55d3...7955)"
    else:
        amount_str = f"<b>{v_res.amount_usdt} USDT</b>" if v_res.amount_usdt is not None else "N/A"
        receiver_str = f"<code>{_truncate_addr(v_res.receiver)}</code>"
        sender_str = f"<code>{_truncate_addr(v_res.sender)}</code>"
        contract_matched = "❌ MISMATCH / NOT FOUND"

    # Transaction status
    tx_status_str = (
        "✅ SUCCESS"
        if v_res.transaction_status == 1
        else ("❌ REVERTED" if v_res.transaction_status == 0 else "⚠️ UNKNOWN")
    )

    # Finality
    confs = f_evi.confirmations
    req_confs = f_evi.required_confirmations
    if f_evi.verification_status == FinalityStatus.FINALIZED:
        finality_str = f"✅ FINALIZED ({confs}/{req_confs} blocks)"
    else:
        finality_str = f"⚠️ {f_evi.verification_status} ({confs}/{req_confs} blocks)"

    rpc_evidence_str = (
        "✅ CONSISTENT (Dual-RPC Consensus)" if v_res.rpc_agreement else "❌ CONFLICT / DEGRADED"
    )
    tx_hash = html.escape(v_res.transaction_hash)
    log_idx_str = str(matched.log_index) if matched else "N/A"
    raw_amt_str = str(matched.raw_amount) if matched else str(v_res.raw_amount or "N/A")
    block_num_str = str(v_res.block_number or "N/A")
    block_hash_str = html.escape(str(v_res.block_hash or "N/A"))
    verified_ts = v_res.verified_at.strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "🛡 <b>USDT GUARDIAN — VERIFICATION REPORT</b>",
        DIVIDER,
        f"<b>Verdict:</b> <b>{display_status}</b>",
        f"<i>{status_detail}</i>\n",
        f"💵 <b>Amount:</b> {amount_str} (Raw: <code>{raw_amt_str}</code>)",
        "🌐 <b>Network:</b> BSC Mainnet (Chain ID 56)",
        "🪙 <b>Token:</b> Binance-Peg BSC-USD (USDT)",
        f"📑 <b>Contract:</b> <code>0x55d3...7955</code> ({contract_matched})\n",
        f"📤 <b>Sender:</b> {sender_str}",
        f"📥 <b>Receiver:</b> {receiver_str}",
        f"🔢 <b>Log Index:</b> <code>{log_idx_str}</code>",
        f"📦 <b>Block Number:</b> <code>{block_num_str}</code>",
        f"<b>Block Hash:</b> <code>{block_hash_str}</code>\n",
        f"⛓ <b>Execution:</b> {tx_status_str}",
        f"🔒 <b>Finality:</b> {finality_str}",
        f"📡 <b>RPC Evidence:</b> {rpc_evidence_str}",
        f"🧾 <b>Invoice:</b> {html.escape(invoice_status_str)}\n",
        f"⚙️ <b>Algorithm:</b> <code>{f_evi.verification_algorithm_version}</code>",
        f"🔑 <b>Digest:</b> <code>{f_evi.evidence_digest}</code>",
        f"📊 <b>Decision:</b> <code>{final_res.final_status}</code>\n"
        f"<b>Reason Code:</b> <code>{final_res.final_reason_code}</code>\n"
        f"<i>(Phase 3 Match: <code>{v_res.decision_status}</code> / "
        f"<code>{v_res.reason_code}</code>)</i>",
        f"🕒 <b>Verified At:</b> {verified_ts}",
    ]

    if v_res.address_poisoning_warning:
        lines.append(f"\n{v_res.address_poisoning_warning}")

    lines.extend(
        [
            DIVIDER,
            f"⛓ <b>TX Hash:</b> <code>{tx_hash}</code>",
        ]
    )
    return "\n".join(lines)


def format_multiple_transfers_message(transfers: list[DecodedTransfer], tx_hash: str) -> str:
    """Format message when multiple transfer events exist in the same transaction."""
    clean_tx = html.escape(tx_hash)
    lines = [
        "⚠️ <b>MULTIPLE TRANSFER EVENTS DETECTED</b>",
        DIVIDER,
        f"Transaction contains <b>{len(transfers)} transfer events</b> on BSC USDT contract.",
        "Please select which log index to inspect:\n",
    ]
    for t in transfers:
        lines.append(
            f"• <b>Log Index:</b> <code>{t.log_index}</code> | "
            f"<b>Amount:</b> <b>{t.amount_usdt} USDT</b>\n"
            f"  📤 From: <code>{_truncate_addr(t.from_address)}</code>\n"
            f"  📥 To: <code>{_truncate_addr(t.to_address)}</code>"
        )
    lines.append(f"\n{DIVIDER}")
    lines.append(
        "<i>To allocate, run:</i>\n"
        f"<code>/allocate &lt;invoice_id&gt; {clean_tx} &lt;log_index&gt;</code>"
    )
    return "\n".join(lines)


def format_balance_message(
    wallet_address: str,
    balance: BalanceResult | None,
    remaining_checks: int | None = None,
    network: Any = None,
) -> str:
    """Format redesigned Check Balance result supporting multi-chain networks."""
    clean_addr = _truncate_addr(wallet_address)
    net_val = getattr(balance, "network", None) or network
    if not net_val:
        net_val = (
            SupportedNetwork.TRON if is_valid_tron_address(wallet_address) else SupportedNetwork.BSC
        )
    net_display = _get_network_display_name(net_val)

    if balance is not None and balance.status == "CONSISTENT" and balance.balance_usdt is not None:
        rem_line = (
            f"\n\n<i>{remaining_checks}/10 checks remaining today</i>"
            if remaining_checks is not None
            else ""
        )
        return (
            "<b>USDT BALANCE</b>\n\n"
            f"Wallet: <code>{clean_addr}</code>\n"
            f"Balance: <b>{balance.balance_usdt:,.2f} USDT</b>\n"
            f"Network: {net_display}\n"
            f"Status: <b>Verified</b>{rem_line}"
        )
    return (
        "<b>USDT BALANCE</b>\n\n"
        f"Wallet: <code>{clean_addr}</code>\n"
        "Status: <b>Unverifiable</b>\n"
        f"Network: {net_display}\n\n"
        "The balance for this address could not be verified on-chain. Please try again later."
    )


def format_multi_network_balance_message(
    wallet_address: str,
    bsc_balance: BalanceResult | None,
    eth_balance: BalanceResult | None,
    remaining_checks: int | None = None,
) -> str:
    """Format combined EVM USDT balance across both BNB Chain and Ethereum."""
    clean_addr = _truncate_addr(wallet_address)
    rem_line = (
        f"\n\n<i>{remaining_checks}/10 checks remaining today</i>"
        if remaining_checks is not None
        else ""
    )

    if (
        bsc_balance is not None
        and bsc_balance.status == "CONSISTENT"
        and bsc_balance.balance_usdt is not None
    ):
        bsc_str = f"<b>{bsc_balance.balance_usdt:,.2f} USDT</b> (Verified)"
    else:
        bsc_str = "<i>Unverifiable</i>"

    if (
        eth_balance is not None
        and eth_balance.status == "CONSISTENT"
        and eth_balance.balance_usdt is not None
    ):
        eth_str = f"<b>{eth_balance.balance_usdt:,.2f} USDT</b> (Verified)"
    else:
        eth_str = "<i>Unverifiable</i>"

    return (
        "<b>USDT BALANCE (BOTH NETWORKS)</b>\n\n"
        f"Wallet: <code>{clean_addr}</code>\n\n"
        f"🟡 <b>BNB Smart Chain:</b>\n"
        f"Balance: {bsc_str}\n\n"
        f"🔷 <b>Ethereum (ERC-20):</b>\n"
        f"Balance: {eth_str}"
        f"{rem_line}"
    )


def format_select_network_prompt() -> str:
    """Format prompt for manual network selection."""
    return "<b>VERIFY USDT</b>\n\nSelect Network:"


def format_tx_not_found_message(tx_hash: str, network_name: str | None = None) -> str:
    """Format safe message when a transaction is absent on the selected chain or all networks."""
    clean_tx = _truncate_addr(tx_hash) if len(tx_hash) < 64 else f"{tx_hash[:10]}...{tx_hash[-8:]}"
    if network_name:
        return (
            "🔍 <b>TRANSACTION NOT FOUND</b>\n\n"
            f"Transaction <code>{html.escape(clean_tx)}</code> could not be located on "
            f"<b>{html.escape(network_name)}</b>.\n\n"
            "• The transaction may not have been broadcast yet.\n"
            "• Or it may have been submitted on a different blockchain network.\n\n"
            "<i>Please verify the TXID and ensure you selected the correct network.</i>"
        )
    return (
        "❌ <b>TRANSACTION NOT FOUND</b>\n\n"
        f"Transaction <code>{html.escape(clean_tx)}</code> was not found on any supported network "
        "(BNB Smart Chain, Ethereum, TRON).\n\n"
        "<i>Please verify the transaction ID and ensure it has been broadcast.</i>"
    )


def format_network_detection_incomplete_message(tx_hash: str, detail: str = "") -> str:
    """Format message when network detection could not query all networks reliably."""
    clean_tx = _truncate_addr(tx_hash) if len(tx_hash) < 64 else f"{tx_hash[:10]}...{tx_hash[-8:]}"
    return (
        "⚠️ <b>NETWORK DETECTION INCOMPLETE</b>\n\n"
        f"Transaction <code>{html.escape(clean_tx)}</code> could not be automatically confirmed "
        "because some network providers are temporarily unresponsive.\n\n"
        "Please select your network manually below:"
    )


def format_ambiguous_network_message(tx_hash: str, matching_networks: list[Any]) -> str:
    """Format message when a transaction hash exists on multiple networks."""
    clean_tx = _truncate_addr(tx_hash) if len(tx_hash) < 64 else f"{tx_hash[:10]}...{tx_hash[-8:]}"
    nets = ", ".join(str(getattr(n, "value", n)).upper() for n in matching_networks)
    return (
        "⚠️ <b>MULTIPLE NETWORKS DETECTED</b>\n\n"
        f"Transaction <code>{html.escape(clean_tx)}</code> exists on multiple networks: {nets}.\n\n"
        "Please choose which network to verify:"
    )


def format_invoice_message(payment: PaymentResponse) -> str:
    """Format newly created or retrieved payment invoice."""
    exp_str = (
        payment.expires_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if payment.expires_at
        else "Never (No Expiration)"
    )
    is_paid = payment.status == "PAID"
    status_emoji = "🟢" if payment.status == "OPEN" else ("✅" if is_paid else "❌")

    return (
        "🧾 <b>USDT PAYMENT INVOICE</b>\n"
        f"{DIVIDER}\n"
        f"<b>Invoice ID:</b> <code>{payment.id}</code>\n"
        f"<b>Status:</b> {status_emoji} <b>{payment.status}</b>\n"
        f"💵 <b>Expected Amount:</b> <b>{payment.expected_amount_usdt} USDT</b>\n"
        f"🔢 <b>Base Units:</b> <code>{payment.expected_amount_raw}</code>\n\n"
        "🌐 <b>Network:</b> BSC Mainnet (Chain ID 56)\n"
        f"📑 <b>Token Contract:</b> <code>{payment.token_contract}</code>\n"
        f"📥 <b>Receiving Wallet:</b> <code>{payment.wallet_id}</code>\n"
        f"🕒 <b>Expires At:</b> {exp_str}\n"
        f"🔑 <b>Idempotency Key:</b> <code>{html.escape(payment.idempotency_key)}</code>\n"
        f"{DIVIDER}\n"
        "<i>Once payment is mined on BSC, run:</i>\n"
        f"<code>/verify &lt;tx_hash&gt; {payment.expected_amount_usdt}</code>\n"
        f"<i>or</i> <code>/allocate {payment.id} &lt;tx_hash&gt; 0</code>"
    )


def format_allocation_result(
    alloc_res: AllocationResult,
    payment: PaymentResponse | None = None,
) -> str:
    """Format payment allocation execution outcome."""
    if alloc_res.outcome == PaymentServiceOutcome.PAYMENT_PAID:
        ts_str = (
            alloc_res.allocated_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if alloc_res.allocated_at
            else "Just now"
        )
        return (
            "✅ <b>PAYMENT SUCCESSFULLY ALLOCATED & SETTLED</b>\n"
            f"{DIVIDER}\n"
            f"🧾 <b>Invoice ID:</b> <code>{alloc_res.payment_id}</code>\n"
            f"<b>Outcome:</b> <b>{alloc_res.outcome}</b>\n"
            f"<b>Allocation ID:</b> <code>{alloc_res.allocation_id}</code>\n"
            f"<b>Chain Event ID:</b> <code>{alloc_res.chain_event_id}</code>\n"
            f"<b>Evidence Digest:</b> <code>{alloc_res.evidence_digest}</code>\n"
            f"🕒 <b>Settled At:</b> {ts_str}\n"
            f"{DIVIDER}\n"
            "<i>Database integrity constraints committed atomically.</i>"
        )
    return (
        "❌ <b>PAYMENT ALLOCATION FAILED</b>\n"
        f"{DIVIDER}\n"
        f"🧾 <b>Invoice ID:</b> <code>{alloc_res.payment_id}</code>\n"
        f"<b>Outcome:</b> <b>{alloc_res.outcome}</b>\n"
        f"<b>Detail:</b> {html.escape(alloc_res.detail)}\n"
        f"{DIVIDER}\n"
        "<i>Invoice remains unpaid. No ledger state changed.</i>"
    )


def format_history_message(payments: list[PaymentResponse]) -> str:
    """Format /history summary of recent invoices."""
    if not payments:
        return f"📋 <b>PAYMENT HISTORY</b>\n{DIVIDER}\n<i>No payment records found.</i>"

    lines = [
        "📋 <b>PAYMENT HISTORY</b>",
        DIVIDER,
    ]
    for p in payments[:15]:
        status_icon = "⚠️" if p.status == "OPEN" else ("✅" if p.status == "PAID" else "❌")
        created = p.created_at.strftime("%m-%d %H:%M")
        lines.append(
            f"{status_icon} <code>{p.id}</code>\n"
            f"   <b>{p.expected_amount_usdt} USDT</b> | {p.status} ({created} UTC)"
        )
    lines.append(DIVIDER)
    return "\n".join(lines)


def format_pending_message(payments: list[PaymentResponse]) -> str:
    """Format /pending summary of open invoices."""
    open_payments = [p for p in payments if p.status == "OPEN"]
    if not open_payments:
        return (
            f"⏳ <b>PENDING INVOICES</b>\n{DIVIDER}\n<i>No pending invoices awaiting payment.</i>"
        )

    lines = [
        f"⏳ <b>PENDING INVOICES ({len(open_payments)})</b>",
        DIVIDER,
    ]
    for p in open_payments[:15]:
        exp = p.expires_at.strftime("%m-%d %H:%M UTC") if p.expires_at else "No expiry"
        lines.append(f"• <code>{p.id}</code>\n  <b>{p.expected_amount_usdt} USDT</b> | Exp: {exp}")
    lines.append(DIVIDER)
    return "\n".join(lines)


def format_report_message(chain_event: ChainEvent, evidence: VerificationEvidence | None) -> str:
    """Format /report immutable blockchain evidence record conforming to Step 9 standards."""
    amount_usdt = Decimal(chain_event.amount_raw) / Decimal(10**18)
    ts_str = chain_event.block_timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "📑 <b>ON-CHAIN EVIDENCE REPORT</b>",
        DIVIDER,
        "🌐 <b>Network:</b> BNB Smart Chain (Chain ID 56)",
        f"📑 <b>Approved Token Contract:</b> <code>{chain_event.token_contract}</code>",
        f"⛓ <b>Transaction Hash:</b> <code>{chain_event.tx_hash}</code>",
        "⚙️ <b>Execution Status:</b> 1 (Success)",
        f"📤 <b>Sender:</b> <code>{chain_event.sender_address}</code>",
        f"📥 <b>Receiver:</b> <code>{chain_event.recipient_address}</code>",
        f"💵 <b>Amount:</b> <b>{amount_usdt} USDT</b> (Raw: <code>{chain_event.amount_raw}</code>)",
        f"🔢 <b>Log Index:</b> <code>{chain_event.log_index}</code>",
        f"📦 <b>Block Number:</b> <code>{chain_event.block_number}</code>",
        f"<b>Block Hash:</b> <code>{chain_event.block_hash}</code>",
        f"🕒 <b>Block Timestamp:</b> {ts_str}",
    ]
    if evidence:
        lines.extend(
            [
                f"\n🔒 <b>Finality Status:</b> <b>{evidence.verification_status}</b>",
                "📡 <b>Provider Agreement:</b> Dual-RPC Consensus (Agreed)",
                f"<b>Algorithm Version:</b> {evidence.verification_algorithm_version}",
                f"<b>Evidence Digest:</b> <code>{evidence.evidence_digest}</code>",
                f"<b>Final Decision:</b> {evidence.verification_status}",
                f"🕒 <b>Verified At:</b> {evidence.verified_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            ]
        )
    lines.append(DIVIDER)
    return "\n".join(lines)


def format_health_message(health_info: dict[str, Any]) -> str:
    """Format sanitized /health status for OWNER and ADMIN."""
    rpc_state = health_info.get("rpc_state", "UNKNOWN")
    db_state = health_info.get("database_state", "UNKNOWN")
    env = health_info.get("environment", "development")
    kill_switch = health_info.get("kill_switch_state", "ACTIVE")
    concurrency = health_info.get("concurrency_slots", "0/2")
    resources = health_info.get("system_resources", {})

    icon_rpc = "✅" if rpc_state == "HEALTHY" else ("⚠️" if rpc_state == "DEGRADED" else "❌")
    icon_db = "✅" if db_state == "CONNECTED" else "❌"
    icon_ks = "🟢" if kill_switch == "NORMAL" else "🔴"

    res_lines = ""
    if resources:
        res_lines = (
            f"\n📊 <b>Host SRE Resources:</b>\n"
            f"  • Memory (RSS): <code>{resources.get('memory_mb', 'N/A')} MB</code>\n"
            f"  • Disk Free: <code>{resources.get('disk_free_gb', 'N/A')} GB</code>\n"
            f"  • Load Avg (1m): <code>{resources.get('load_avg_1m', 'N/A')}</code>\n"
        )

    return (
        "🏥 <b>SYSTEM HEALTH MONITOR & PRODUCTION SRE</b>\n"
        f"{DIVIDER}\n"
        f"🏷 <b>Environment:</b> {html.escape(env)}\n"
        f"📡 <b>RPC Infrastructure:</b> {icon_rpc} <b>{html.escape(rpc_state)}</b>\n"
        f"🗄 <b>Database Connection:</b> {icon_db} <b>{html.escape(db_state)}</b>\n"
        f"🛡 <b>Emergency Kill Switch:</b> {icon_ks} <b>{html.escape(kill_switch)}</b>\n"
        f"⚡ <b>Active Verification Slots:</b> <code>{concurrency}</code>\n"
        "🔒 <b>Operating Mode:</b> Watch-Only (Zero Private Keys)\n"
        f"{res_lines}"
        f"🕒 <b>Timestamp:</b> {html.escape(health_info.get('timestamp', ''))}\n"
        f"{DIVIDER}"
    )


def format_admins_message(users: list[TelegramUser], owner_id: int | None) -> str:
    """Format /admins list of authorized bot users for OWNER."""
    lines = [
        "👥 <b>AUTHORIZED TELEGRAM USERS & RBAC</b>",
        DIVIDER,
        f"👑 <b>Bootstrap Owner ID:</b> <code>{owner_id or 'Not Set'}</code>\n",
    ]
    if not users:
        lines.append("<i>No additional users registered in database.</i>")
    else:
        for u in users:
            status = "✅ Active" if u.is_active else "❌ Revoked"
            uname = f"(@{html.escape(u.username)})" if u.username else ""
            lines.append(f"• <code>{u.telegram_id}</code> {uname} — <b>{u.role}</b> [{status}]")
    lines.append(f"\n{DIVIDER}")
    lines.append("<b>Usage:</b>")
    lines.append("• Add/Update: <code>/admins add &lt;id&gt; &lt;role&gt; [label]</code>")
    lines.append("• Revoke: <code>/admins revoke &lt;id&gt;</code>")
    return "\n".join(lines)


def format_incoming_transfer_alert(
    amount_usdt: Decimal | str,
    receiver_address: str,
    tx_hash: str,
    invoice_status_str: str = "NOT ALLOCATED",
    network: str = "BSC Mainnet",
    token_status: str = "VERIFIED",
    tx_status: str = "SUCCESS",
    finality_status: str = "FINALIZED",
    rpc_evidence: str = "CONSISTENT",
) -> str:
    """Format automated wallet monitoring transfer detection notification."""
    clean_receiver = _truncate_addr(receiver_address)
    clean_tx = html.escape(tx_hash)
    clean_amt = html.escape(str(amount_usdt))

    return (
        "🛡 <b>USDT GUARDIAN PRO</b>\n"
        f"{DIVIDER}\n"
        "✅ <b>FINALIZED USDT RECEIVED</b>\n\n"
        f"💵 <b>Amount:</b> <b>{clean_amt} USDT</b>\n"
        f"🌐 <b>Network:</b> {html.escape(network)}\n"
        f"🪙 <b>Token Contract:</b> {html.escape(token_status)}\n"
        f"📥 <b>Receiver:</b> <code>{clean_receiver}</code>\n"
        f"⛓ <b>Transaction:</b> {html.escape(tx_status)}\n"
        f"🔒 <b>Finality:</b> <b>{html.escape(finality_status)}</b>\n"
        f"📡 <b>RPC Evidence:</b> {html.escape(rpc_evidence)}\n"
        f"🧾 <b>Invoice Status:</b> <b>{html.escape(invoice_status_str)}</b>\n"
        f"{DIVIDER}\n"
        f"⛓ <b>TX Hash:</b> <code>{clean_tx}</code>"
    )


def format_address_overview_message(
    wallet_address: str,
    balance: BalanceResult,
    recent_events: list[ChainEvent] | None = None,
) -> str:
    """Format address inspection overview with dual-RPC balance and disclaimers."""
    clean_addr = html.escape(wallet_address)
    ts_str = balance.observed_at.strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "👛 <b>WALLET ADDRESS INSPECTION</b>",
        DIVIDER,
        f"<b>Address:</b> <code>{clean_addr}</code>",
        "<b>Token:</b> Binance-Peg BSC-USD (USDT)",
        "<b>Contract:</b> <code>0x55d398326f99059fF775485246999027B3197955</code>\n",
    ]

    if balance.status == "CONSISTENT" and balance.balance_usdt is not None:
        lines.append(f"💵 <b>Verified Balance:</b> <b>{balance.balance_usdt:,.2f} USDT</b>")
        lines.append(
            f"📡 <b>Consensus:</b> ✅ Dual-RPC Verified at Block "
            f"<code>{balance.block_number}</code>"
        )
    else:
        lines.append(f"<b>Balance Status:</b> ⚠️ {html.escape(balance.status)}")
        lines.append(f"<b>Detail:</b> {html.escape(balance.detail)}")

    lines.append(f"🕒 <b>Observed At:</b> {ts_str}\n")
    lines.append("📋 <b>Available Indexed Incoming Transfers:</b>")

    if recent_events:
        for idx, ev in enumerate(recent_events[:5], start=1):
            amt_dec = base_units_to_usdt(int(ev.amount_raw))
            amt = html.escape(str(amt_dec))
            sender = _truncate_addr(ev.sender_address)
            tx = html.escape(ev.tx_hash[:16]) + "..."
            is_lure, _ = is_dust_or_zero_transfer(amt_dec)
            lure_badge = " ⚠️ [SUSPECTED POISONING LURE]" if is_lure else ""
            lines.append(
                f"  [{idx}] <b>{amt} USDT</b>{lure_badge} from <code>{sender}</code> "
                f"(Block #{ev.block_number}, Log {ev.log_index})\n"
                f"      TX: <code>{tx}</code>"
            )
        lines.append(
            "\n⚠️ <b>Address Poisoning Advisory:</b>\n"
            "<i>Never copy recipient addresses from unverified transfer history. Attackers send "
            "zero-value or dust transactions from vanity lookalike addresses to trick users into "
            "copying the wrong address. Always verify full 20-byte recipient addresses.</i>"
        )
    else:
        lines.append("  <i>No incoming transfers recorded in local index.</i>")

    lines.append(f"\n{DIVIDER}")
    lines.append("ℹ️ <b>Coverage Note:</b>")
    lines.append(
        "<i>History displays available events indexed by this node; "
        "it does not guarantee complete historical archive coverage. "
        "An address query alone DOES NOT prove a specific invoice payment. "
        "Verification requires the exact transaction hash.</i>"
    )

    return "\n".join(lines)


VERDICT_PAYMENT = "✅ PAYMENT VERIFIED"
VERDICT_GENUINE = "✅ GENUINE USDT VERIFIED"
VERDICT_COUNTERFEIT = "❌ CONFIRMED COUNTERFEIT TOKEN"
VERDICT_PENDING = "⏳ PENDING"
VERDICT_UNVERIFIABLE = "⚠️ UNVERIFIABLE"

SAFETY_NOTE = (
    "This verifies the on-chain transfer. Check the receiver before accepting it as your payment."
)


def determine_public_verdict(final_res: FinalizedVerificationResult) -> str:
    """Determine the primary prominent verdict string according to affirmative evidence.

    Two distinct affirmative verdicts:
    - ✅ PAYMENT VERIFIED: Displayed ONLY when the user supplies an expected receiving address
      and payment amount, and both match the finalized on-chain transfer.
    - ✅ GENUINE USDT VERIFIED: The approved token contract, transfer event, execution status,
      dual-RPC agreement, and finality are verified. Confirms an authentic on-chain transfer,
      not payment to a particular user (e.g. when verifying a TXID alone).

    Other states:
    - ❌ CONFIRMED COUNTERFEIT TOKEN: Affirmative unapproved/counterfeit token contract detected.
    - ⏳ PENDING: Valid candidate transfer awaiting validator block confirmations or unmined.
    - ⚠️ UNVERIFIABLE: Missing, reverted, wrong receiver, wrong amount, zero value, ambiguous,
      or RPC conflict (never labeled as counterfeit without affirmative evidence).
    """
    v_res = final_res.verification_result
    f_evi = final_res.finality_evidence
    status = final_res.final_status

    is_payment_matched = (
        final_res.is_finalized
        and v_res.is_payment_mode
        and v_res.payment_recipient_matched is True
        and v_res.payment_amount_matched is True
    )
    if is_payment_matched:
        return VERDICT_PAYMENT

    if final_res.is_finalized and status in (
        DecisionStatus.GENUINE_TRANSFER_FINALIZED,
        DecisionStatus.PAYMENT_MATCH_CONFIRMED,
    ):
        return VERDICT_GENUINE

    if (
        status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED
        or v_res.reason_code == ReasonCode.COUNTERFEIT_TOKEN_DETECTED
        or (v_res.unapproved_transfers_count > 0 and not final_res.primary_matched_transfer)
    ):
        return VERDICT_COUNTERFEIT

    if (
        status
        in (
            DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER,
            DecisionStatus.WRONG_RECEIVER,
            DecisionStatus.AMOUNT_MISMATCH,
            DecisionStatus.ZERO_VALUE,
            DecisionStatus.FAILED_TRANSACTION,
            DecisionStatus.TRANSACTION_NOT_FOUND,
            DecisionStatus.UNVERIFIABLE,
        )
        or v_res.decision_status
        in (
            DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER,
            DecisionStatus.WRONG_RECEIVER,
            DecisionStatus.AMOUNT_MISMATCH,
            DecisionStatus.ZERO_VALUE,
            DecisionStatus.FAILED_TRANSACTION,
            DecisionStatus.TRANSACTION_NOT_FOUND,
            DecisionStatus.UNVERIFIABLE,
        )
        or v_res.reason_code
        in (
            ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER,
            ReasonCode.WRONG_RECEIVER,
            ReasonCode.AMOUNT_MISMATCH,
            ReasonCode.ZERO_VALUE,
            ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
            ReasonCode.TRANSACTION_NOT_FOUND,
            ReasonCode.RPC_CONFLICT,
            ReasonCode.RPC_UNAVAILABLE,
        )
    ):
        return VERDICT_UNVERIFIABLE

    if (
        status in (DecisionStatus.AWAITING_FINALITY, DecisionStatus.PENDING)
        or f_evi.verification_status == FinalityStatus.AWAITING_FINALITY
        or v_res.decision_status == DecisionStatus.PENDING
    ):
        return VERDICT_PENDING

    return VERDICT_UNVERIFIABLE


def determine_public_verdict_from_data(data: dict[str, Any]) -> str:
    """Determine public verdict from stored callback payload."""
    if "verdict" in data and data["verdict"] in (
        VERDICT_PAYMENT,
        VERDICT_GENUINE,
        VERDICT_COUNTERFEIT,
        VERDICT_PENDING,
        VERDICT_UNVERIFIABLE,
    ):
        return str(data["verdict"])

    # Backward compatibility with older stored verdict
    if data.get("verdict") == "✅ GENUINE USDT":
        if (
            data.get("is_payment_mode")
            and data.get("payment_recipient_matched") is True
            and data.get("payment_amount_matched") is True
        ):
            return VERDICT_PAYMENT
        return VERDICT_GENUINE

    final_status = str(data.get("final_status", "")).upper()
    verdict_headline = str(data.get("verdict_headline", "")).upper()
    finality_status = str(data.get("finality_status", "")).upper()
    is_payment_mode = bool(data.get("is_payment_mode", False))
    recv_matched = data.get("payment_recipient_matched") is True
    amt_matched = data.get("payment_amount_matched") is True

    if "FINALIZED" in finality_status and is_payment_mode and recv_matched and amt_matched:
        return VERDICT_PAYMENT

    if (
        "GENUINE" in final_status
        or "PAYMENT_MATCH" in final_status
        or "GENUINE" in verdict_headline
        or "PAYMENT MATCH" in verdict_headline
    ):
        if "FINALIZED" in finality_status:
            return VERDICT_GENUINE
        if "AWAITING" in finality_status:
            return VERDICT_PENDING

    if (
        "COUNTERFEIT" in final_status
        or "COUNTERFEIT" in verdict_headline
        or "FAKE TOKEN DETECTED" in verdict_headline
    ):
        return VERDICT_COUNTERFEIT

    if (
        "NO_SUPPORTED_TOKEN_TRANSFER" in final_status
        or "NO SUPPORTED" in verdict_headline
        or "WRONG_RECEIVER" in final_status
        or "AMOUNT_MISMATCH" in final_status
        or "ZERO_VALUE" in final_status
        or "FAILED" in final_status
        or "TRANSACTION_NOT_FOUND" in final_status
    ):
        return VERDICT_UNVERIFIABLE

    if (
        "AWAITING_FINALITY" in final_status
        or "AWAITING" in finality_status
        or "PENDING" in verdict_headline
        or "AWAITING FINALITY" in verdict_headline
    ):
        return VERDICT_PENDING

    return VERDICT_UNVERIFIABLE


def format_public_verification_result(
    final_res: FinalizedVerificationResult,
) -> str:
    """Format redesigned public verification report.

    Displays ONLY:
    - Verdict: ✅ PAYMENT VERIFIED, ✅ GENUINE USDT VERIFIED,
      ❌ CONFIRMED COUNTERFEIT TOKEN, ⏳ PENDING, or ⚠️ UNVERIFIABLE
    - Amount: token amount (e.g. 100.00 USDT)
    - Network: BNB Smart Chain (BSC)
    - Shortened sender: 0x1234...5678
    - Shortened receiver: 0x1234...5678
    - Finality status: ✅ Finalized, ⏳ Awaiting Finality, or ⚠️ Unverifiable

    Removes repeated verdict text, raw amounts, excessive emojis, long confirmation counts,
    block hashes, algorithm versions, RPC details, internal status codes, and large disclaimers.
    Lengthy Payment Notice and Risk Notice paragraphs are removed for maximum clarity.
    """
    v_res = final_res.verification_result
    f_evi = final_res.finality_evidence
    matched = final_res.primary_matched_transfer

    verdict = determine_public_verdict(final_res)

    is_no_usdt = (
        final_res.final_status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
        or v_res.reason_code == ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER
        or v_res.decision_status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
    )

    if matched:
        amount_str = f"<b>{matched.amount_usdt} USDT</b>"
    elif v_res.amount_usdt is not None:
        amount_str = f"<b>{v_res.amount_usdt} USDT</b>"
    elif is_no_usdt:
        amount_str = "<b>0.00 USDT (No USDT Transfer)</b>"
    else:
        amount_str = "<b>N/A</b>"

    raw_sender = matched.from_address if matched else v_res.sender
    raw_receiver = matched.to_address if matched else v_res.receiver
    sender_str = f"<code>{_truncate_addr(raw_sender)}</code>" if raw_sender else "<code>N/A</code>"
    receiver_str = (
        f"<code>{_truncate_addr(raw_receiver)}</code>" if raw_receiver else "<code>N/A</code>"
    )

    if final_res.is_finalized or f_evi.verification_status == FinalityStatus.FINALIZED:
        finality_str = "✅ Finalized"
    elif f_evi.verification_status == FinalityStatus.AWAITING_FINALITY:
        finality_str = "⏳ Awaiting Finality"
    else:
        finality_str = "⚠️ Unverifiable"

    net_val = (
        f_evi.provider_evidence.get("network")
        if f_evi.provider_evidence and isinstance(f_evi.provider_evidence, dict)
        else None
    )
    net_name = _get_network_display_name(net_val, chain_id=v_res.chain_id)

    lines = [
        f"<b>Verdict:</b> <b>{verdict}</b>\n",
        f"💵 <b>Amount:</b> {amount_str}",
        f"🌐 <b>Network:</b> {net_name}",
        f"📤 <b>Sender:</b> {sender_str}",
        f"📥 <b>Receiver:</b> {receiver_str}",
        f"🔒 <b>Finality:</b> {finality_str}",
    ]

    if is_no_usdt:
        lines.append(
            "\n⚠️ <b>Notice:</b> No USDT transfer found in this transaction.\n"
            "<i>(The transaction was mined on-chain, but it does not contain a supported USDT transfer event)</i>"
        )

    # Payment confirmation details if in payment mode
    if v_res.is_payment_mode:
        recv_match_str = (
            "✅ Matched"
            if v_res.payment_recipient_matched is True
            else ("❌ Not Matched" if v_res.payment_recipient_matched is False else "N/A")
        )
        amt_match_str = (
            "✅ Matched"
            if v_res.payment_amount_matched is True
            else ("❌ Not Matched" if v_res.payment_amount_matched is False else "N/A")
        )
        lines.extend(
            [
                f"\n🎯 <b>Payment Recipient:</b> {recv_match_str}",
                f"💵 <b>Payment Amount:</b> {amt_match_str}",
            ]
        )

    # Address poisoning warning if lookalike detected
    if v_res.address_poisoning_warning:
        lines.append(f"\n{v_res.address_poisoning_warning}")

    return "\n".join(lines)


def format_verification_more_info(data: dict[str, Any]) -> str:
    """Format safe 'More Info' view retrieved from secure server-side callback reference.

    Shows public-safe transaction evidence:
    - Full transaction hash
    - Official token contract
    - Transfer amount
    - Full sender & receiver addresses
    - Block number & finality status

    Never exposes internal infrastructure, RPC URLs, or private invoice information.
    Lengthy Payment Notice and Risk Notice paragraphs are removed for maximum clarity.
    """
    tx_hash = html.escape(str(data.get("tx_hash", "N/A")))
    sender = html.escape(str(data.get("sender", "N/A")))
    receiver = html.escape(str(data.get("receiver", "N/A")))
    contract = html.escape(str(data.get("contract", "0x55d398326f99059fF775485246999027B3197955")))
    amount = html.escape(str(data.get("amount_usdt", "N/A")))
    block_number = html.escape(str(data.get("block_number", "N/A")))
    finality_raw = str(data.get("finality_status", "FINALIZED")).upper()
    if "FINALIZED" in finality_raw:
        finality_display = "✅ FINALIZED"
    elif "AWAITING" in finality_raw:
        finality_display = "⏳ Awaiting Finality"
    else:
        finality_display = "⚠️ Unverifiable"

    confs = data.get("confirmations", 0)
    req_confs = data.get("required_confirmations", 15)
    tx_status = data.get("tx_status", 1)
    tx_status_str = "✅ SUCCESS (1)" if tx_status == 1 else "❌ REVERTED (0)"

    amt_str = f"{amount} USDT" if amount != "N/A" and "USDT" not in amount else amount

    net_val = str(data.get("network", "")).lower()
    cid_val = data.get("chain_id")
    if net_val == "ethereum" or cid_val == 1:
        token_desc = "<i>(Tether USD₮ / ERC-20)</i>\n"
    elif net_val == "tron" or cid_val == 728126428:
        token_desc = "<i>(Tether USD₮ / TRC-20)</i>\n"
    else:
        token_desc = "<i>(Binance-Peg BSC-USD / BEP-20)</i>\n"

    lines = [
        "📋 <b>USDT GUARDIAN — TRANSACTION DETAILS</b>",
        DIVIDER,
        f"⛓ <b>Transaction Hash:</b>\n<code>{tx_hash}</code>\n",
        f"🪙 <b>Official Token Contract:</b>\n<code>{contract}</code>",
        token_desc,
        f"💵 <b>Transfer Amount:</b> <b>{amt_str}</b>",
        f"📤 <b>Sender Address:</b>\n<code>{sender}</code>",
        f"📥 <b>Receiver Address:</b>\n<code>{receiver}</code>\n",
        f"📦 <b>Block Number:</b> <code>{block_number}</code>",
        f"⛓ <b>Execution Status:</b> {tx_status_str}",
        f"🔒 <b>Finality:</b> {finality_display} ({confs}/{req_confs} blocks)",
    ]
    return "\n".join(lines)


def format_public_verification_result_from_data(data: dict[str, Any]) -> str:
    """Reconstruct redesigned public verification result from callback reference data."""
    verdict = determine_public_verdict_from_data(data)

    amt = data.get("amount_usdt", "N/A")
    if amt != "N/A" and "USDT" not in str(amt):
        amount_str = f"<b>{amt} USDT</b>"
    else:
        amount_str = f"<b>{amt}</b>"

    sender_str = f"<code>{_truncate_addr(data.get('sender'))}</code>"
    receiver_str = f"<code>{_truncate_addr(data.get('receiver'))}</code>"

    finality_status = str(data.get("finality_status", "")).upper()
    if "FINALIZED" in finality_status:
        finality_str = "✅ Finalized"
    elif "AWAITING" in finality_status:
        finality_str = "⏳ Awaiting Finality"
    else:
        finality_str = "⚠️ Unverifiable"

    net_val = data.get("network")
    cid_val = data.get("chain_id")
    net_name = _get_network_display_name(net_val, chain_id=cid_val)

    is_no_usdt = (
        data.get("final_status") == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER.value
        or "NO SUPPORTED" in str(data.get("verdict_headline", "")).upper()
        or data.get("amount_usdt") == "0.00 USDT (No USDT Transfer)"
    )
    if is_no_usdt:
        amount_str = "<b>0.00 USDT (No USDT Transfer)</b>"

    lines = [
        f"<b>Verdict:</b> <b>{verdict}</b>\n",
        f"💵 <b>Amount:</b> {amount_str}",
        f"🌐 <b>Network:</b> {net_name}",
        f"📤 <b>Sender:</b> {sender_str}",
        f"📥 <b>Receiver:</b> {receiver_str}",
        f"🔒 <b>Finality:</b> {finality_str}",
    ]

    if is_no_usdt:
        lines.append(
            "\n⚠️ <b>Notice:</b> No USDT transfer found in this transaction.\n"
            "<i>(The transaction was mined on-chain, but it does not contain a supported USDT transfer event)</i>"
        )

    if data.get("is_payment_mode"):
        recv_match = data.get("payment_recipient_matched")
        amt_match = data.get("payment_amount_matched")
        recv_str = (
            "✅ Matched"
            if recv_match is True
            else ("❌ Not Matched" if recv_match is False else "N/A")
        )
        amt_str_val = (
            "✅ Matched"
            if amt_match is True
            else ("❌ Not Matched" if amt_match is False else "N/A")
        )
        lines.extend(
            [
                f"\n🎯 <b>Payment Recipient:</b> {recv_str}",
                f"💵 <b>Payment Amount:</b> {amt_str_val}",
            ]
        )

    if data.get("address_poisoning_warning"):
        lines.append(f"\n{data['address_poisoning_warning']}")

    return "\n".join(lines)
