"""Regression coverage for network-specific, payment-safe finalized caching."""

from guardian.security.rate_limiter import PersistentRateLimiter


def test_finalized_cache_identity_isolated_by_network():
    tx = "0x" + "1a" * 32
    bsc_key = PersistentRateLimiter._cache_identity(tx, "bsc")
    eth_key = PersistentRateLimiter._cache_identity(tx, "ethereum")
    tron_key = PersistentRateLimiter._cache_identity(tx, "tron")
    assert len({bsc_key, eth_key, tron_key}) == 3
    assert bsc_key == tx
    assert len(eth_key) == len(tron_key) == 66


def test_finalized_cache_identity_case_normalized():
    tx = "0x" + "AB" * 32
    assert PersistentRateLimiter._cache_identity(tx, "ethereum") == (
        PersistentRateLimiter._cache_identity(tx.lower(), "ethereum")
    )


def test_finalized_cache_key_cannot_alias_bsc_transaction_hash():
    tx = "0x" + "42" * 32
    assert PersistentRateLimiter._cache_identity(tx, "tron") != tx
    assert PersistentRateLimiter._cache_identity(tx, "ethereum") != tx
