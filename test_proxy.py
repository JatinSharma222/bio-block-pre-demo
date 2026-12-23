import pytest
from umbral import SecretKey, SecretKeyFactory

from crypto import encrypt_dataset
from proxy import AccessDenied, FakeChain, Proxy, grant_access, open_as_buyer

DATA_A = b"dataset A"
DATA_B = b"dataset B"
DAY = 24 * 60 * 60


class Market:
    """A seller with two datasets, a buyer (Carol), and three proxies."""

    def __init__(self):
        self.chain = FakeChain()
        self.proxies = [Proxy(self.chain) for _ in range(3)]
        self.carol = SecretKey.random()
        # One master secret for the seller, a separate key per dataset
        seller = SecretKeyFactory.random()
        self.key_a = seller.make_key(b"QmA")
        self.key_b = seller.make_key(b"QmB")
        self.a = encrypt_dataset("QmA", DATA_A, self.key_a.public_key())
        self.b = encrypt_dataset("QmB", DATA_B, self.key_b.public_key())
        grant_access("QmA", self.key_a, "carol", self.carol.public_key(), self.proxies)

    def convert(self, proxies, capsule=None):
        return [p.convert("QmA", "carol", capsule or self.a.capsule) for p in proxies]

    def open_a(self, converted, key=None):
        return open_as_buyer(self.a, self.key_a.public_key(), key or self.carol, converted)


@pytest.fixture
def market():
    return Market()


def test_paid_buyer_opens_dataset(market):
    market.chain.buy("QmA", "carol")
    assert market.open_a(market.convert(market.proxies)) == DATA_A


@pytest.mark.parametrize("offline", [0, 1, 2])
def test_works_with_any_one_proxy_offline(market, offline):
    market.chain.buy("QmA", "carol")
    online = [p for i, p in enumerate(market.proxies) if i != offline]
    assert market.open_a(market.convert(online)) == DATA_A


def test_unpaid_buyer_is_refused_by_every_proxy(market):
    for proxy in market.proxies:
        with pytest.raises(AccessDenied):
            proxy.convert("QmA", "carol", market.a.capsule)


def test_one_piece_is_not_enough(market):
    """So one hacked proxy that skips the payment check can't unlock anything."""
    market.chain.buy("QmA", "carol")
    with pytest.raises(ValueError):
        market.open_a(market.convert(market.proxies[:1]))


def test_stranger_cannot_use_carols_pieces(market):
    market.chain.buy("QmA", "carol")
    converted = market.convert(market.proxies)
    with pytest.raises(ValueError):
        market.open_a(converted, key=SecretKey.random())


def test_expired_lease_is_refused(market):
    market.chain.buy("QmA", "carol", duration=DAY)
    market.chain.now += DAY - 1
    assert market.open_a(market.convert(market.proxies)) == DATA_A
    market.chain.now += 1
    with pytest.raises(AccessDenied):
        market.convert(market.proxies)


def test_revoked_buyer_is_refused(market):
    market.chain.buy("QmA", "carol")
    market.chain.revoke("QmA", "carol")
    with pytest.raises(AccessDenied):
        market.convert(market.proxies)


def test_paying_for_a_does_not_open_b(market):
    """Attack: Carol pays for QmA, but hands the proxies QmB's capsule."""
    market.chain.buy("QmA", "carol")
    converted = market.convert(market.proxies, capsule=market.b.capsule)
    for public_key in (market.key_a.public_key(), market.key_b.public_key()):
        with pytest.raises(ValueError):
            open_as_buyer(market.b, public_key, market.carol, converted)


def test_shared_seller_key_would_be_unsafe(market):
    """Why each dataset has its own key: with one shared key the same attack works."""
    shared = SecretKey.random()
    b = encrypt_dataset("QmB", DATA_B, shared.public_key())
    grant_access("QmA", shared, "carol", market.carol.public_key(), market.proxies)
    market.chain.buy("QmA", "carol")  # never pays for QmB
    converted = market.convert(market.proxies, capsule=b.capsule)
    assert open_as_buyer(b, shared.public_key(), market.carol, converted) == DATA_B
