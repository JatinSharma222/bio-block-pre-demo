"""Proxies that help a buyer unlock a dataset, but only while the chain says they may."""

from umbral import (
    Capsule,
    PublicKey,
    SecretKey,
    Signer,
    VerifiedCapsuleFrag,
    VerifiedKeyFrag,
    decrypt_reencrypted,
    generate_kfrags,
    reencrypt,
)

from crypto import EncryptedDataset, decrypt_dataset


class AccessDenied(Exception):
    """The chain says this buyer has no active access."""


class FakeChain:
    """Stand-in for DocumentStorage.sol: records who paid and until when."""

    def __init__(self, now: int = 0) -> None:
        self.now = now  # like block.timestamp
        self._expires_at: dict[tuple[str, str], float] = {}

    def buy(self, dataset_id: str, buyer: str, duration: float = float("inf")) -> None:
        self._expires_at[(dataset_id, buyer)] = self.now + duration

    def revoke(self, dataset_id: str, buyer: str) -> None:
        self._expires_at.pop((dataset_id, buyer), None)

    def has_access(self, dataset_id: str, buyer: str) -> bool:
        expires_at = self._expires_at.get((dataset_id, buyer))
        return expires_at is not None and self.now < expires_at


class Proxy:
    """Holds one piece per (dataset, buyer). Never sees the data key or the data."""

    def __init__(self, chain: FakeChain) -> None:
        self._chain = chain
        self._pieces: dict[tuple[str, str], VerifiedKeyFrag] = {}

    def store_piece(self, dataset_id: str, buyer: str, piece: VerifiedKeyFrag) -> None:
        self._pieces[(dataset_id, buyer)] = piece

    def convert(self, dataset_id: str, buyer: str, capsule: Capsule) -> VerifiedCapsuleFrag:
        """Do this proxy's share of the work, after checking the chain."""
        if not self._chain.has_access(dataset_id, buyer):
            raise AccessDenied(f"{buyer} has no active access to {dataset_id}")
        piece = self._pieces.get((dataset_id, buyer))
        if piece is None:
            raise AccessDenied(f"no piece stored for {buyer} and {dataset_id}")
        return reencrypt(capsule=capsule, kfrag=piece)


def grant_access(
    dataset_id: str,
    dataset_key: SecretKey,
    buyer: str,
    buyer_public_key: PublicKey,
    proxies: list[Proxy],
    threshold: int = 2,
) -> None:
    """Seller: split the right to convert this dataset for this buyer between the proxies.

    dataset_key must be unique to the dataset. Umbral pieces work on anything locked
    with the same key, so sharing one key between datasets would let a buyer of one
    dataset unlock the others (see test_shared_seller_key_would_be_unsafe).
    """
    pieces = generate_kfrags(
        delegating_sk=dataset_key,
        receiving_pk=buyer_public_key,
        signer=Signer(SecretKey.random()),
        threshold=threshold,
        shares=len(proxies),
    )
    for proxy, piece in zip(proxies, pieces):
        proxy.store_piece(dataset_id, buyer, piece)


def open_as_buyer(
    dataset: EncryptedDataset,
    dataset_public_key: PublicKey,
    buyer_key: SecretKey,
    converted: list[VerifiedCapsuleFrag],
) -> bytes:
    """Buyer: combine the converted pieces, unlock the data key, open the dataset.

    Raises ValueError if there are too few pieces or they were made for someone else.
    """
    data_key = decrypt_reencrypted(
        receiving_sk=buyer_key,
        delegating_pk=dataset_public_key,
        capsule=dataset.capsule,
        verified_cfrags=converted,
        ciphertext=dataset.locked_key,
    )
    return decrypt_dataset(dataset, data_key)
