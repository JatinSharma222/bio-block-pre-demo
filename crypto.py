"""Encrypt a dataset with its own key, and lock that key for the seller."""

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from umbral import Capsule, PublicKey, encrypt


@dataclass
class EncryptedDataset:
    """Everything here is safe to publish (for example on IPFS)."""

    dataset_id: str
    nonce: bytes
    ciphertext: bytes  # the dataset, locked with the data key
    capsule: Capsule  # what the proxies re-encrypt
    locked_key: bytes  # the data key, locked with the seller's public key


def encrypt_dataset(dataset_id: str, data: bytes, seller_public_key: PublicKey) -> EncryptedDataset:
    data_key = AESGCM.generate_key(bit_length=256)  # new key for every dataset
    nonce = os.urandom(12)
    # dataset_id is authenticated too, so a ciphertext can't be passed off as another dataset
    ciphertext = AESGCM(data_key).encrypt(nonce, data, dataset_id.encode())
    capsule, locked_key = encrypt(seller_public_key, data_key)
    return EncryptedDataset(dataset_id, nonce, ciphertext, capsule, locked_key)


def decrypt_dataset(dataset: EncryptedDataset, data_key: bytes) -> bytes:
    """Raises InvalidTag if the key is wrong or anything was tampered with."""
    return AESGCM(data_key).decrypt(dataset.nonce, dataset.ciphertext, dataset.dataset_id.encode())
