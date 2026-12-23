import pytest
from cryptography.exceptions import InvalidTag
from umbral import SecretKey, decrypt_original

from crypto import decrypt_dataset, encrypt_dataset

DATA = b"age,glucose\n25,90\n30,110\n"


@pytest.fixture
def seller():
    return SecretKey.random()


def unlock_as_seller(dataset, seller):
    return decrypt_original(seller, dataset.capsule, dataset.locked_key)


def test_seller_can_open_own_dataset(seller):
    dataset = encrypt_dataset("QmA", DATA, seller.public_key())
    assert decrypt_dataset(dataset, unlock_as_seller(dataset, seller)) == DATA


def test_every_dataset_gets_its_own_key(seller):
    a = encrypt_dataset("QmA", DATA, seller.public_key())
    b = encrypt_dataset("QmB", DATA, seller.public_key())
    key_a = unlock_as_seller(a, seller)
    assert key_a != unlock_as_seller(b, seller)
    with pytest.raises(InvalidTag):
        decrypt_dataset(b, key_a)


def test_tampered_file_is_rejected(seller):
    dataset = encrypt_dataset("QmA", DATA, seller.public_key())
    key = unlock_as_seller(dataset, seller)
    dataset.ciphertext = bytes([dataset.ciphertext[0] ^ 1]) + dataset.ciphertext[1:]
    with pytest.raises(InvalidTag):
        decrypt_dataset(dataset, key)


def test_swapped_dataset_id_is_rejected(seller):
    dataset = encrypt_dataset("QmA", DATA, seller.public_key())
    key = unlock_as_seller(dataset, seller)
    dataset.dataset_id = "QmB"
    with pytest.raises(InvalidTag):
        decrypt_dataset(dataset, key)
