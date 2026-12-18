import hashlib

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def seal_record(public_key, record: bytes) -> bytes:
    return public_key.encrypt(
        record,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def session_key(private_key, peer_public):
    return private_key.exchange(ec.ECDH(), peer_public)


def issue_token(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")


def legacy_etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()
