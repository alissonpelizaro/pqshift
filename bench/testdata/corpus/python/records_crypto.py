"""Records service cryptography helpers.

This docstring mentions rsa.generate_private_key(key_size=1024) and must not be
reported: documentation does not run.
"""
import hashlib

import jwt
from Crypto.Cipher import DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA as PyCryptoRSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, padding, rsa, x25519


def make_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA


def make_ec_key():
    return ec.generate_private_key(ec.SECP384R1())  # expect: EC


def shared_secret(private_key, peer_public):
    return private_key.exchange(ec.ECDH(), peer_public)  # expect: ECDH


def sign(private_key, data):
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA


def encrypt(public_key, data):
    return public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # expect: RSA


def session_key():
    return x25519.X25519PrivateKey.generate()  # expect: X25519


def device_key():
    return ed25519.Ed25519PrivateKey.generate()  # expect: Ed25519


def dh_params():
    return dh.generate_parameters(generator=2, key_size=2048)  # expect: DH


def legacy_cipher(key):
    return DES3.new(key, DES3.MODE_CBC)  # expect: 3DES


def wrap_key(pub):
    return PKCS1_OAEP.new(pub)  # expect: RSA


def issue_token(payload, key):
    return jwt.encode(payload, key, algorithm="RS256")  # expect: RSA


def check_token(token, key):
    return jwt.decode(token, key, algorithms=["ES256"])  # expect: ECDSA


def cache_key(data):
    return hashlib.md5(data).hexdigest()  # expect: MD5


def configure_tls(ctx):
    ctx.set_ecdh_curve("prime256v1")  # expect: ECDH


# rsa.generate_private_key(public_exponent=65537, key_size=1024)  <- commented out: not reported
RSA_KEY_PATH = "/etc/keys/rsa_private.pem"  # a path that mentions RSA: not reported
NOTES = "we used ECDSA before"  # prose in a string: not reported


def from_aliased_import(size):
    # Known gap: the import alias hides the RSA module name from pattern rules.
    return PyCryptoRSA.generate(size)  # expect: RSA
