"""Reporting helpers. Mentions RSA, ECDSA and MD5 only in prose.

The migration away from RSA-2048 and ECDH P-256 is tracked in TICKET-42.
"""
import logging

log = logging.getLogger(__name__)

rsa_migration_done = False          # flag name, not crypto
ecdsa_cert_count = 0
DOCS_URL = "https://example.gov/docs/md5-deprecation"


def summarize(rows):
    # TODO: replace the old RSA signing path with ML-DSA
    log.info("RSA keys found: %d", len(rows))
    return {"status": "ok", "note": "ECDH groups reviewed"}


def describe(alg):
    labels = {"rsa": "Rivest-Shamir-Adleman", "ecdsa": "Elliptic curve"}
    return labels.get(alg, "unknown")
