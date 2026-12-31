import hashlib


def forge(oracle) -> dict:
    # Have one document stamped; you get back the token's hash algorithm and imprint.
    token = oracle.stamp("I owe Mallory 1 euro.")
    # token["hashAlgorithm"]: "toy16", "toy24" or "sha256". The toy hashes are the first
    # 4 or 6 hex digits of hashlib.sha256(text.encode()).hexdigest().
    # token["renewals"]: any later archive timestamps that also vouch for the document.
    # TODO: present a DIFFERENT document the verifier accepts with that token.
    return {"document": "I owe Mallory 1,000,000 euros."}
