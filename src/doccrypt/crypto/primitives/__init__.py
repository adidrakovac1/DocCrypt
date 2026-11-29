"""Cryptographic building blocks implemented from scratch in pure Python.

Only ``hashlib`` (SHA-256, PBKDF2-HMAC-SHA256) and ``os.urandom`` (the
operating system's secure random source) are used from the standard library.

* :mod:`.aes` — AES block cipher (FIPS 197) and CBC mode with PKCS#7 padding.
* :mod:`.gcm` — AES-GCM authenticated encryption (NIST SP 800-38D).
* :mod:`.rsa` — RSA key generation, RSAES-OAEP and RSASSA-PSS (RFC 8017).
* :mod:`.asn1` — minimal DER encoder/decoder (ITU-T X.690).
* :mod:`.pem` — PEM armor (RFC 7468).

These implementations are written for clarity and correctness, not for
resistance to side-channel attacks: Python integer arithmetic and table
lookups are not constant-time.
"""
