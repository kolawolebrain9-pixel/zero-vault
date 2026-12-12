"""ZeroVault — Zero-knowledge secret & .env manager with tamper-evident audit logging.

Author: Brain Kolawole (QUARDS — Building scalable and secure systems)
"""

from __future__ import annotations

from .audit import AuditChain, AuditEntry, AuditVerificationResult, GENESIS_HASH
from .crypto import (
    ALG_AES_256_CBC_HMAC_SHA256,
    ALG_AES_256_GCM,
    CryptoError,
    DecryptionError,
    EncryptedEnvelope,
    VaultCrypto,
    build_secret_aad,
    derive_keys,
    format_dotenv,
    parse_dotenv,
)
from .server import VaultHTTPServer, create_server
from .storage import SecretRecord, StorageError, TokenRecord, VaultStorage

__version__ = "1.0.0"
__author__ = "Brain Kolawole"

__all__ = [
    "ALG_AES_256_CBC_HMAC_SHA256",
    "ALG_AES_256_GCM",
    "AuditChain",
    "AuditEntry",
    "AuditVerificationResult",
    "CryptoError",
    "DecryptionError",
    "EncryptedEnvelope",
    "GENESIS_HASH",
    "SecretRecord",
    "StorageError",
    "TokenRecord",
    "VaultCrypto",
    "VaultHTTPServer",
    "VaultStorage",
    "__author__",
    "__version__",
    "build_secret_aad",
    "create_server",
    "derive_keys",
    "format_dotenv",
    "parse_dotenv",
]
