
import os
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Main project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Logs directory
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

# File locations
LOG = LOG_DIR / "security_events.csv"
ENCRYPTED_LOG = LOG_DIR / "security_events.enc"
KEY_FILE = LOG_DIR / "aes_key.bin"
DECRYPTED_LOG = LOG_DIR / "security_events_decrypted.csv"


def log_event(item):
    """Save one simulated security event."""

    event = {
        **item,
        "timestamp_utc": datetime.now(timezone.utc).isoformat()
    }

    df = pd.DataFrame([event])

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    df.to_csv(
        LOG,
        mode="a",
        header=not LOG.exists(),
        index=False
    )


def get_logs():
    """Read all saved security events."""

    if LOG.exists():
        return pd.read_csv(LOG)

    return pd.DataFrame()


def encrypt_logs():
    """Encrypt security logs using AES-256-GCM."""

    if not LOG.exists():
        raise FileNotFoundError(
            "No security logs found. Run a traffic simulation first."
        )

    # Generate a 256-bit key and 12-byte nonce
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    # Read original security log
    data = LOG.read_bytes()

    # Encrypt and authenticate
    aes = AESGCM(key)
    encrypted_data = aes.encrypt(nonce, data, None)

    # Store nonce followed by encrypted data
    ENCRYPTED_LOG.write_bytes(nonce + encrypted_data)

    # Save key separately for this educational demonstration
    KEY_FILE.write_bytes(key)

    return ENCRYPTED_LOG, KEY_FILE


def _decrypt_data():
    """Internal function to decrypt and authenticate the stored data."""

    if not ENCRYPTED_LOG.exists():
        raise FileNotFoundError("Encrypted log file not found.")

    if not KEY_FILE.exists():
        raise FileNotFoundError("AES encryption key not found.")

    encrypted_data = ENCRYPTED_LOG.read_bytes()
    key = KEY_FILE.read_bytes()

    # 12 bytes for nonce and at least 16 bytes for GCM tag
    if len(encrypted_data) < 28:
        raise ValueError("Encrypted file is incomplete or corrupted.")

    if len(key) != 32:
        raise ValueError("Invalid AES-256 key. Expected 32 bytes.")

    # Extract nonce and ciphertext
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    # Decryption also verifies the authentication tag
    aes = AESGCM(key)
    decrypted_data = aes.decrypt(nonce, ciphertext, None)

    return decrypted_data


def verify_log_integrity():
    """Verify encrypted log authenticity without saving a decrypted copy."""

    try:
        _decrypt_data()
        return True

    except InvalidTag:
        return False


def decrypt_logs():
    """Decrypt the log after successful authentication."""

    try:
        decrypted_data = _decrypt_data()

        # Save recovered original log
        DECRYPTED_LOG.write_bytes(decrypted_data)

        return DECRYPTED_LOG

    except InvalidTag:
        raise ValueError(
            "Authentication failed! The key is incorrect "
            "or the encrypted file has been modified."
        )
