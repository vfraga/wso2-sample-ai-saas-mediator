import json
import sqlite3
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet

from settings import settings


def _get_cipher() -> Fernet:
    """Retrieves or generates the Fernet cipher for encryption.

    Returns:
        Fernet: A Fernet cipher instance.
    """
    try:
        with open(settings.KEY_FILE, "rb") as f:
            return Fernet(f.read())
    except FileNotFoundError:
        # Fallback to generating a key if not found, though setup.py should handle this.
        key = Fernet.generate_key()
        with open(settings.KEY_FILE, "wb") as f:
            f.write(key)
        return Fernet(key)


def store_saas_token(user_id: str, token_data: Dict[str, Any]) -> None:
    """Encrypts and stores an SaaS token for a specific user.

    Args:
        user_id: The unique identifier for the user.
        token_data: A dictionary containing the token information.
    """
    cipher = _get_cipher()
    encrypted = cipher.encrypt(json.dumps(token_data).encode())

    with sqlite3.connect(settings.DB_FILE) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS saas_tokens (user_id TEXT PRIMARY KEY, data BLOB)"
        )
        conn.execute(
            "INSERT OR REPLACE INTO saas_tokens (user_id, data) VALUES (?, ?)",
            (user_id, encrypted)
        )


def get_saas_token(user_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves and decrypts a SaaS token for a specific user.

    Args:
        user_id: The unique identifier for the user.

    Returns:
        Optional[Dict[str, Any]]: The decrypted token data if found, else None.
    """
    with sqlite3.connect(settings.DB_FILE) as conn:
        cursor = conn.execute("SELECT data FROM saas_tokens WHERE user_id=?", (user_id,))
        row = cursor.fetchone()

    if row:
        cipher = _get_cipher()
        return json.loads(cipher.decrypt(row[0]).decode())
    return None