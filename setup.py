import os
import sqlite3

from cryptography.fernet import Fernet

from settings import settings


def init_db() -> None:
    """Initializes the SQLite database with the required schema.

    Raises:
        sqlite3.Error: If there is an issue with the database connection or execution.
    """
    print(f"Initializing Database: {settings.DB_FILE}...")
    try:
        with sqlite3.connect(settings.DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                           CREATE TABLE IF NOT EXISTS saas_tokens
                           (
                               user_id
                               TEXT
                               PRIMARY
                               KEY,
                               data
                               BLOB
                           )
                           """)
            conn.commit()
        print("Database schema initialized successfully.")
    except Exception as e:
        print(f"Database initialization failed: {e}")
        raise


def init_key() -> None:
    """Generates the encryption key if it doesn't exist."""
    print(f"Checking Vault Key: {settings.KEY_FILE}...")
    if not os.path.exists(settings.KEY_FILE):
        print("   Key not found. Generating new master key...")
        key = Fernet.generate_key()
        with open(settings.KEY_FILE, "wb") as f:
            f.write(key)
        print("New key generated.")
    else:
        print("Key already exists. Skipping generation.")


def main() -> None:
    """Main setup entry point."""
    print("=" * 40)
    print("SaaS Mediator: Environment Setup")
    print("=" * 40)

    init_key()
    init_db()

    print("\nSetup complete! You can now start the server.")


if __name__ == "__main__":
    main()
