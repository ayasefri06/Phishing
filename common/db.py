"""
Module commun d'accès à la base de données SQLite.
Utilisé par AuthService, API Gateway, AnalysisService (via API) et AuditService.
"""
import sqlite3
import os
import hashlib
import secrets
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "platform.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str = None) -> str:
    """Hash sécurisé du mot de passe avec sel (PBKDF2-HMAC-SHA256)."""
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, _ = stored_hash.split("$")
    except ValueError:
        return False
    return hash_password(password, salt) == stored_hash


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('administrateur','analyste'))
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        expediteur TEXT NOT NULL,
        objet TEXT NOT NULL,
        contenu TEXT NOT NULL,
        urls TEXT,
        a_piece_jointe INTEGER DEFAULT 0,
        date_soumission TEXT NOT NULL,
        soumis_par TEXT NOT NULL,
        score_risque TEXT,
        score_numerique INTEGER,
        justification TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        horodatage TEXT NOT NULL,
        utilisateur TEXT,
        action TEXT NOT NULL,
        details TEXT,
        statut TEXT
    )
    """)

    # Créer des utilisateurs de démonstration si la table est vide
    cur.execute("SELECT COUNT(*) AS c FROM users")
    if cur.fetchone()["c"] == 0:
        demo_users = [
            ("admin", "Admin123!", "administrateur"),
            ("analyste1", "Analyste123!", "analyste"),
        ]
        for username, pwd, role in demo_users:
            cur.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hash_password(pwd), role),
            )

    conn.commit()
    conn.close()


def log_audit(utilisateur, action, details="", statut="OK"):
    """Insère un log d'audit directement (utilisé en fallback)."""
    conn = get_connection()
    conn.execute(
        "INSERT INTO audit_logs (horodatage, utilisateur, action, details, statut) VALUES (?, ?, ?, ?, ?)",
        (datetime.utcnow().isoformat(), utilisateur, action, details, statut),
    )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Base de données initialisée : {DB_PATH}")
