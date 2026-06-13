"""
AuthService
-----------
Service responsable de :
 - l'authentification (login/mot de passe)
 - la génération de tokens de session simplifiés (avec expiration)
 - la vérification d'un token et du rôle associé

Sécurité :
 - mots de passe jamais stockés ou affichés en clair (hash PBKDF2 + sel)
 - tokens opaques générés aléatoirement (secrets.token_hex), jamais journalisés en entier
 - expiration des tokens après une durée définie
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import secrets
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from common.db import get_connection, verify_password, log_audit

app = Flask(__name__)

TOKEN_TTL_MINUTES = 60
# Stockage des tokens en mémoire : token -> {username, role, expire}
ACTIVE_TOKENS = {}

PORT = 5001


def _mask_token(token: str) -> str:
    """Ne jamais journaliser un token complet (exigence cybersécurité)."""
    if not token:
        return ""
    return token[:6] + "...[masqué]"


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    # Validation stricte des entrées
    if not username or not password:
        return jsonify({"erreur": "champs manquants"}), 400
    if len(username) > 64 or len(password) > 128:
        return jsonify({"erreur": "entrée invalide"}), 400

    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if not row or not verify_password(password, row["password_hash"]):
        log_audit(username, "LOGIN_ECHEC", "tentative de connexion invalide", "ECHEC")
        # message générique - ne pas indiquer si c'est l'utilisateur ou le mdp qui est faux
        return jsonify({"erreur": "identifiants invalides"}), 401

    token = secrets.token_hex(32)
    ACTIVE_TOKENS[token] = {
        "username": row["username"],
        "role": row["role"],
        "expire": datetime.utcnow() + timedelta(minutes=TOKEN_TTL_MINUTES),
    }

    log_audit(username, "LOGIN_SUCCES", f"token={_mask_token(token)}", "OK")

    return jsonify({
        "token": token,
        "username": row["username"],
        "role": row["role"],
        "expire_dans_minutes": TOKEN_TTL_MINUTES,
    })


@app.route("/verify", methods=["POST"])
def verify():
    data = request.get_json(silent=True) or {}
    token = data.get("token") or ""

    info = ACTIVE_TOKENS.get(token)
    if not info:
        return jsonify({"valide": False, "erreur": "token invalide"}), 401

    if datetime.utcnow() > info["expire"]:
        del ACTIVE_TOKENS[token]
        return jsonify({"valide": False, "erreur": "token expiré"}), 401

    return jsonify({"valide": True, "username": info["username"], "role": info["role"]})


@app.route("/logout", methods=["POST"])
def logout():
    data = request.get_json(silent=True) or {}
    token = data.get("token") or ""
    info = ACTIVE_TOKENS.pop(token, None)
    if info:
        log_audit(info["username"], "LOGOUT", "déconnexion utilisateur", "OK")
    return jsonify({"ok": True})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"service": "AuthService", "status": "up"})


if __name__ == "__main__":
    print(f"[AuthService] démarrage sur le port {PORT}")
    app.run(host="127.0.0.1", port=PORT)
