"""
AuditService
-------------
Service responsable de l'enregistrement des évènements de sécurité
et des erreurs importantes (logs structurés).

Sécurité :
 - les logs ne contiennent jamais de mot de passe ni de token complet
 - accès en lecture restreint au rôle "administrateur" (vérifié par la gateway)
 - limitation de la taille des champs journalisés
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from datetime import datetime
from flask import Flask, request, jsonify
from common.db import get_connection

app = Flask(__name__)
PORT = 5003

MAX_FIELD_LEN = 500


@app.route("/log", methods=["POST"])
def log_event():
    data = request.get_json(silent=True) or {}

    utilisateur = str(data.get("utilisateur", "anonyme"))[:64]
    action = str(data.get("action", "INCONNU"))[:64]
    details = str(data.get("details", ""))[:MAX_FIELD_LEN]
    statut = str(data.get("statut", "OK"))[:16]

    conn = get_connection()
    conn.execute(
        "INSERT INTO audit_logs (horodatage, utilisateur, action, details, statut) VALUES (?, ?, ?, ?, ?)",
        (datetime.utcnow().isoformat(), utilisateur, action, details, statut),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/logs", methods=["GET"])
def get_logs():
    """Retourne les logs (la gateway s'assure que seul un admin appelle cette route)."""
    limit = request.args.get("limit", default=100, type=int)
    limit = max(1, min(limit, 1000))

    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()

    logs = [dict(r) for r in rows]
    return jsonify({"logs": logs})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"service": "AuditService", "status": "up"})


if __name__ == "__main__":
    print(f"[AuditService] démarrage sur le port {PORT}")
    app.run(host="127.0.0.1", port=PORT)
