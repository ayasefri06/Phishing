"""
API Gateway / SubmissionService
--------------------------------
Point d'entrée unique de la plateforme :
 - sert l'interface web (client)
 - reçoit les signalements et les requêtes de consultation
 - vérifie l'authentification auprès d'AuthService
 - délègue l'analyse à AnalysisService (XML-RPC)
 - envoie les évènements sensibles à AuditService
 - applique le contrôle des rôles (RBAC)

Résilience & sécurité :
 - timeouts sur tous les appels distants
 - gestion propre de l'indisponibilité d'un service (erreurs génériques)
 - rate limiting basique par IP (anti-abus)
 - validation stricte des entrées côté serveur
 - aucune information sensible (mot de passe, token complet, traceback) renvoyée au client
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import time
import json
import xmlrpc.client
from collections import defaultdict, deque
from datetime import datetime

import requests
from flask import Flask, request, jsonify, send_from_directory

from common.db import get_connection

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
AUTH_URL = "http://127.0.0.1:5001"
AUDIT_URL = "http://127.0.0.1:5003"
ANALYSIS_URL = "http://127.0.0.1:5002/RPC2"

REMOTE_TIMEOUT = 3  # secondes - timeout sur les appels distants

PORT = 5000
CLIENT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "client")

MAX_OBJET_LEN = 256
MAX_CONTENU_LEN = 10_000
MAX_URLS = 50

app = Flask(__name__, static_folder=CLIENT_DIR, static_url_path="")

# Rate limiting basique : max N requêtes / fenêtre par IP
RATE_LIMIT_WINDOW = 10  # secondes
RATE_LIMIT_MAX = 30     # requêtes max par fenêtre
_request_log = defaultdict(deque)


# ---------------------------------------------------------------------------
# Helpers - communication inter-services
# ---------------------------------------------------------------------------

def call_audit(utilisateur, action, details="", statut="OK"):
    """Envoie un évènement à AuditService. Best-effort : si AuditService est
    indisponible, on ne bloque jamais la requête principale, mais on le
    journalise localement comme dégradation."""
    try:
        requests.post(
            f"{AUDIT_URL}/log",
            json={"utilisateur": utilisateur, "action": action, "details": details, "statut": statut},
            timeout=REMOTE_TIMEOUT,
        )
    except requests.RequestException:
        # Fallback : log direct en base si AuditService est down
        try:
            from common.db import log_audit
            log_audit(utilisateur, action, details + " [AuditService indisponible]", statut)
        except Exception:
            pass


def verify_token(token):
    """Vérifie un token auprès d'AuthService. Retourne (info, erreur_http)."""
    if not token:
        return None, ("token manquant", 401)
    try:
        resp = requests.post(f"{AUTH_URL}/verify", json={"token": token}, timeout=REMOTE_TIMEOUT)
    except requests.RequestException:
        return None, ("service d'authentification indisponible", 503)

    if resp.status_code != 200:
        return None, ("session invalide ou expirée", 401)

    return resp.json(), None


def get_auth_context():
    """Extrait et vérifie le token Bearer de la requête courante."""
    auth_header = request.headers.get("Authorization", "")
    token = ""
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    return verify_token(token)


def require_role(info, role):
    return info and info.get("role") == role


# ---------------------------------------------------------------------------
# Middleware - rate limiting basique
# ---------------------------------------------------------------------------
@app.before_request
def rate_limit():
    if not request.path.startswith("/api/"):
        return None
    ip = request.remote_addr or "inconnu"
    now = time.time()
    q = _request_log[ip]
    while q and now - q[0] > RATE_LIMIT_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        return jsonify({"erreur": "trop de requêtes, veuillez réessayer plus tard"}), 429
    q.append(now)
    return None


# ---------------------------------------------------------------------------
# Routes - interface web (fichiers statiques)
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory(CLIENT_DIR, "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    return send_from_directory(CLIENT_DIR, filename)


# ---------------------------------------------------------------------------
# Routes - API
# ---------------------------------------------------------------------------
@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    try:
        resp = requests.post(f"{AUTH_URL}/login", json=data, timeout=REMOTE_TIMEOUT)
    except requests.RequestException:
        return jsonify({"erreur": "service d'authentification indisponible"}), 503

    if resp.status_code != 200:
        return jsonify({"erreur": "identifiants invalides"}), 401

    return jsonify(resp.json())


@app.route("/api/logout", methods=["POST"])
def api_logout():
    auth_header = request.headers.get("Authorization", "")
    token = ""
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    try:
        requests.post(f"{AUTH_URL}/logout", json={"token": token}, timeout=REMOTE_TIMEOUT)
    except requests.RequestException:
        pass
    return jsonify({"ok": True})


@app.route("/api/submit", methods=["POST"])
def api_submit():
    info, err = get_auth_context()
    if err:
        msg, code = err
        return jsonify({"erreur": "accès non autorisé"}), 401 if code != 503 else 503

    data = request.get_json(silent=True) or {}

    # --- Validation stricte des entrées ---
    expediteur = str(data.get("expediteur", "")).strip()
    objet = str(data.get("objet", "")).strip()
    contenu = str(data.get("contenu", "")).strip()
    urls = data.get("urls", [])
    a_piece_jointe = bool(data.get("a_piece_jointe", False))

    if not expediteur or not objet or not contenu:
        return jsonify({"erreur": "champs obligatoires manquants"}), 400

    if len(objet) > MAX_OBJET_LEN or len(contenu) > MAX_CONTENU_LEN or len(expediteur) > 256:
        return jsonify({"erreur": "champ trop long"}), 400

    if not isinstance(urls, list):
        return jsonify({"erreur": "format des urls invalide"}), 400
    urls = [str(u).strip() for u in urls[:MAX_URLS] if str(u).strip()]

    # --- Appel à AnalysisService via XML-RPC (avec timeout) ---
    try:
        proxy = xmlrpc.client.ServerProxy(ANALYSIS_URL, allow_none=True)
        # xmlrpc.client n'a pas de timeout natif simple -> on utilise un transport custom
        analyse = _xmlrpc_call_with_timeout(proxy, {
            "expediteur": expediteur,
            "objet": objet,
            "contenu": contenu,
            "urls": urls,
            "a_piece_jointe": a_piece_jointe,
        })
    except TimeoutError:
        call_audit(info["username"], "ANALYSE_TIMEOUT", f"objet={objet[:50]}", "ERREUR")
        return jsonify({"erreur": "le service d'analyse n'a pas répondu à temps"}), 504
    except Exception:
        call_audit(info["username"], "ANALYSE_ECHEC", f"objet={objet[:50]}", "ERREUR")
        return jsonify({"erreur": "service d'analyse indisponible"}), 503

    # --- Enregistrement en base ---
    conn = get_connection()
    cur = conn.execute(
        """INSERT INTO reports
           (expediteur, objet, contenu, urls, a_piece_jointe, date_soumission,
            soumis_par, score_risque, score_numerique, justification)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            expediteur, objet, contenu, json.dumps(urls), int(a_piece_jointe),
            datetime.utcnow().isoformat(), info["username"],
            analyse.get("score_risque"), analyse.get("score_numerique"),
            analyse.get("justification"),
        ),
    )
    report_id = cur.lastrowid
    conn.commit()
    conn.close()

    call_audit(
        info["username"], "SOUMISSION_SIGNALEMENT",
        f"id={report_id} score={analyse.get('score_risque')}", "OK"
    )

    return jsonify({
        "id": report_id,
        "score_risque": analyse.get("score_risque"),
        "score_numerique": analyse.get("score_numerique"),
        "justification": analyse.get("justification"),
    })


def _xmlrpc_call_with_timeout(proxy, payload):
    """Appelle AnalysisService.analyze avec un timeout (transport socket)."""
    import socket
    original_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(REMOTE_TIMEOUT)
    try:
        return proxy.analyze(payload)
    except socket.timeout:
        raise TimeoutError("AnalysisService timeout")
    finally:
        socket.setdefaulttimeout(original_timeout)


@app.route("/api/reports", methods=["GET"])
def api_list_reports():
    info, err = get_auth_context()
    if err:
        return jsonify({"erreur": "accès non autorisé"}), 401

    expediteur = request.args.get("expediteur", "").strip()
    score = request.args.get("score", "").strip()
    motcle = request.args.get("motcle", "").strip()

    query = "SELECT * FROM reports WHERE 1=1"
    params = []
    if expediteur:
        query += " AND expediteur LIKE ?"
        params.append(f"%{expediteur}%")
    if score in ("faible", "moyen", "élevé"):
        query += " AND score_risque = ?"
        params.append(score)
    if motcle:
        query += " AND (objet LIKE ? OR contenu LIKE ?)"
        params.extend([f"%{motcle}%", f"%{motcle}%"])

    query += " ORDER BY id DESC"

    conn = get_connection()
    rows = conn.execute(query, params).fetchall()
    conn.close()

    reports = []
    for r in rows:
        d = dict(r)
        d["urls"] = json.loads(d["urls"]) if d["urls"] else []
        reports.append(d)

    call_audit(info["username"], "CONSULTATION_LISTE", f"resultats={len(reports)}", "OK")
    return jsonify({"reports": reports})


@app.route("/api/reports/<int:report_id>", methods=["GET"])
def api_get_report(report_id):
    info, err = get_auth_context()
    if err:
        return jsonify({"erreur": "accès non autorisé"}), 401

    conn = get_connection()
    row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()

    if not row:
        return jsonify({"erreur": "signalement introuvable"}), 404

    d = dict(row)
    d["urls"] = json.loads(d["urls"]) if d["urls"] else []

    call_audit(info["username"], "CONSULTATION_DETAIL", f"id={report_id}", "OK")
    return jsonify(d)


@app.route("/api/audit/logs", methods=["GET"])
def api_audit_logs():
    """Réservé aux administrateurs (RBAC)."""
    info, err = get_auth_context()
    if err:
        return jsonify({"erreur": "accès non autorisé"}), 401

    if not require_role(info, "administrateur"):
        call_audit(info["username"], "ACCES_REFUSE", "tentative d'accès aux logs d'audit", "REFUS")
        return jsonify({"erreur": "accès interdit : rôle administrateur requis"}), 403

    try:
        resp = requests.get(f"{AUDIT_URL}/logs", params={"limit": 200}, timeout=REMOTE_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException:
        return jsonify({"erreur": "service d'audit indisponible"}), 503

    call_audit(info["username"], "CONSULTATION_LOGS_AUDIT", "", "OK")
    return jsonify(resp.json())


@app.route("/api/me", methods=["GET"])
def api_me():
    info, err = get_auth_context()
    if err:
        return jsonify({"erreur": "accès non autorisé"}), 401
    return jsonify({"username": info["username"], "role": info["role"]})


@app.route("/api/health", methods=["GET"])
def api_health():
    """Vérifie l'état de tous les services (pour le tableau de bord)."""
    statuses = {"gateway": "up"}

    try:
        requests.get(f"{AUTH_URL}/health", timeout=1)
        statuses["auth_service"] = "up"
    except requests.RequestException:
        statuses["auth_service"] = "down"

    try:
        requests.get(f"{AUDIT_URL}/health", timeout=1)
        statuses["audit_service"] = "up"
    except requests.RequestException:
        statuses["audit_service"] = "down"

    try:
        proxy = xmlrpc.client.ServerProxy(ANALYSIS_URL, allow_none=True)
        proxy.health()
        statuses["analysis_service"] = "up"
    except Exception:
        statuses["analysis_service"] = "down"

    return jsonify(statuses)


if __name__ == "__main__":
    print(f"[API Gateway] démarrage sur le port {PORT}")
    app.run(host="127.0.0.1", port=PORT)
