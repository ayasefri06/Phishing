"""
AnalysisService
---------------
Service d'analyse heuristique des e-mails suspects, exposé via XML-RPC
(mécanisme RPC imposé par le sujet, séparé clairement des autres services).

Le score est calculé de façon cumulative et explicable :
 chaque règle déclenchée ajoute des points + une justification textuelle.

Sécurité :
 - limitation de la taille des entrées (anti-abus / anti-DoS basique)
 - aucune désérialisation de code arbitraire (XML-RPC standard, pas de pickle)
 - validation des types d'entrées
"""
import re
from xmlrpc.server import SimpleXMLRPCServer
from xmlrpc.server import SimpleXMLRPCRequestHandler

PORT = 5002

MAX_CONTENT_LENGTH = 10_000
MAX_URLS = 50

MOTS_URGENTS = [
    "urgent", "immédiatement", "immediatement", "dernier avertissement",
    "compte bloqué", "compte bloque", "suspendu", "vérifier maintenant",
    "verifier maintenant", "cliquez ici", "agir maintenant", "expire",
    "confirmez votre identité", "confirmez votre identite",
    "mot de passe", "iban", "virement urgent", "gagné", "felicitations",
    "félicitations", "action requise", "dernière chance", "derniere chance",
]

DOMAINES_SUSPECTS_TLD = [".ru", ".tk", ".top", ".xyz", ".click", ".zip", ".info", ".biz"]

DOMAINES_CONNUS = [
    "gmail.com", "outlook.com", "yahoo.com", "hotmail.com",
    "entreprise.com", "universite.ma", "uni.ac.ma",
]


def _extraire_domaine(adresse_ou_url: str) -> str:
    """Extrait le domaine d'une adresse email ou d'une URL."""
    adresse_ou_url = adresse_ou_url.strip().lower()
    # Cas adresse email
    if "@" in adresse_ou_url and "/" not in adresse_ou_url:
        return adresse_ou_url.split("@")[-1]
    # Cas URL
    m = re.search(r"https?://([^/\s]+)", adresse_ou_url)
    if m:
        host = m.group(1)
        host = host.split(":")[0]  # retirer le port éventuel
        return host
    return adresse_ou_url


class AnalysisService:

    def analyze(self, payload: dict) -> dict:
        """
        Analyse un signalement et retourne :
        {
            "score_numerique": int,
            "score_risque": "faible" | "moyen" | "élevé",
            "justification": "texte explicatif",
            "details_regles": [liste des règles déclenchées]
        }
        """
        try:
            expediteur = str(payload.get("expediteur", ""))[:256]
            objet = str(payload.get("objet", ""))[:256]
            contenu = str(payload.get("contenu", ""))[:MAX_CONTENT_LENGTH]
            urls = payload.get("urls", [])
            a_piece_jointe = bool(payload.get("a_piece_jointe", False))

            if not isinstance(urls, list):
                urls = []
            urls = [str(u)[:512] for u in urls[:MAX_URLS]]

            score = 0
            regles_declenchees = []

            texte_complet = f"{objet} {contenu}".lower()

            # Règle 1 : mots urgents / manipulateurs
            mots_trouves = [m for m in MOTS_URGENTS if m in texte_complet]
            if mots_trouves:
                points = min(30, 10 * len(mots_trouves))
                score += points
                regles_declenchees.append(
                    f"Présence de termes alarmistes/manipulateurs ({', '.join(mots_trouves[:5])}) (+{points})"
                )

            # Règle 2 : domaines suspects dans les URLs
            domaines_suspects_trouves = []
            for url in urls:
                domaine = _extraire_domaine(url)
                if any(domaine.endswith(tld) for tld in DOMAINES_SUSPECTS_TLD):
                    domaines_suspects_trouves.append(domaine)
            if domaines_suspects_trouves:
                points = min(30, 15 * len(set(domaines_suspects_trouves)))
                score += points
                regles_declenchees.append(
                    f"URL(s) avec extension de domaine suspecte ({', '.join(set(domaines_suspects_trouves))}) (+{points})"
                )

            # Règle 3 : présence d'URLs non chiffrées (http au lieu de https)
            urls_http = [u for u in urls if u.lower().startswith("http://")]
            if urls_http:
                score += 10
                regles_declenchees.append(f"URL(s) non sécurisée(s) en http:// (+10)")

            # Règle 4 : écart entre domaine de l'expéditeur et domaines des URLs
            domaine_expediteur = _extraire_domaine(expediteur)
            domaines_urls = {_extraire_domaine(u) for u in urls if u}
            domaines_differents = {d for d in domaines_urls if d and d != domaine_expediteur}
            if domaines_differents and domaine_expediteur:
                score += 15
                regles_declenchees.append(
                    f"Incohérence entre le domaine de l'expéditeur ({domaine_expediteur}) "
                    f"et le(s) domaine(s) lié(s) ({', '.join(domaines_differents)}) (+15)"
                )

            # Règle 5 : domaine expéditeur totalement inconnu / non standard
            if domaine_expediteur and domaine_expediteur not in DOMAINES_CONNUS:
                score += 5
                regles_declenchees.append(
                    f"Domaine expéditeur non reconnu parmi les domaines habituels ({domaine_expediteur}) (+5)"
                )

            # Règle 6 : pièce jointe annoncée
            if a_piece_jointe:
                score += 15
                regles_declenchees.append("Pièce jointe annoncée dans les métadonnées (+15)")

            # Règle 7 : nombre élevé d'URLs
            if len(urls) >= 3:
                score += 10
                regles_declenchees.append(f"Nombre élevé de liens détectés ({len(urls)}) (+10)")

            score = min(score, 100)

            if score >= 50:
                niveau = "élevé"
            elif score >= 20:
                niveau = "moyen"
            else:
                niveau = "faible"

            if regles_declenchees:
                justification = " ; ".join(regles_declenchees)
            else:
                justification = "Aucun indicateur de risque détecté par les règles heuristiques."

            return {
                "score_numerique": score,
                "score_risque": niveau,
                "justification": justification,
                "details_regles": regles_declenchees,
            }

        except Exception as e:
            # Ne jamais renvoyer la trace complète au client (erreurs non bavardes)
            return {
                "score_numerique": 0,
                "score_risque": "inconnu",
                "justification": "Erreur lors de l'analyse du message.",
                "details_regles": [],
                "erreur_interne": True,
            }

    def health(self):
        return {"service": "AnalysisService", "status": "up"}


class RequestHandler(SimpleXMLRPCRequestHandler):
    rpc_paths = ("/RPC2",)


if __name__ == "__main__":
    server = SimpleXMLRPCServer(("127.0.0.1", PORT), requestHandler=RequestHandler, allow_none=True)
    server.register_instance(AnalysisService())
    print(f"[AnalysisService] démarrage XML-RPC sur le port {PORT}")
    server.serve_forever()
