"""
Lance les 4 services de la plateforme dans des processus séparés :
 - AuthService (port 5001)
 - AnalysisService (XML-RPC, port 5002)
 - AuditService (port 5003)
 - API Gateway + interface web (port 5000)

Usage : python run_all.py
Arrêt : Ctrl+C
"""
import subprocess
import sys
import time
import os

BASE = os.path.dirname(os.path.abspath(__file__))

SERVICES = [
    ("AuthService", os.path.join(BASE, "auth_service", "auth_service.py")),
    ("AnalysisService", os.path.join(BASE, "analysis_service", "analysis_service.py")),
    ("AuditService", os.path.join(BASE, "audit_service", "audit_service.py")),
    ("API Gateway", os.path.join(BASE, "api_gateway", "api_gateway.py")),
]

processes = []

try:
    for name, path in SERVICES:
        print(f"Démarrage de {name}...")
        p = subprocess.Popen([sys.executable, path])
        processes.append((name, p))
        time.sleep(1)

    print("\n=== Plateforme démarrée ===")
    print("Interface web : http://127.0.0.1:5000")
    print("Comptes de démo : admin/Admin123! (administrateur), analyste1/Analyste123! (analyste)")
    print("Appuyez sur Ctrl+C pour arrêter tous les services.\n")

    for name, p in processes:
        p.wait()

except KeyboardInterrupt:
    print("\nArrêt des services...")
    for name, p in processes:
        p.terminate()
    for name, p in processes:
        p.wait()
    print("Tous les services sont arrêtés.")
