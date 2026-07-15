#!/usr/bin/env python3
"""
Vulnerability Intelligence Dashboard
=====================================
Auteur  : Mohamed Lemine Ahmed Jeddou
École   : CY Tech — Ingénieur Informatique
GitHub  : github.com/medlemine2206

Pipeline :
  1. Collecte des CVE récentes via NVD API
  2. Enrichissement EPSS (probabilité d'exploitation)
  3. Marquage CISA KEV (vulnérabilités exploitées en prod)
  4. Score de priorisation composite
  5. Génération du dashboard HTML interactif
  6. Alertes console + rapport texte

Usage :
  python main.py                  # derniers 7 jours, 100 CVE
  python main.py --days 14        # derniers 14 jours
  python main.py --max 200        # jusqu'à 200 CVE
  python main.py --no-html        # console seulement
"""

import argparse
import os
import sys

# Ajoute le dossier racine au path Python
sys.path.insert(0, os.path.dirname(__file__))

from src.collector import collect_all
from src.dashboard import generate_html
from src.alerter   import print_alert_summary, generate_text_report


def parse_args():
    parser = argparse.ArgumentParser(
        description="Vulnerability Intelligence Dashboard",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  python main.py
  python main.py --days 14 --max 200
  python main.py --no-html
        """
    )
    parser.add_argument("--days",    type=int,  default=7,
                        help="Nombre de jours en arrière (défaut: 7)")
    parser.add_argument("--max",     type=int,  default=100,
                        help="Nombre max de CVE à récupérer (défaut: 100)")
    parser.add_argument("--no-html", action="store_true",
                        help="Ne pas générer le rapport HTML")
    parser.add_argument("--output",  type=str,  default="output/report.html",
                        help="Chemin du rapport HTML (défaut: output/report.html)")
    return parser.parse_args()


def main():
    args = parse_args()

    print(f"""
╔══════════════════════════════════════════════════════╗
║      VULNERABILITY INTELLIGENCE DASHBOARD v1.0      ║
║      NVD · CISA KEV · EPSS · CVSS v4               ║
╚══════════════════════════════════════════════════════╝

  Paramètres :
  • Jours en arrière : {args.days}
  • CVE max          : {args.max}
  • Rapport HTML     : {'Non' if args.no_html else args.output}
""")

    # ── 1. Collecte et enrichissement ──────────────────────
    df = collect_all(days_back=args.days, max_results=args.max)

    if df.empty:
        print("❌  Aucune donnée récupérée. Vérifiez votre connexion Internet.")
        sys.exit(1)

    # ── 2. Rapport console ──────────────────────────────────
    print_alert_summary(df, top_n=10)

    # ── 3. Rapport texte ────────────────────────────────────
    generate_text_report(df, output_path="output/report.txt")

    # ── 4. Dashboard HTML ───────────────────────────────────
    if not args.no_html:
        html_path = generate_html(df, output_path=args.output)
        print(f"\n🌐  Ouvre le dashboard dans ton navigateur :")
        print(f"    file://{os.path.abspath(html_path)}\n")

    # ── 5. Résumé final ─────────────────────────────────────
    critical_count = (df["severity"] == "CRITICAL").sum()
    kev_count      = df["in_kev"].sum()

    print("─"*55)
    print("  ✅  EXÉCUTION TERMINÉE")
    print(f"  📊  {len(df)} CVE analysées")
    print(f"  🔴  {critical_count} CRITIQUES")
    print(f"  🚨  {kev_count} dans CISA KEV")
    print(f"  📁  Fichiers : output/report.html  output/report.txt")
    print("─"*55 + "\n")


if __name__ == "__main__":
    main()
