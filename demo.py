#!/usr/bin/env python3
"""
demo.py — Lance le dashboard en mode démonstration (sans connexion Internet)
Utilise des données CVE réalistes pour illustrer toutes les fonctionnalités.

Usage : python demo.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))

from src.demo_data import generate_demo_data
from src.dashboard  import generate_html
from src.alerter    import print_alert_summary, generate_text_report

def main():
    print("""
╔══════════════════════════════════════════════════════╗
║   VULNERABILITY INTELLIGENCE DASHBOARD — DÉMO      ║
║   Mode offline — données CVE réalistes simulées    ║
╚══════════════════════════════════════════════════════╝
""")
    # Générer données démo
    df = generate_demo_data(n=50)

    # Alertes console
    print_alert_summary(df, top_n=10)

    # Rapport texte
    generate_text_report(df, output_path="output/demo_report.txt")

    # Dashboard HTML
    html_path = generate_html(df, output_path="output/demo_report.html")

    print(f"\n🌐  Dashboard disponible :")
    print(f"    file://{os.path.abspath(html_path)}\n")
    print("─"*55)
    print(f"  ✅  Démo terminée — {len(df)} CVE analysées")
    print(f"  🔴  {(df['severity']=='CRITICAL').sum()} CRITIQUES")
    print(f"  🚨  {df['in_kev'].sum()} dans CISA KEV")
    print("─"*55 + "\n")

if __name__ == "__main__":
    main()
