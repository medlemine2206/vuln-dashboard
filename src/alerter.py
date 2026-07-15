"""
alerter.py — Système d'alertes pour les CVE critiques
Génère un résumé console et peut envoyer des emails
"""

import pandas as pd
from datetime import datetime


def print_alert_summary(df: pd.DataFrame, top_n: int = 10) -> None:
    """Affiche un résumé console des CVE les plus critiques."""

    print("\n" + "="*65)
    print("  🚨  VULNERABILITY ALERT SUMMARY")
    print("="*65)
    print(f"  Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"  Total CVE analysées : {len(df)}")

    critical = df[df["severity"] == "CRITICAL"]
    kev_cves = df[df["in_kev"] == True]

    print(f"\n  ⚠️  CVE CRITIQUES     : {len(critical)}")
    print(f"  🔴  DANS CISA KEV     : {len(kev_cves)}")
    print(f"  🦠  LIÉES RANSOMWARE  : "
          f"{(df['ransomware_use'].str.lower() == 'known').sum()}")

    print("\n" + "-"*65)
    print(f"  TOP {top_n} CVE — Score de priorité décroissant")
    print("-"*65)

    top = df.head(top_n)
    for i, (_, row) in enumerate(top.iterrows(), 1):
        kev_flag = " 🔴[KEV]" if row["in_kev"] else ""
        ransom   = " 🦠[RANSOMWARE]" if str(row.get("ransomware_use","")).lower() == "known" else ""
        print(f"\n  {i:2d}. {row['cve_id']}{kev_flag}{ransom}")
        print(f"      Sévérité : {row['severity']:<10}  CVSS : {row['cvss_score']:.1f}"
              f"  EPSS : {row['epss']*100:.1f}%"
              f"  Priorité : {row['priority_score']:.3f}")
        if row.get("vendor_project"):
            print(f"      Produit  : {row['vendor_project']} / {row.get('product','')}")
        desc = str(row.get("description", ""))[:100]
        print(f"      Desc.    : {desc}...")

    # Alerte KEV spéciale
    if not kev_cves.empty:
        print("\n" + "="*65)
        print("  🚨  ALERTE CISA KEV — EXPLOITATION CONFIRMÉE EN PRODUCTION")
        print("="*65)
        for _, row in kev_cves.head(5).iterrows():
            print(f"\n  • {row['cve_id']}")
            print(f"    Ajouté au KEV : {row.get('kev_date_added', 'N/A')}")
            print(f"    Produit       : {row.get('vendor_project', '')} "
                  f"/ {row.get('product', '')}")
            if str(row.get("ransomware_use", "")).lower() == "known":
                print(f"    ⚠️  Associé à des campagnes RANSOMWARE connues")

    print("\n" + "="*65 + "\n")


def generate_text_report(df: pd.DataFrame, output_path: str = "output/report.txt") -> str:
    """Génère un rapport texte simple (utile pour email ou CI/CD)."""
    import os

    lines = [
        "VULNERABILITY INTELLIGENCE REPORT",
        f"Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "="*60,
        f"Total CVE analysées : {len(df)}",
        f"CVE CRITIQUES       : {(df['severity']=='CRITICAL').sum()}",
        f"CVE HIGH            : {(df['severity']=='HIGH').sum()}",
        f"Dans CISA KEV       : {df['in_kev'].sum()}",
        f"Liées ransomware    : {(df['ransomware_use'].str.lower()=='known').sum()}",
        "",
        "TOP 20 CVE PRIORISÉES",
        "-"*60,
    ]

    for i, (_, row) in enumerate(df.head(20).iterrows(), 1):
        flags = ""
        if row["in_kev"]:
            flags += "[KEV]"
        if str(row.get("ransomware_use","")).lower() == "known":
            flags += "[RANSOMWARE]"
        lines.append(
            f"{i:2d}. {row['cve_id']:<20} CVSS:{row['cvss_score']:.1f}"
            f"  EPSS:{row['epss']*100:.1f}%  Score:{row['priority_score']:.3f}"
            f"  {row['severity']:<10} {flags}"
        )
        if row.get("description"):
            lines.append(f"    {str(row['description'])[:100]}...")

    text = "\n".join(lines)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(text)

    print(f"✅  Rapport texte : {output_path}")
    return output_path
