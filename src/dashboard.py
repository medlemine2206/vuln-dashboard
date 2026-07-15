"""
dashboard.py — Génération du rapport HTML interactif
Utilise Jinja2 pour le template et Plotly pour les graphiques
"""

import pandas as pd
import json
import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


SEVERITY_COLOR = {
    "CRITICAL": "#DC2626",
    "HIGH":     "#EA580C",
    "MEDIUM":   "#D97706",
    "LOW":      "#16A34A",
    "UNKNOWN":  "#6B7280",
}

SEVERITY_BADGE = {
    "CRITICAL": "badge-critical",
    "HIGH":     "badge-high",
    "MEDIUM":   "badge-medium",
    "LOW":      "badge-low",
    "UNKNOWN":  "badge-unknown",
}


def _severity_badge(severity: str) -> str:
    return SEVERITY_BADGE.get(severity.upper(), "badge-unknown")


def _format_epss(val: float) -> str:
    return f"{val * 100:.1f}%"


def _format_score(val: float) -> str:
    return f"{val:.1f}"


def _kev_icon(in_kev: bool, ransomware: str) -> str:
    if not in_kev:
        return ""
    icon = "🔴 KEV"
    if str(ransomware).strip().lower() == "known":
        icon += " 🦠 Ransomware"
    return icon


def generate_charts_data(df: pd.DataFrame) -> dict:
    """Prépare les données JSON pour les graphiques Plotly."""

    top20 = df.head(20).copy()

    # Chart 1 : CVSS vs EPSS scatter
    scatter = {
        "x":    top20["epss"].mul(100).round(2).tolist(),
        "y":    top20["cvss_score"].tolist(),
        "text": top20["cve_id"].tolist(),
        "color": top20["severity"].map(SEVERITY_COLOR).fillna("#6B7280").tolist(),
        "kev":  top20["in_kev"].tolist(),
    }

    # Chart 2 : distribution par sévérité
    sev_counts = df["severity"].value_counts().reindex(
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"], fill_value=0
    )
    severity_dist = {
        "labels": sev_counts.index.tolist(),
        "values": sev_counts.values.tolist(),
        "colors": [SEVERITY_COLOR[s] for s in sev_counts.index],
    }

    # Chart 3 : Top 10 priority score bar
    top10 = df.head(10).copy()
    bar = {
        "cve_ids": top10["cve_id"].tolist(),
        "scores":  top10["priority_score"].tolist(),
        "colors":  top10["severity"].map(SEVERITY_COLOR).fillna("#6B7280").tolist(),
    }

    return {"scatter": scatter, "severity_dist": severity_dist, "bar": bar}


def generate_html(df: pd.DataFrame, output_path: str = "output/report.html") -> str:
    """
    Génère le rapport HTML complet avec :
    - KPIs en haut
    - 3 graphiques interactifs Plotly
    - Tableau des Top 50 CVE priorisées
    """
    if df.empty:
        print("⚠️  DataFrame vide — rapport non généré.")
        return ""

    top50 = df.head(50).copy()

    # Statistiques globales
    stats = {
        "total":         len(df),
        "critical":      int((df["severity"] == "CRITICAL").sum()),
        "high":          int((df["severity"] == "HIGH").sum()),
        "in_kev":        int(df["in_kev"].sum()),
        "ransomware":    int((df["ransomware_use"].str.lower() == "known").sum()),
        "avg_epss":      f"{df['epss'].mean() * 100:.2f}%",
        "max_epss":      f"{df['epss'].max() * 100:.1f}%",
        "generated_at":  datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    # Données graphiques
    charts = generate_charts_data(df)

    # Préparer les lignes du tableau
    rows = []
    for i, row in top50.iterrows():
        rows.append({
            "rank":          i + 1,
            "cve_id":        row["cve_id"],
            "description":   row.get("description", "")[:180],
            "cvss_score":    _format_score(row["cvss_score"]),
            "severity":      row["severity"],
            "badge_class":   _severity_badge(row["severity"]),
            "epss_pct":      _format_epss(row["epss"]),
            "percentile":    f"{row['percentile']*100:.0f}e",
            "priority_score": f"{row['priority_score']:.3f}",
            "pub_date":      row.get("pub_date", ""),
            "kev_label":     _kev_icon(row["in_kev"], row.get("ransomware_use", "")),
            "vendor":        row.get("vendor_project", ""),
            "product":       row.get("product", ""),
            "kev_date":      row.get("kev_date_added", ""),
            "in_kev":        row["in_kev"],
        })

    # Rendu Jinja2
    templates_dir = os.path.join(os.path.dirname(__file__), "..", "templates")
    env      = Environment(loader=FileSystemLoader(templates_dir))
    template = env.get_template("report.html")

    html = template.render(
        stats=stats,
        rows=rows,
        charts_json=json.dumps(charts),
    )

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"✅  Rapport généré : {output_path}")
    return output_path
