"""
collector.py — Collecte des vulnérabilités via APIs publiques
Sources : NVD (NIST), CISA KEV, EPSS (FIRST.org)
"""

import requests
import pandas as pd
import time
from datetime import datetime, timedelta


NVD_API  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_API  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
HEADERS  = {"User-Agent": "VulnDashboard/1.0"}


# ── NVD ─────────────────────────────────────────────────────
def fetch_nvd_cves(days_back: int = 7, max_results: int = 100) -> pd.DataFrame:
    """Récupère les CVE publiées sur les N derniers jours depuis NVD."""
    print(f"[NVD] Récupération des CVE des {days_back} derniers jours...")

    end_date   = datetime.utcnow()
    start_date = end_date - timedelta(days=days_back)

    params = {
        "pubStartDate":   start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate":     end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": min(max_results, 2000),
        "startIndex":     0,
    }

    try:
        resp = requests.get(NVD_API, params=params, headers=HEADERS, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        print(f"[NVD] Erreur : {e}")
        return pd.DataFrame()

    rows = []
    for item in data.get("vulnerabilities", []):
        cve    = item.get("cve", {})
        cve_id = cve.get("id", "")
        descs  = cve.get("descriptions", [])
        desc   = next((d["value"] for d in descs if d["lang"] == "en"), "N/A")
        score, severity, vector = _extract_cvss(cve)
        pub_date = cve.get("published", "")[:10]
        rows.append({
            "cve_id":      cve_id,
            "description": desc[:200],
            "cvss_score":  score,
            "severity":    severity,
            "cvss_vector": vector,
            "pub_date":    pub_date,
        })

    df = pd.DataFrame(rows)
    print(f"[NVD] {len(df)} CVE récupérées ✅")
    return df


def _extract_cvss(cve: dict) -> tuple:
    """Extrait le meilleur score CVSS disponible (v4 > v3.1 > v3.0 > v2)."""
    metrics = cve.get("metrics", {})
    for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        metric_list = metrics.get(key, [])
        if metric_list:
            data     = metric_list[0].get("cvssData", {})
            score    = data.get("baseScore", 0.0)
            severity = data.get("baseSeverity", "UNKNOWN")
            vector   = data.get("vectorString", "")
            return float(score), severity.upper(), vector
    return 0.0, "UNKNOWN", ""


# ── CISA KEV ─────────────────────────────────────────────────
def fetch_cisa_kev() -> pd.DataFrame:
    """Récupère le catalogue CISA Known Exploited Vulnerabilities."""
    print("[CISA KEV] Récupération du catalogue...")
    try:
        resp = requests.get(KEV_API, headers=HEADERS, timeout=30)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
    except Exception as e:
        print(f"[CISA KEV] Erreur : {e}")
        return pd.DataFrame()

    df = pd.DataFrame([{
        "cve_id":           v.get("cveID", ""),
        "vendor_project":   v.get("vendorProject", ""),
        "product":          v.get("product", ""),
        "kev_date_added":   v.get("dateAdded", ""),
        "ransomware_use":   v.get("knownRansomwareCampaignUse", "Unknown"),
        "kev_description":  v.get("shortDescription", "")[:150],
        "in_kev":           True,
    } for v in vulns])

    print(f"[CISA KEV] {len(df)} entrées ✅")
    return df


# ── EPSS ─────────────────────────────────────────────────────
def fetch_epss_scores(cve_ids: list) -> pd.DataFrame:
    """Récupère les scores EPSS (probabilité d'exploitation à 30j) pour une liste de CVE."""
    if not cve_ids:
        return pd.DataFrame()

    print(f"[EPSS] Récupération pour {len(cve_ids)} CVE...")
    all_rows = []

    for i in range(0, len(cve_ids), 100):
        batch  = cve_ids[i:i + 100]
        params = {"cve": ",".join(batch), "envelope": "true"}
        try:
            resp = requests.get(EPSS_API, params=params, headers=HEADERS, timeout=30)
            resp.raise_for_status()
            all_rows.extend(resp.json().get("data", []))
            time.sleep(0.5)
        except Exception as e:
            print(f"[EPSS] Erreur batch {i}: {e}")

    if not all_rows:
        return pd.DataFrame()

    df = pd.DataFrame(all_rows).rename(columns={"cve": "cve_id"})
    df["epss"]       = pd.to_numeric(df.get("epss", 0),       errors="coerce").fillna(0)
    df["percentile"] = pd.to_numeric(df.get("percentile", 0), errors="coerce").fillna(0)
    print(f"[EPSS] {len(df)} scores récupérés ✅")
    return df[["cve_id", "epss", "percentile"]]


# ── Score de priorisation composite ──────────────────────────
def compute_priority(df: pd.DataFrame) -> pd.Series:
    """
    Score composite = 40% CVSS + 40% EPSS + 20% bonus KEV
    Tous les facteurs sont normalisés en [0, 1].
    """
    cvss_norm = df["cvss_score"].clip(0, 10) / 10.0
    epss_norm = df["epss"].clip(0, 1)
    kev_bonus = df["in_kev"].astype(float)
    return (0.4 * cvss_norm + 0.4 * epss_norm + 0.2 * kev_bonus).round(4)


# ── Pipeline principal ────────────────────────────────────────
def collect_all(days_back: int = 7, max_results: int = 100) -> pd.DataFrame:
    """
    Pipeline complet de collecte et enrichissement :
    NVD → EPSS → KEV CISA → Score de priorisation
    """
    print("\n" + "="*55)
    print("   VULNERABILITY INTELLIGENCE COLLECTOR")
    print("="*55 + "\n")

    # 1. CVE NVD
    df = fetch_nvd_cves(days_back=days_back, max_results=max_results)
    if df.empty:
        return df

    # 2. EPSS
    df_epss = fetch_epss_scores(df["cve_id"].tolist())
    if not df_epss.empty:
        df = df.merge(df_epss, on="cve_id", how="left")
    df["epss"]       = df.get("epss",       pd.Series([0.0]*len(df))).fillna(0.0)
    df["percentile"] = df.get("percentile", pd.Series([0.0]*len(df))).fillna(0.0)

    # 3. KEV CISA
    df_kev = fetch_cisa_kev()
    if not df_kev.empty:
        kev_set  = set(df_kev["cve_id"])
        df["in_kev"] = df["cve_id"].isin(kev_set)
        df = df.merge(
            df_kev[["cve_id", "vendor_project", "product", "ransomware_use", "kev_date_added"]],
            on="cve_id", how="left"
        )
    else:
        df["in_kev"]         = False
        df["vendor_project"] = ""
        df["product"]        = ""
        df["ransomware_use"] = "Unknown"
        df["kev_date_added"] = ""

    df["in_kev"] = df["in_kev"].fillna(False)

    # 4. Scoring
    df["priority_score"] = compute_priority(df)
    df = df.sort_values("priority_score", ascending=False).reset_index(drop=True)

    print(f"\n✅  Pipeline terminé — {len(df)} CVE enrichies et priorisées\n")
    return df
