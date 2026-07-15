"""
demo_data.py — Données de démonstration réalistes
Simule des CVE réelles pour tester le dashboard sans connexion Internet
"""
import pandas as pd
from datetime import datetime, timedelta
import random

def generate_demo_data(n: int = 50) -> pd.DataFrame:
    """Génère des CVE de démonstration réalistes basées sur des vraies CVE connues."""
    random.seed(42)

    # CVE réelles connues (données publiques)
    real_cves = [
        ("CVE-2024-21762", "Fortinet FortiOS — Out-of-bound write in SSL-VPN allowing RCE",
         9.6, "CRITICAL", True, "Known", "Fortinet", "FortiOS"),
        ("CVE-2024-3400",  "PAN-OS GlobalProtect — Command injection vulnerability (CVSS 10.0)",
         10.0, "CRITICAL", True, "Known", "Palo Alto Networks", "PAN-OS"),
        ("CVE-2023-44487", "HTTP/2 Rapid Reset — DDoS amplification attack (Cloudflare, Google...)",
         7.5, "HIGH", True, "Unknown", "Multiple", "HTTP/2"),
        ("CVE-2024-1709",  "ConnectWise ScreenConnect — Authentication bypass (CVSS 10.0)",
         10.0, "CRITICAL", True, "Known", "ConnectWise", "ScreenConnect"),
        ("CVE-2024-21887", "Ivanti Connect Secure — Command injection post-auth",
         9.1, "CRITICAL", True, "Known", "Ivanti", "Connect Secure"),
        ("CVE-2023-34048", "VMware vCenter — DCERPC out-of-bounds write RCE",
         9.8, "CRITICAL", True, "Known", "VMware", "vCenter Server"),
        ("CVE-2024-0204",  "GoAnywhere MFT — Authentication bypass (CVSS 9.8)",
         9.8, "CRITICAL", True, "Known", "Fortra", "GoAnywhere MFT"),
        ("CVE-2024-6387",  "OpenSSH regreSSHion — Race condition leading to RCE",
         8.1, "HIGH", True, "Unknown", "OpenSSH", "sshd"),
        ("CVE-2024-23897", "Jenkins CLI — Arbitrary file read leading to RCE",
         9.8, "CRITICAL", True, "Known", "Jenkins", "Jenkins Core"),
        ("CVE-2024-27198", "JetBrains TeamCity — Auth bypass (CVSS 9.8)",
         9.8, "CRITICAL", True, "Known", "JetBrains", "TeamCity"),
    ]

    # Remplir avec des CVE générées
    severities   = ["CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW"]
    weights      = [0.10, 0.25, 0.15, 0.30, 0.15, 0.05]
    rows = []

    for i in range(n):
        days_ago = random.randint(0, 7)
        pub_date = (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d")

        if i < len(real_cves):
            cve_id, desc, cvss, sev, in_kev, ransom, vendor, product = real_cves[i]
            epss = random.uniform(0.05, 0.95) if in_kev else random.uniform(0.001, 0.15)
        else:
            year   = random.choice([2023, 2024, 2025])
            num    = random.randint(10000, 99999)
            cve_id = f"CVE-{year}-{num}"
            sev    = random.choices(severities, weights=weights)[0]
            cvss   = {"CRITICAL": random.uniform(9.0,10.0),
                      "HIGH":     random.uniform(7.0, 8.9),
                      "MEDIUM":   random.uniform(4.0, 6.9),
                      "LOW":      random.uniform(0.1, 3.9)}[sev]
            vendors = ["Microsoft","Apache","Linux","Cisco","Oracle","Adobe","Mozilla"]
            vendor  = random.choice(vendors)
            product = random.choice(["Windows","Apache HTTP","Kernel","IOS XE",
                                     "WebLogic","Acrobat","Firefox"])
            in_kev  = random.random() < 0.08
            ransom  = "Known" if (in_kev and random.random() < 0.4) else "Unknown"
            epss    = random.uniform(0.01, 0.80) if in_kev else random.uniform(0.001, 0.10)
            desc    = (f"Buffer overflow vulnerability in {vendor} {product} "
                      f"allowing remote code execution via crafted network packets.")

        cvss_score = round(float(cvss), 1)
        epss_val   = round(float(epss), 4)

        rows.append({
            "cve_id":          cve_id,
            "description":     desc[:200],
            "cvss_score":      cvss_score,
            "severity":        sev,
            "cvss_vector":     f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "pub_date":        pub_date,
            "epss":            epss_val,
            "percentile":      round(epss_val * 0.9 + random.uniform(0, 0.05), 4),
            "in_kev":          in_kev,
            "vendor_project":  vendor,
            "product":         product,
            "ransomware_use":  ransom,
            "kev_date_added":  pub_date if in_kev else "",
        })

    df = pd.DataFrame(rows)

    # Score de priorisation
    cvss_norm = df["cvss_score"].clip(0,10) / 10.0
    epss_norm = df["epss"].clip(0,1)
    kev_bonus = df["in_kev"].astype(float)
    df["priority_score"] = (0.4*cvss_norm + 0.4*epss_norm + 0.2*kev_bonus).round(4)
    df = df.sort_values("priority_score", ascending=False).reset_index(drop=True)

    print(f"[DEMO] {len(df)} CVE de démonstration générées ✅")
    return df
