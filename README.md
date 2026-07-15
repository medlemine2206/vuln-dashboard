# 🛡️ Vulnerability Intelligence Dashboard

**Outil Python de veille et priorisation automatique des vulnérabilités CVE**

Développé par **Mohamed Lemine Ahmed Jeddou** | CY Tech — Ingénieur Informatique

---

## 🎯 Objectif

Ce projet implémente un pipeline complet de **Vulnerability Intelligence** :
- Collecte automatique des CVE récentes via les APIs NVD, CISA KEV et EPSS
- Enrichissement et priorisation selon un **score composite** (CVSS v4 + EPSS + KEV)
- Génération d'un **dashboard HTML interactif** avec graphiques Plotly
- Alertes console pour les vulnérabilités les plus critiques

## 🔍 Sources de données

| Source | Description | API |
|--------|-------------|-----|
| **NVD (NIST)** | Base nationale des CVE | `services.nvd.nist.gov` |
| **CISA KEV** | Vulnérabilités exploitées en production | `cisa.gov/feeds` |
| **EPSS (FIRST.org)** | Probabilité d'exploitation à 30 jours | `api.first.org` |

## 📊 Algorithme de priorisation

```
Score = 40% × CVSS_norm  +  40% × EPSS  +  20% × bonus_KEV
         (criticité)          (probabilité)    (exploitation réelle)
```

- **CVSS v4** : score technique normalisé sur [0,1]
- **EPSS** : probabilité d'exploitation dans les 30 jours [0,1]  
- **Bonus KEV** : +0.2 si la CVE est dans le catalogue CISA KEV (exploitation confirmée)

## 🚀 Installation et utilisation

```bash
# Cloner le projet
git clone https://github.com/medlemine2206/vuln-dashboard
cd vuln-dashboard

# Installer les dépendances
pip install -r requirements.txt

# Lancer le dashboard (7 derniers jours, 100 CVE)
python main.py

# Options avancées
python main.py --days 14 --max 200
python main.py --no-html          # console seulement
```

## 📁 Structure du projet

```
vuln_dashboard/
├── main.py                  # Point d'entrée principal
├── requirements.txt         # Dépendances Python
├── src/
│   ├── collector.py         # Collecte NVD + EPSS + KEV
│   ├── dashboard.py         # Génération rapport HTML
│   └── alerter.py           # Alertes console + rapport texte
├── templates/
│   └── report.html          # Template Jinja2 du dashboard
└── output/
    ├── report.html           # Dashboard interactif (généré)
    └── report.txt            # Rapport texte (généré)
```

## 🖥️ Dashboard généré

Le dashboard HTML inclut :
- **KPIs** : total CVE, critiques, dans KEV, liées ransomware, EPSS moyen/max
- **Scatter CVSS vs EPSS** : visualise le risque combiné
- **Donut sévérité** : distribution par niveau de criticité
- **Bar Top 10** : CVE les plus prioritaires
- **Tableau Top 50** : liens NVD, badges sévérité, barres de priorité

## 🔗 Références

- [NVD API v2.0](https://nvd.nist.gov/developers/vulnerabilities)
- [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [EPSS Model (FIRST.org)](https://www.first.org/epss/)
- [CVSS v4.0 Specification](https://www.first.org/cvss/v4-0/)

---
*Projet personnel — Cybersécurité | Vulnerability Management | Python | APIs REST*
