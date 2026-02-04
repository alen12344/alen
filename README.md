![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Kali Linux](https://img.shields.io/badge/Kali-Linux-blueviolet)
![License](https://img.shields.io/github/license/alen12344/alen)
![Stars](https://img.shields.io/github/stars/alen12344/alen?style=social)

# alen (Kali Linux) — evidence-first, low false-positive web security audit

**alen** adalah personal tool (juga cocok open-source/portofolio) untuk **scan kerentanan website via URL/domain** secara **evidence-first**:
- **CONFIRMED vs INDICATOR**
- **correlation + scoring + dedup**
- **scope ketat** (host-only, exclude paths, redirect limit)
- **severity filtering, rate limit, timeout**
- Integrasi opsional: **Nuclei**, **OWASP ZAP baseline (passive)**, **Nmap**
- Output: **HTML report gabungan**, **SOC quick export**, **OWASP Top 10 mapping**, **attack-surface map (Mermaid)**,
  **manual verification checklist**, **trend report (scan1 vs scan2)**, **risk score per aplikasi**

> ⚠️ Hanya untuk sistem yang kamu miliki / kamu punya izin tertulis.  
> Tool ini **tidak** menyediakan bypass/exploit automation.

---

## Install (Kali Linux)

```bash
sudo apt update
sudo apt install -y python3 python3-venv nmap
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Opsional (kalau mau fitur lebih lengkap):
- ZAP baseline (passive): `sudo apt install -y zaproxy`
- Nuclei: install dari ProjectDiscovery dan pastikan `nuclei` ada di PATH, lalu `nuclei -update-templates`

---

## Quick start (paling mudah)

1) Edit `alen.yml` isi `target`, atau override via CLI.  
2) Jalankan:

```bash
python -m alen.cli --target https://example.com --policy alen.yml --i-have-authorization
```

Mode super ketat (CONFIRMED saja):
```bash
python -m alen.cli --target https://example.com --policy alen.yml --i-have-authorization --strict
```

Matikan tools tertentu:
```bash
python -m alen.cli --target https://example.com --policy alen.yml --i-have-authorization --no-zap --no-nuclei
```

Bandingkan tren (scan 2 vs scan 1):
```bash
python -m alen.cli --target https://example.com --policy alen.yml --i-have-authorization --baseline ./alen-report-<scan1>
```

---

## Output (di folder report)
- `report.html` — HTML report gabungan
- `summary.md` — ringkasan cepat
- `findings.json` — hasil dedup + scoring
- `soc-quick.json` — export SOC (metadata + config + stats)
- `attack-surface.mmd` — attack surface map (Mermaid) untuk GitHub
- `owasp-mapping.json` + `owasp-mapping.md` — mapping OWASP Top 10
- `verification-checklist.md` — checklist verifikasi manual per finding
- `risk-score.json` — risk score per aplikasi
- `trend-report.md` — (jika pakai `--baseline`) perbandingan scan1 vs scan2

---

## Upload ke GitHub

```bash
git init
git add .
git commit -m "alen: evidence-first web security audit tool"
git branch -M main
git remote add origin https://github.com/<username>/alen.git
git push -u origin main
```

---

## Link GitHub untuk penggunaan di Kali

Setelah kamu upload repo, orang bisa pakai:

```bash
git clone https://github.com/<username>/alen.git
cd alen
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m alen.cli --target https://example.com --policy alen.yml --i-have-authorization
```


## Menu interaktif (paling mudah)

```bash
python -m alen.cli --menu --i-have-authorization
```

Override target:
```bash
python -m alen.cli --menu --target https://example.com --i-have-authorization
```

## 1-command install (Kali Linux)

> Ganti `USERNAME` di repo URL, atau set environment variable `ALEN_REPO`.

```bash
export ALEN_REPO="https://github.com/<username>/alen.git"
curl -sSL https://raw.githubusercontent.com/alen12344/alen/main/install.sh | bash
alen --menu --i-have-authorization
```

## Screenshot (portfolio)
![ALEN Menu](screenshots/menu.png)


## Super easy (Kali Linux)

Install (1 command):
```bash
curl -sSL https://raw.githubusercontent.com/alen12344/alen/main/install.sh | bash
```

Run menu:
```bash
alen --menu --i-have-authorization
```

Run scan cepat (tanpa menu):
```bash
alen --target https://example.com --i-have-authorization
```
