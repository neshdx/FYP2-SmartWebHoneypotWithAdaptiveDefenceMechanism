# Smart Web Honeypot with Adaptive Defence Mechanism

A Flask-based web honeypot that detects attacks with a hybrid of rule-based
detection, behavioural analysis and a Random Forest classifier, scores severity
with CVSS, and **adapts its response** (fake errors, fake data, throttling) to
the threat level. Built as my Final Year Project at Multimedia University (MMU).

> **Lab use only.** This is a deliberately vulnerable-looking decoy. Run it on
> an isolated network and never expose it to the internet.

## Highlights

- **Hybrid detection**: regex signatures + behavioural scan-rate detection + ML classifier
- **Unified decision engine**: combines CVSS-based severity with ML confidence to set the threat level
- **Adaptive deception**: response strategy changes with threat level (realistic portal, delays, fake errors, fake directory listings, honey tokens)
- **Live dashboard**: attack log, threat levels, alerts, IP reputation, ML metrics, JSON/CSV export
- **Adversarial testing**: 7 evasion techniques tested and patched (e.g. inline-comment SQLi bypass, encoding tricks)
- **6 classes detected**: SQL injection, XSS, directory traversal, brute force, scanners, normal traffic

## Results

| Metric | Value |
|---|---|
| Hold-out accuracy (80/20 split, 3,364 samples, 12 features, 100 trees) | 96.1% |
| 5-fold cross-validation accuracy | 90.6% ± 1.8% |
| Requests logged during lab testing (Kali Linux → honeypot) | 2,794 |
| Of which classified as attacks | ~990 (XSS, traversal, brute force, SQLi, scanners) |

Training data combines real logs captured in the lab with synthetic samples
(`ml/dataset_generator.py`), so treat these numbers as lab results, not
internet-scale performance.

**Known limitation:** a double-encoded path traversal sent through the `/search`
query string can still bypass detection.

## Architecture

```
 Attacker ──► Flask routes (honeypot/app.py)
                    │
                    ▼
        ┌─────────────────────────┐
        │   Detection Engine      │  regex signatures
        │   detection_engine.py   │  scan-rate behaviour
        │                         │  ML classifier (Random Forest)
        │                         │  CVSS severity (cvss_scorer.py)
        └────────────┬────────────┘
                     │ threat level + attack type + ML confidence
                     ▼
        ┌─────────────────────────┐
        │   Deception Module      │  fake pages / errors / data
        │   deception_module.py   │  delays & throttling, honey tokens
        └────────────┬────────────┘
                     ▼
        InteractionLogger ──► logs/attack_logs.jsonl ──► Dashboard
```

## Project structure

```
honeypot/    Flask app, detection engine, deception module, logger, CVSS scorer
ml/          Dataset generation, training, evaluation
scripts/     simulate_attacks.py: sends sample attack payloads at the honeypot
models/      Trained Random Forest model
logs/        Captured lab logs, training data and metrics
run.py       Entry point
```

## Setup

```bash
git clone https://github.com/neshdx/FYP2-SmartWebHoneypotWithAdaptiveDefenceMechanism.git
cd FYP2-SmartWebHoneypotWithAdaptiveDefenceMechanism
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env        # then edit .env and set DASHBOARD_PASSWORD
python run.py
```

- Honeypot: http://127.0.0.1:5000/login
- Dashboard: http://127.0.0.1:5000/dashboard (credentials from your `.env`)

To let an attacker VM (e.g. Kali) reach it in an **isolated lab network**, set
`HONEYPOT_HOST=0.0.0.0` in `.env`.

Retrain the model (optional, a trained model is included):

```bash
python -m ml.trainer
python -m ml.evaluate_model      # cross-validation
pip install -r requirements-dev.txt && python -m ml.ml_evaluation   # model comparison (needs xgboost)
```

Send sample attacks:

```bash
HONEYPOT_TARGET=http://<honeypot-ip>:5000 python scripts/simulate_attacks.py
```

## Notes

- The "credentials" in `deception_module.py` (e.g. `admin` / `admin123`) are
  intentional **honey tokens**: fake logins used to flag attackers.
- `models/rf_model.pkl` is a pickle; only load model files you trust.

## Author

Dinesh Waren A/L Rajasingam: Multimedia University (MMU), Faculty of Computing and Informatics.
Supervisor: Mr. Zul Hilmi Bin Abdullah.

<!-- TODO: add screenshots of the dashboard and an attack log under "Highlights" -->
