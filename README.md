<img src="docs/banner.svg" width="100%" alt="SentinelForge · Network detection and incident review">

<p align="center"><strong>A local console for reviewing suspicious network flows</strong><br>
Built by <a href="https://github.com/0xSHSH">Shanmukh Sharma</a> · FastAPI · React · scikit-learn · SQLite</p>

<p align="center">
<a href="https://github.com/0xSHSH/threat-detection-system/actions/workflows/check.yml"><img alt="Build and tests" src="https://github.com/0xSHSH/threat-detection-system/actions/workflows/check.yml/badge.svg"></a>
<a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-42d4b2"></a>
</p>
<p align="center"><a href="#start-the-demo">Quickstart</a> · <a href="#investigate-your-own-data">Import data</a> · <a href="#how-to-read-a-detection">Detection logic</a> · <a href="docs/operator.md">Operator guide</a> · <a href="https://github.com/0xSHSH/threat-detection-system/releases">Downloads</a></p>

![Operations console with held-out synthetic flows](screens/desktop.png)

## Start the demo

Use Docker with Compose 2.24 or newer. The first build downloads packages and trains the models on startup. No network capture permissions or cloud account are required.

```bash
git clone https://github.com/0xSHSH/threat-detection-system.git
cd threat-detection-system
docker compose up --build -d --wait
```

Open **[127.0.0.1:8000](http://127.0.0.1:8000)**. With no keys configured, the console shows 400 held-out synthetic flows in read-only mode. A fresh demo uses the bundled sample files. It does not watch your computer's network.

1. Pick a detection in **Detection mix** to see the corresponding incidents.
2. Open a row to inspect its source, destination, model vote and supporting signals. Treat mappings to MITRE ATT&CK as investigation leads.
3. Check **Network** to see the 50 highest-risk flagged connections. Open **Models** for false positives, missed detections and feature weights.
4. Use **Export CSV** for all matching rows. Use the printer icon and choose **Save as PDF** for the visible report. Load more rows before printing if necessary.

Stop with `docker compose down`. The named volume remains on disk.

## Investigate your own data

Use a private machine. Create a local `.env` from the example and generate a different secret for each role with `openssl rand -hex 32`. Never put credentials into commits, screenshots or support tickets.

| Key | Scope |
|---|---|
| `SF_ADMIN_KEY` | Required for protected mode. Import, investigate, retrain and inspect the audit history. |
| `SF_VIEWER_KEY` | Optional. Read the console and export matching events. |
| `SF_SENSOR_KEY` | Optional. Submit passive flow batches only. |

Run `docker compose up -d --force-recreate --wait` and enter the admin key. Protected mode starts empty and excludes the demo. Try **Import** with [normal_traffic.csv](data/normal_traffic.csv) to check plumbing. This is still synthetic data and overlaps training, so do not use the import as an evaluation.

| Input | Contract |
|---|---|
| CSV | Required columns are `timestamp,source_ip,dest_ip,protocol,dest_port,bytes,packets,duration`. Duration is measured in seconds. Naive timestamps are assumed UTC. Optional columns are `failed_logins,dns_length`. |
| PCAP | Classic Ethernet capture, microsecond timestamps, up to 50,000 frames. Ten-second buckets by source, destination, protocol and destination port. PCAPNG is unsupported. |
| Passive sensor | Opt-in host process on an authorized interface. See the [operator guide](docs/operator.md). |

Requests are capped at 8 MiB and 10,000 resulting flows. The console searches the latest 10,000 records. It stores derived metadata and assessment results in SQLite. The original PCAP is not written to the database.

## How to read a detection

The forest uses bytes, packet count, duration, bytes per packet and packets per second. A multiclass vote picks normal, DDoS-like, scan-like or exfiltration-like traffic. The other three models fit normal examples only. Isolation Forest, a reconstruction autoencoder and distance to DBSCAN core samples each cast an anomaly vote. Two votes flag an anomaly even if the forest predicts normal.

- **Risk** combines up to 55 points for the forest's non-normal vote share, 12 per anomaly vote and 60 for a rule match, capped at 100. It is a triage heuristic. The forest vote shown in the drawer is the share for its winning class.
- **Other evidence** includes local watchlist matches, five or more supplied login failures, a long DNS query, high byte rate or regular contacts between two addresses within a batch. A scheduled health check can also look periodic.
- **Severity** is Info for unflagged rows. Flagged rows below 65 are Medium, 65–84 High and 85–100 Critical. Review the context before acting. No automatic blocking is performed.

## Model evaluation

![Synthetic benchmark and feature importance](screens/models.png)

The seed-42 benchmark uses a stratified 1,200 / 400 split of four synthetic datasets. The scaler and detectors fit training rows only. The hybrid comparison covers model votes and excludes operational rules. See the [measured report](metrics.json) for per-class results and training time. Production traffic, correlated hosts and different collection windows can change those results substantially. Validate on labeled local traffic before relying on alerts.

The dashboard uses a small scikit-learn neural autoencoder. The TensorFlow implementation remains an optional research path in [advanced_ml.py](src/advanced_ml.py). To compute tree SHAP values install a compatible SHAP build and run `python scripts/demo_advanced.py --shap`. This writes a NumPy array in held-out row order. The UI shows global forest importance, not per-event SHAP values.

## Development

Use Python 3.12 and Node 22. On Windows activate the virtual environment with `.venv\\Scripts\\activate`.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt pytest
python -m pytest -q
python scripts/demo_advanced.py
(cd web && npm ci && npm run build)
python -m src.main
```

For a native launch export the environment variables in your shell. Compose reads the local `.env` automatically. Keep one API worker per SQLite database. The [CI workflow](.github/workflows/check.yml) tests the server, builds the TypeScript client, boots Compose and exercises the UI in Chromium. [Mobile screenshot](screens/mobile.png) · [License](LICENSE)

**Preview scope** — local defensive analysis on authorized data. No public deployment, automatic response, hosted reputation feed or real-world detection guarantee. The earlier research notes under docs describe separate experiments. Use this README, the operator guide and the current measured report for the preview.


---

If you found this repository useful, you can support [Shanmukh Sharma’s open-source work](https://buymeacoffee.com/shanmukhsharma).

[![Buy me a coffee](https://img.shields.io/badge/Buy_me_a_coffee-FFDD00?style=flat-square&logo=buymeacoffee&logoColor=000000)](https://buymeacoffee.com/shanmukhsharma)
