# SentinelForge operator guide

## Data path

```mermaid
flowchart LR
  A[Authorized host sensor] -->|Flow CSV| B[FastAPI]
  C[CSV or classic PCAP] --> B
  B --> D[Validate and aggregate]
  D --> E[Forest + anomaly models + rules]
  E --> F[(SQLite)]
  E --> G[Optional critical count alerts]
  F --> H[WebSocket revision]
  H --> I[React console]
  I -->|Read flows or update state| B
```

## Safe first run

Keep the published port on loopback. Do not expose this preview to an untrusted network. Secrets must be distinct, high entropy and at least 24 characters. A key identifies a role rather than a person. Use the sign-out control on shared machines. Keys in the browser use tab session storage. Recreate the container after rotating server keys.

Back up the state volume before upgrades. No automatic retention or encryption at rest is configured. Protect host access and monitor disk usage. The per-client API limit is 180 requests per minute per worker. WebSocket clients receive revision changes and refresh the console. A new import may take a few seconds to appear. Large batches and frequent refreshes can increase memory usage.

## Passive capture

Only use an interface you are explicitly authorized to monitor. Leave the container unprivileged. On the host install the Python dependencies, configure the same sensor key in the shell and in the protected server, and use a capture account with only the required OS permissions. Windows capture may require a separately installed, trusted Npcap driver. No bundled driver is needed for CSV uploads.

```bash
python -m src.sensor --authorized --interface YOUR_INTERFACE
```

The sensor uses non-promiscuous capture and submits to the loopback API at port 8000 at 3,000 frames or ten seconds. Stop with Ctrl+C. It exits on a delivery error. There is no spool or replay queue. Capture batching may split flows, so compare baseline traffic before setting alert policies. DNS lengths require visible DNS queries. Login failures require enriched CSV data. Encrypted payloads are not decrypted.

## API

Send the role key in an Authorization Bearer header. Upload raw bytes rather than multipart forms. A viewer cannot submit traffic or change an incident. The audit records include the role, timestamp and action. Access logs and reads are outside that history.

| Method | Route | Purpose |
|---|---|---|
| GET | /health | Readiness and demo flag |
| GET | /api/events | Snapshot, active role and current model report |
| POST | /api/ingest?kind=csv or pcap | Admin upload |
| POST | /api/ingest?kind=sensor | Sensor batch only |
| POST | /api/events/{id}/{state} | Open, Investigating, Resolved or False-positive |
| GET | /api/audit | Last 100 admin and ingestion actions |
| POST | /api/retrain?seed=42 | Refit bundled corpus and save split seed. Previous rows retain their model ID. |
| WS | /stream | Send the access key as the first text frame. Demo clients send an empty string. |

The model ID fingerprints training features, labels, implementation and scikit-learn version. The app refits on restart using the saved seed. Retraining does not incorporate operator decisions. Browser CSV exports follow current search and filters. Print preview is intended for a short selection.

## Optional integrations

Set SF_WATCHLIST to comma-separated literal addresses or hostnames without spaces. Matching is exact and local. No lookups leave the host.

The following integrations send a critical count only after a batch containing critical events. Keep blank for offline operation. Delivery is best effort with no retry queue. Verify destination ownership before enabling.

| Channel | Environment variables |
|---|---|
| Discord | SF_DISCORD_URL for a discord.com HTTPS webhook |
| Telegram | SF_BOT_TOKEN and SF_CHAT_ID |
| Email | SF_SMTP_HOST, SF_SMTP_USER, SF_SMTP_PASSWORD, SF_EMAIL_TO. Implicit TLS on port 465. |

## Troubleshooting

- **Blank protected view** — import a valid file. Protected mode never shows the canned demo.
- **HTTP 422** — verify all required columns, positive packet count, nonnegative durations and Ethernet capture format.
- **HTTP 403** — confirm both role and ingestion kind. Reopen the session after changing a key.
- **No connection** — inspect `docker compose ps` and `docker compose logs --tail=50 console`. Check port 8000 and the writable state volume.
- **Unexpected detections** — compare the training and operational feature distributions and review normal periodic tasks. A rule match alone cannot establish intent.
