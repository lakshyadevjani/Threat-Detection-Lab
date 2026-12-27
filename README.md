# Threat Detection & Alert Investigation Lab

An educational, single-operator security operations workspace. A React dashboard and Express/MongoDB API ingest authorized log text, match explainable detection rules, correlate repeated authentication failures, and retain analyst review history. The static demo runs entirely in the browser using a reproducible fictional dataset.

![Actual synthetic alert investigation dashboard](docs/dashboard.png)

## What the lab demonstrates

- Authenticated log ingestion and retrieval; records survive API restarts.
- Evidence-based rules: normal SSH sessions, DNS queries and CVE patch notices remain informational instead of being automatically classified as attacks.
- Five failed authentication events from the same normalized source in the preceding five minutes (including the current event) raise the priority to high. Correlation uses server receipt time; different sources and older events do not count.
- Evidence snippets, rule IDs, severity, source timeline and optional MITRE ATT&CK hypotheses.
- Analyst triage: New, Investigating, Resolved or False positive; note required for terminal dispositions; last 20 review entries retained in MongoDB. Version checks reject conflicting writes.
- 16 explicitly fictional fixture events, regenerated with the same classification/correlation functions used by the API. Demo reviews are local to the page and reset on reload.

## Run locally

Node.js 22 and a dedicated local MongoDB 7 database are recommended. Never connect this lab to a production database.

1. In `backend`, run `npm ci` and copy `.env.example` to `.env`. Supply your local MongoDB URI, a unique cryptographically random operator token of at least 32 characters and the frontend origin. Keep credentials out of Git.
2. Run `npm start` in `backend`; the API defaults to loopback on port 5000.
3. In `frontend`, run `npm ci` and `npm run dev -- --host 127.0.0.1`. Open the printed local URL. The default demo needs no database or credentials. Select **Connect local API** and enter your operator token to access persisted events.
4. For a custom local frontend/API URL configure `FRONTEND_ORIGIN` in the backend and `VITE_API_URL` in the frontend. Use only an authorized API. The token is kept in React state, not browser storage.

The application is a local prototype, not an internet-ready SOC or SIEM. Do not expose it without HTTPS, individual identity/authorization, rate limiting, secure operational controls, monitoring, retention and privacy review.

## API

All endpoints require `Authorization: Bearer <operator-token>`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /api/alerts | Most recent 100 records |
| POST | /api/alerts | Ingest `{ "logData": "...", "source": "192.0.2.45" }` |
| PATCH | /api/alerts/:id/review | Update `{ "status": "Investigating", "note": "Review evidence", "version": 0 }` |

Log text is capped at 8,192 characters, source at 255, and review note at 1,000. The old POST/GET shape and category names are retained. Old records lack the new evidence fields and are shown as legacy records. Historical alerts are not automatically reclassified. The review API changes only review state/history.

## Verify

```bash
cd backend
npm ci
node --test auth.test.js utils/alertTypes.test.js
node fixtures/generate-demo.js --check
node --test mongo.integration.test.js
cd ../frontend
npm ci
npm run build
npm run lint
```

The integration test creates and drops its own randomly named disposable database on local MongoDB. It checks unauthorized access, payload validation, ingestion and persistence across restarts, benign events, source/time-window isolation, five-event escalation, review transitions, stale-version rejection, and persisted review history. The generated demo is checked for reproducibility. The fixture labels are test expectations, not an independent real-world benchmark.

## Investigate and interpret

See [detection rules and investigation walkthrough](docs/DETECTION.md). The rule engine examines one submitted text event at a time. It does not analyze malware samples, query DNS, inspect packets, execute commands, block hosts, identify an attacker or determine whether a compromise occurred. Explicit negation handling is limited; text supplied by a source can be inaccurate or adversarial. Concurrent ingestion can miss a threshold until a later event because the count and insert are not one atomic transaction. The dashboard shows only the latest 100 records and source-related events within that set, not a complete incident history. Demo reviews are in memory; live reviews persist. No accuracy or real-world efficacy claim is made.
