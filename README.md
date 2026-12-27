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

See [detection rules and investigation walkthrough](docs/DETECTION.md). The rule engine examines one submitted text event at a time. It does not analyze malware samples, query DNS, inspect packets, execute commands, block hosts, identify an attacker or determine whether a compromise occurred. Explicit negation handling is limited; text supplied by a source can be inaccurate or adversarial. The local single-process API serializes failed-authentication count and insert to prevent simultaneous requests within that process from missing the threshold. Multiple backend processes or other database writers are not supported by this correlation guarantee. The dashboard shows only the latest 100 records and source-related events within that set, not a complete incident history. Demo reviews are in memory; live reviews persist. No accuracy or real-world efficacy claim is made.

## Hosted public application

The Render blueprint runs the existing React dashboard and Express rule engine via a dedicated public entrypoint, rather than the browser-only mode. It needs no MongoDB credentials or persistent disk. Every guest has an isolated in-memory workspace (up to 64 sessions, 100 events and 100 review changes per workspace; expires after an hour or evicted on capacity/restart). The server generates the initial 16 fictional records using the shared rules, accepts only the fixed exercise IDs, and computes new classifications/correlation server-side. Try submitting the fictional failed-authentication event five times within five minutes, then investigate the resulting high-priority record. Reviews use preset fictional notes, CSRF protection, secure HttpOnly cookies, and version checks. Reset clears only that guest's data. No personal or raw log input, real credentials, external API calls, or live database access is supported in the public entrypoint.

The original authenticated local MongoDB application remains unchanged in purpose and data persistence. Run it using the local instructions above. Both the local (original) UI build and the hosted UI build are regression-tested, including the same sixteen fixture results. The hosted application is an educational exercise, not a production security tool. The free host may sleep or restart; guest state is not durable.
