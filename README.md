# SecureMailScope

**AI-Assisted Cryptographic Security Posture Assessment for Secure Email Communications**

Built for SIH 2026. Upload a PCAP file capturing email traffic (SMTP/IMAP/POP3), and SecureMailScope analyzes STARTTLS usage, TLS handshake security, certificate health, and cryptographic risk — then presents it in a SOC-style dashboard with exportable reports.

---

## 1. Prerequisites

You only need these installed on your machine — nothing else (no local Python, Node, or TShark install required):

- [Git](https://git-scm.com/downloads)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or Mac — make sure it's actually running before the next step)

That's it. Everything else runs inside containers.

---

## 2. Clone the repo

```bash
git clone https://github.com/<your-org>/securemailscope.git
cd securemailscope
```

We work directly on `main` — no feature branches for this project. **Always `git pull` before you start working**, and pull again right before you push, to avoid overwriting each other's changes.

---

## 3. Run the project

From the repo root, with Docker Desktop running:

```bash
docker compose up --build
```

First run will take a few minutes (installing TShark, Python packages, and Node packages inside the containers). After that, it starts in seconds.

Once it's up, open:

| Service | URL |
|---|---|
| Frontend (dashboard) | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| Backend health check | http://localhost:8000/health → should return `{"status":"ok"}` |

To stop everything:
```bash
Ctrl + C
```
or, from another terminal:
```bash
docker compose down
```

**You do not need to rebuild every time.** Code changes in `apps/backend` and `apps/frontend` are live-mounted into the containers, so editing a file on your machine updates the running app automatically. You only need `--build` again if you change `requirements.txt`, `package.json`, or a `Dockerfile`.

---

## 4. Try it out

1. Go to http://localhost:3000
2. Upload a `.pcap` file from the `sample-data/` folder (or your own capture containing SMTP/IMAP/POP3 traffic)
3. Watch the analysis progress screen
4. Explore the dashboard: Overview, Sessions, TLS, Certificates, Findings, Anomalies, Reports
5. Click into a finding to see the investigation drawer
6. Try exporting a report (JSON / HTML / PDF) from the Reports page

Sample test captures are in `sample-data/` — these were generated to specifically demonstrate: a clean TLS 1.3 session, a weak TLS 1.0 session, an expired certificate, and a plaintext (no STARTTLS) session.

---

## 5. Project structure

```
securemailscope/
├── apps/
│   ├── backend/            FastAPI + TShark analysis engine
│   │   └── app/
│   │       ├── main.py
│   │       ├── api/        upload.py, analysis.py, reports.py
│   │       ├── analyzer/   tshark.py, sessions.py, tls.py, certificates.py,
│   │       │               crypto_rules.py, findings.py, anomaly.py, risk.py
│   │       └── reports/    json_report.py, html_report.py, pdf_report.py
│   └── frontend/           React + Vite dashboard
│       └── src/
│           ├── pages/      Overview, Sessions, TLS, Certificates, Findings, Reports
│           ├── components/
│           └── services/   API calls to the backend
├── sample-data/            test .pcap files
├── docs/                   plan, notes, API contract
├── docker-compose.yml
└── README.md               ← you are here
```

---

## 6. API reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Basic health check |
| POST | `/api/analyze` | Upload a `.pcap` file, returns the full analysis JSON |
| GET | `/api/analysis/{id}` | Fetch a previously computed analysis by ID |
| GET | `/api/report/{id}?format=json\|html\|pdf` | Export a report |

Full response shape is documented in `docs/api-contract.md`. If you're working on the frontend, `apps/frontend/src/data/mockAnalysis.json` follows this same shape and can be used without the backend running.

---

## 7. What's real vs. what's labeled as roadmap

Everything shown on the live dashboard is computed from the actual uploaded PCAP (protocol detection, STARTTLS status, TLS version/cipher, certificate validity, risk score, anomaly score). Anything not yet implemented (SIEM integration, live monitoring, multi-user support, etc.) is shown separately under a clearly labeled "Roadmap" section — it is never mixed into the live findings.

---

## 8. Troubleshooting

**`docker compose up --build` fails on TShark install**
Make sure Docker Desktop is fully started before running the command. If it fails specifically during `apt-get install tshark` with an interactive prompt hanging, check that `apps/backend/Dockerfile` has these two lines *before* the `apt-get install` line:
```dockerfile
ENV DEBIAN_FRONTEND=noninteractive
RUN echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
```

**TShark runs but throws a permissions error reading the pcap**
Check `docker-compose.yml` has this under the `backend` service:
```yaml
cap_add:
  - NET_RAW
  - NET_ADMIN
```

**Frontend container starts but `npm install` seems to use the wrong packages / weird native module errors**
This usually means your host's `node_modules` (built for Windows/Mac) is leaking into the Linux container. Confirm `docker-compose.yml` has this anonymous volume under `frontend`:
```yaml
volumes:
  - ./apps/frontend:/app
  - /app/node_modules
```
If it's missing, add it and run:
```bash
docker compose down
docker compose up --build
```

**Port already in use (3000 or 8000)**
Something else on your machine is using that port. Either stop it, or change the left-hand side of the port mapping in `docker-compose.yml`, e.g. `"3001:3000"`, and access the app on the new port.

**Changes to code aren't showing up**
Confirm you're editing files inside `apps/backend` or `apps/frontend` in your local clone (not inside the container). If you changed a `Dockerfile`, `requirements.txt`, or `package.json`, you need to re-run with `--build`.

**Still stuck**
Run `docker compose logs backend` or `docker compose logs frontend` to see the actual error, and share it in the team chat rather than guessing.

---

## 9. Tech stack

- **Backend:** Python, FastAPI, TShark (Wireshark CLI), `cryptography`, scikit-learn (Isolation Forest for anomaly detection), WeasyPrint (PDF reports)
- **Frontend:** React, Vite
- **Infra:** Docker + Docker Compose (identical setup on Windows and macOS)