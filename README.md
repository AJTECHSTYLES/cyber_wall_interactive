# Scam Shield

**Start here:** [Integrated local edition](docs/release-guide.md). On Windows, double-click Start-Scam-Shield.cmd.

**Run the citizen scanner on Windows:** open PowerShell here and run `py run_local.py`, then visit http://127.0.0.1:8765. See [offline build and operator guide](docs/offline-build.md) for the feature status, report packs and review tools.

## Docker foundation
Phase 0 provides a local status page, a FastAPI service, PostgreSQL with pgvector and Redis. The job-scanner prototype is available separately at docs/prototype/scam-shield.html.

## Run on Windows
Start Docker Desktop with Linux containers, extract this repository and open PowerShell in the directory containing compose.yaml. On first setup, create a local development password:
  
    Copy-Item .env.example .env
    notepad .env

Enter a random alphanumeric password after POSTGRES_PASSWORD= and save. Then run:

    docker compose up --build

Open http://localhost:3000 and select Check again to refresh. API probes are at http://localhost:8000/health and http://localhost:8000/ready. The API applies the first migration at startup. In a second terminal, run docker compose stop redis and refresh the page, then docker compose start redis and refresh again. Stop services with docker compose down. The named volume retains database state.

## Developer checks
Use Python 3.12 in a virtual environment. Run pip install -r requirements-dev.txt, ruff check ., mypy api storage, python -m pytest and pip-audit -r api/requirements.txt. The CI workflow also builds both images, checks dependency interruption and recovery, and scans the images. See docs/threat-model.md for local deployment boundaries.

## Phase 0 verification
Local checks passed for Ruff, mypy, four pytest cases, the Next.js production build and the API requirements audit. A loopback smoke test returned a live API response, rendered the unavailable web state, and rejected a web request body. The supplied HTML and the repository copy matched byte-for-byte. Docker and a hosted GitHub runner were unavailable during packaging. Live database migration, full Compose readiness/recovery and both container scans remain pending. The CI workflow includes those checks.

## Case desk
The Windows launcher opens the case desk. For the reporting screen alone, open web/public/case-desk.html in a modern browser. Each tab creates a case reference. Choose a case type, add redacted copies, verify the destination address and export an .eml draft with attachments or a JSON evidence index. The text-only email-app link omits attachments. Files stay in memory until export; the downloaded email contains the evidence and should be kept private. No central inbox, SMTP credentials or external submission service is configured.
