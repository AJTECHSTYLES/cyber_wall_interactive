# Scam Shield — Project Overview & Architecture

## Project Goal
**Scam Shield** is a privacy-first, offline-capable **scam detection, protective guidance, and incident reporting toolkit**. It is designed to:
1. **Help everyday users identify scams quickly** using rule-based pattern matching across common fraud vectors (advance-fee jobs, task/commission scams, OTP/credential theft, digital arrest impersonation, QR/marketplace tricks, remote-access/APK malware, and urgent phishing links).
2. **Assess scam potential & give immediate protective measures** by scoring risk (`Low` / `Moderate` / `High` / `Critical`), detecting financial/money loss signals, and providing actionable steps to protect bank accounts, UPI, and devices.
3. **Streamline official reporting without storing sensitive files on a server** via **Case Desk**, which packages redacted evidence, SHA-256 file fingerprints, and the automatic risk assessment into a ready-to-send `.eml` email draft or JSON evidence index.
4. **Support trusted local investigation teams** via a two-person **Analyst Review Console** backed by SQLite, where 3 independent sources reporting the same payment identifier or file hash surface a campaign candidate for dual-analyst approval.

---

## How It Works (Flowchart)

```mermaid
flowchart TD
    Start["User launches Start-Scam-Shield.cmd or py run_local.py"] --> Server["Local HTTP Server on 127.0.0.1:8765"]

    Server -->|"GET / or /scanner.html"| ScannerUI["Message Scanner UI"]
    Server -->|"GET /case-desk.html"| CaseDeskUI["Case Desk UI"]
    Server -->|"GET /report or /analyst"| ReviewUI["Analyst Review & Submit UI"]

    ScannerUI -->|"Paste suspicious message"| ScanAPI["POST /scan"]
    CaseDeskUI -->|"Describe incident or paste message"| ScanAPI
    CaseDeskUI -->|"Offline fallback if file:// or unreachable"| JSScan["Client-side JS Fallback"]

    ScanAPI --> Clean["Clean text & extract identifiers (parsing/message.py)"]
    Clean --> Rules["Match 12 compiled rule categories + negation guard (risk/patterns.py)"]
    Rules --> Enrich["Optional local CSV feed lookup (verify/provider.py)"]
    Enrich --> Score["Compute Risk Potential (0-100), Measures & Financial Escalation (risk/scanner.py)"]

    Score -->|"Return JSON"| UIResult["Display Risk Meter, Scam Flags & Protective Measures"]
    UIResult -->|"Serious or Money Risk Detected"| Escalate["Show 3D Escalation Pop-up"]
    Escalate -->|"Start Case Taking Session (New Tab)"| CaseDeskUI

    CaseDeskUI --> Evidence["Add redacted files in memory (PNG/JPG/PDF/TXT) + SHA-256 hashes"]
    Evidence --> Export["Export .eml draft with attachments, JSON index, or mailto link"]

    ReviewUI -->|"Submit consented report with 24h invite"| SQLite["SQLite Casework DB (casework.sqlite3)"]
    SQLite -->|"3 distinct sources + 3 messages, same fingerprint"| Candidate["Campaign Candidate"]
    Candidate -->|"2 separate analyst approvals (no active appeal)"| JSONExport["Export Campaign Summary JSON"]
```

---

## Key Modules & Entry Points

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Windows Launcher** | `Start-Scam-Shield.cmd` | Starts Python server and opens Case Desk in the browser |
| **Local Server** | `run_local.py` | Loopback HTTP server (`127.0.0.1:8765`) routing UI pages, `/scan`, `/report`, `/review`, and `/attachment/*` |
| **Rule Engine** | `risk/patterns.py` & `risk/scanner.py` | Combinatorial scam rules, negation guard, risk scoring (`potential`), protective `measures`, and `financial_risk` escalation |
| **Message Scanner** | `web/public/scanner.html` | Scans messages, shows Risk Potential Meter & measures, launches Case Taking Sessions, and stores Connection Settings |
| **Case Desk** | `web/public/case-desk.html` | Auto-analyzes incidents, collects redacted files in-browser, computes SHA-256 hashes, and exports `.eml` / JSON |
| **Analyst Workflow** | `review/` & `graph/` | CLI + web console for invite-gated submissions, 3-source matching, two-person approvals, and appeals |
| **Optional Sandboxes** | `sandbox/` | Docker-isolated screenshot OCR (`shield-ocr`) and APK metadata inspection (`shield-static`) |
| **Docker Scaffold** | `compose.yaml` | Phase 0 multi-container setup (FastAPI `api/`, Next.js `web/`, PostgreSQL with `pgvector`, Redis) |

---

## Quick Start (Windows)
1. Open the `scam-shield` folder and double-click `Start-Scam-Shield.cmd` (or run `py run_local.py` in PowerShell from `scam-shield/`).
2. Use **Case Desk** at `http://127.0.0.1:8765/case-desk.html` or **Message Scanner** at `http://127.0.0.1:8765/scanner.html`.
3. Press **`Ctrl+C`** in the terminal to stop the server.

## Verification Tests
From `scam-shield/`:
```powershell
py -m unittest discover -s tests -p "test_offline_flow.py"
py -m unittest discover -s tests -p "test_console_http.py"
```
