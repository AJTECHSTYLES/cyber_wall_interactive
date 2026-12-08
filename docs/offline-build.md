# Running the offline build
From the repository directory, run py run_local.py on Windows or python3 run_local.py on Linux. Open http://127.0.0.1:8765. Uses Python 3.10 or later and the standard library. Exit with Ctrl+C. A local scan makes no outbound request and does not create a case. PDF export uses the browser print dialog.

Try: “Like videos to earn commission. Pay ₹500 registration fee to helper@upi.” Compare “Never share your OTP” or a link with no context. English rules are the most extensive. Hindi, Malayalam and Manglish rules cover selected phrases only.

## Optional operator tools
Use only with authorised, consented and redacted text. The local operator is responsible for checking source independence. Run from this directory:
    
    py -m review.cases add --file redacted.txt --kind upi --indicator helper@upi --source source-A --consent
    py -m review.decision init --user administrator
    py -m review.decision enroll --user administrator --new-user reviewer2
    py -m review.decision queue --user administrator
    py -m review.decision approve --user administrator --token TOKEN
    py -m review.decision approve --user reviewer2 --token TOKEN
    py -m review.decision appeal --user reviewer2 --token TOKEN
    py -m review.decision metrics --user administrator
    py -m review.cases withdraw REPORT_ID
    py -m storage.retention

The CLI groups exact payment or hash matches across three distinct source references and three different message hashes. Two accounts can record internal approval. An appeal clears votes and holds the link. No external alert is sent. Database file access implies operator trust. Store the SQLite file in a private user directory. Apply an approved expiry policy explicitly with --days N --apply.

## Other entry points
- Docker deployment: follow the foundation README. Open /scanner.html on the web service.
- Research baseline: see docs/labeling-guide.md. Requires scikit-learn and an approved CSV. No trained weights or accuracy claims are included.
- Telegram: bot/poll.py is an optional private-message adapter, requiring python-telegram-bot and an operator token. It has not been connected to Telegram.
- APK inventory: build the worker using docker build -t shield-static sandbox, then run sandbox/inspect.ps1 -Path FILE in PowerShell. Use only the isolated runner. It reads archive metadata and a SHA-256 digest. Docker integration is unverified.
- Verification: recruiter-domain comparison is integrated. verify/evidence.py supports licensed, expiring offline observations; there are no bundled reputation feeds.

## Remaining product work
Live RDAP, certificate-transparency and reputation integrations; registry verification; validated multilingual model; OCR and screenshot redaction; hosted analyst UI and authenticated partner delivery; PostgreSQL campaign clustering; fully localized UI; representative pilot, security testing and privacy review remain pending. The current implementation offers rule-based decision support. A missing flag can reflect limited coverage.

## Checks
Run py -m unittest discover -s tests -p test_offline_flow.py for offline checks. These include 16 base messages with four framing variants each, domain comparison, uncertainty and two-reviewer decisions. They measure implementation behavior, not real-world detection performance.
