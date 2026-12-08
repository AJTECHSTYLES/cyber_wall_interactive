# Run the integrated local edition
Extract the full ZIP. In the scam-shield directory double-click Start-Scam-Shield.cmd on Windows, or run py run_local.py with Python 3.10+. Open http://127.0.0.1:8765. Refresh once if the browser starts before Python. The citizen scanner and SQLite review console need no downloads. Press Ctrl+C in the terminal to stop.

## Use the two-person review workflow
1. From this directory initialize the first administrator using py -m review.decision init --user administrator. Choose a private password. Create another reviewer with py -m review.decision enroll --user administrator --new-user reviewer2. Passwords are prompted locally.
2. Open Analyst review and sign in. Issue an invitation after verifying a source independently. Reuse the same pseudonymous source reference for the same person. Each invitation expires after 24 hours and permits one submission.
3. At Contribute a report, enter the invitation, a redacted message and its exact payment identifier or file hash. Select consent and submit. Keep the receipt. The system records keyed fingerprints, with no raw message in the database. To withdraw, ask the operator to run py -m review.cases withdraw RECEIPT.
4. Three distinct sources and three distinct messages with the same fingerprint create a candidate. Two separate analyst accounts must approve it before the console permits a JSON summary export. An appeal clears approvals and blocks export. Only an administrator may resolve the appeal. Membership changes reset votes. File export is manual.
5. Dashboard counts are local observations. A shared identifier is evidence of a possible connection. It does not establish criminal activity.

## Optional checks
Set SCAM_SHIELD_FEED to a trusted licensed CSV before starting the app. Columns: kind,value,source,observation,licence,expires. Expiry is an ISO timestamp with timezone. Expired records are ignored. Feed content and provenance are the operator's responsibility. No external provider is queried by default.

Screenshot and APK controls require Docker and prebuilt shield-ocr and shield-static images. Build on an authorised machine with docker build -f sandbox/Ocr.Dockerfile -t shield-ocr sandbox and docker build -t shield-static sandbox. Inspection uses no network, a read-only root filesystem, restricted resources and a disposable container. Only editable OCR text is returned. Screenshots are never published. The APK check inventories archive metadata. These containers were not run in this build environment.

For a multilingual model run py -m ml.multilingual reviewed.csv LOCAL_CHECKPOINT NEW_OUTPUT with the project's optional ML packages installed. This uses a local checkpoint, real held-out test rows and produces per-language metrics. No real training corpus or pretrained weights are included. This research path has not been trained or validated. See docs/labeling-guide.md.

## Scope and verification
The integrated launcher is intended for loopback operation with a single trusted operator machine. The hosted FastAPI/Next.js scaffold has a scanner endpoint but does not serve the integrated local analyst workflow. Keep the service bound to loopback. English/Hindi/Malayalam are available for the main scan controls and verdicts; detailed explanations, analyst screens and report packs are in English. English has the broadest rule coverage.

The public pilot still requires representative labelled data, external provider and licensing checks, hosted PostgreSQL casework, authentication and load testing for shared deployments, screenshot redaction for any future retained evidence, retention-policy verification and independent legal/security review. No claims of DPDP compliance or measured real-world detection accuracy are made.

Run python -m unittest discover -s tests -p test_offline_flow.py and python -m unittest discover -s tests -p test_console_http.py. Tests cover report submission, single-use invitation replay, role checks, candidate formation, two-person export, appeal blocks, and a local snapshot lookup. No tests send information externally.
