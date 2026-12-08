# Foundation threat model
The web server calls a fixed internal API origin. The API probes only PostgreSQL and Redis. Compose exposes web and API on loopback. The supplied HTML is an offline development reference outside both application images.

| Threat and entry point | Impact | Foundation control | Gate before enabling feature |
|---|---|---|---|
| Automated submissions via bot | Exhaust resources | Bot is a package stub. API probes reject bodies and share a bounded rolling budget. | Per-user quotas and backpressure before bot intake. |
| Fabricated reports or labels | False accusations | No report ingestion or outbound alerts. | Record provenance and independent sources, exclude synthetic test rows, require two reviewers. |
| Instructions embedded in messages or OCR | Manipulated explanations | No model calls or OCR. | Treat extracted text as data, redact secrets and test hostile input. |
| Malicious uploaded app or archive | Escape or resource exhaustion | No upload routes or execution. | Disposable offline analysis, size and resource limits, isolation review. |
| Insider access to evidence | Disclosure or unauthorized alerts | Local services, no victim records, API access logging off. | Separate database roles, least privilege, append-only analyst audit and two-person approval. |
| Platform abuse or bans | Loss of messaging or feed access | No scraping or external messaging. | Validate terms and quotas, opt in to intake, preserve web access. |

The development PostgreSQL bootstrap account can install extensions. Split migration and runtime credentials before hosting. The probe budget is single-process and shared across callers. Keep this foundation local. Store only consented normalized identifiers and evidence hashes in future campaign records. Define deletion, retention, screenshot redaction and a privacy review before taking real submissions.
