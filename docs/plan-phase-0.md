# Scam Shield — Phase 0 foundation
## Scope and approval
This plan is the first project file. Implementation begins after approval. The deliverable is a local four-service foundation for a job-offer scanner. The prototype supplies reference behavior for later phases.

## Files and implementation order
1. Initialize the repository. Add AGENTS.md, README.md with Windows PowerShell setup, .gitignore, .dockerignore and .env.example. Keep real credentials out of version control, images and logs.
2. Create intake/, parsing/, verify/, ml/, graph/, risk/, review/, reporting/, api/, bot/ and storage/ with README stubs and Python package markers. Add web/ with its README and a minimal Next.js status screen. Only foundation modules need executable logic.
3. Copy the supplied HTML byte-for-byte to docs/prototype/scam-shield.html. Keep it outside the deployed web assets. Its extract, analyze, groups and incident-pack behavior will inform later tests. Phase 1 will port scanner behavior with privacy-aware test cases.
4. Add compose.yaml, api/Dockerfile, web/Dockerfile, Python and web dependency manifests. Run api, postgres with pgvector, redis and web. Bind public-facing development ports to loopback and keep database and Redis ports internal.
5. Add api/main.py with a liveness endpoint and a readiness endpoint that checks PostgreSQL and Redis with bounded timeouts. Limit request size and rate on application routes. Return generic dependency errors. Show readiness on the web screen.
6. Add alembic.ini, storage/migrations/env.py and an initial revision enabling pgvector. Add docs/data-sources.md recording that Phase 0 imports no datasets or feeds.
7. Add docs/threat-model.md covering bot abuse, data poisoning, prompt injection, sandbox escape, insider access and platform bans. For each, record entry point, impact, current controls, outstanding controls and their delivery phase. Document consent and identifier-only storage boundaries before intake exists.
8. Add tests/ and .github/workflows/ci.yml for Ruff, mypy, pytest, pip-audit and a Trivy scan of both built application images. Group scaffolding, services and verification into small commits.

## Tests and acceptance criteria
- Compare SHA-256 digests of the supplied and copied prototype. Check every requested directory and README exists.
- Start from a clean checkout using the documented environment setup and docker compose up --build. Confirm four running services, successful migration and visible readiness in the browser.
- Apply alembic upgrade head again. Confirm the revision stays at head and pgvector is enabled.
- Test liveness and readiness independently. Interrupt each dependency in turn, check readiness returns 503 while liveness stays 200, then restore it and check recovery. Test oversized and excessive requests.
- Run lint, typing, tests, dependency audit, container scans and a tracked-file secret review. Record commands, results and hosted CI status. A hosted green run requires an authorized remote and workflow execution.
- Report verified results, unresolved gaps and the exact demo command at handoff. Stop for approval before Phase 1.

## Permissions needed
Implementation approval covers local scaffolding and copying the attachment. Before installing dependencies or making network calls, request permission for the specific package downloads, image pulls, vulnerability databases or remote CI operations needed. Publishing a repository is a separate decision.
