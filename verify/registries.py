"""Official government & regulatory registry lookup links for independent verification."""

import re


def suggest_registries(
    text: str,
    flags: list[str],
    ids: dict[str, list[str]],
    link_analysis: list[dict],
) -> list[dict]:
    """Return relevant official authority portals to verify entities, jobs, or suspects."""
    lower = text.lower()
    checks: list[dict] = []
    seen: set[str] = set()

    def add(authority: str, purpose: str, url: str) -> None:
        if authority not in seen:
            seen.add(authority)
            checks.append({"authority": authority, "purpose": purpose, "url": url})

    is_job = (
        any(f in flags for f in ("Advance fee", "Task commission", "Telegram or off-platform job lure"))
        or any("job platform" in item.get("status", "").lower() for item in link_analysis)
        or any(w in lower for w in ("company", "pvt ltd", "llp", "recruiter", "hr ", "hiring", "job", "intern"))
    )
    if is_job:
        add(
            "MCA Master Data (Ministry of Corporate Affairs)",
            "Verify whether the hiring company or LLP is legally registered in India.",
            "https://www.mca.gov.in/content/mca/global/en/mca/master-data/MDS.html",
        )

    is_invest = "Investment promise" in flags or any(
        w in lower for w in ("sebi", "trading", "stock", "forex", "crypto", "broker", "ipo", "demat", "investment")
    )
    if is_invest:
        add(
            "SEBI Investor Support & Registered Intermediaries",
            "Check if the investment advisor, broker, or trading app is registered with SEBI.",
            "https://investor.sebi.gov.in/",
        )

    is_bank_loan = any(f in flags for f in ("Fake loan or credit card offer", "Credential request")) or any(
        w in lower for w in ("loan", "nbfc", "rbi", "bank", "credit card", "kyc")
    )
    if is_bank_loan:
        add(
            "RBI Sachet / Regulated Entities",
            "Verify whether a lender, NBFC, or deposit-taking entity is authorized by the RBI.",
            "https://sachet.rbi.org.in/",
        )

    if re.search(r"\bgst\b|\bgstin\b|\b[0-9]{2}[a-z]{5}[0-9]{4}[a-z][1-9a-z]z[0-9a-z]\b", lower):
        add(
            "GST Taxpayer Search",
            "Verify a claimed GST number or business tax registration.",
            "https://services.gst.gov.in/services/searchtp",
        )

    if ids.get("phone") or "Impersonation threat" in flags:
        add(
            "Sanchar Saathi — Chakshu",
            "Report suspected fraud calls, SMS, or WhatsApp impersonation to DoT.",
            "https://sancharsaathi.gov.in/sfc/",
        )

    if flags or ids:
        add(
            "I4C National Cybercrime Portal (Suspect Search)",
            "Check reported suspect phone numbers, UPI IDs, websites, or file a complaint (Helpline: 1930).",
            "https://cybercrime.gov.in/Webform/cyber_suspect.aspx",
        )
        add(
            "CERT-In Incident Reporting",
            "Report phishing emails, malicious attachments, or cybersecurity incidents to CERT-In.",
            "https://www.cert-in.org.in/",
        )

    return checks
