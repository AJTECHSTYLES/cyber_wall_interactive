"""Deterministic + optional live link, domain, and off-platform redirect verification."""

import html
import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from verify.advisories import lookup_email_advisory

RESERVED_TEST_DOMAINS = {"example.org", "example.com", "example.net", "localhost"}

KNOWN_JOB_PLATFORMS = {
    "indeed.com", "linkedin.com", "naukri.com", "glassdoor.com",
    "foundit.in", "internshala.com", "wellfound.com", "monsterindia.com",
    "shine.com", "apna.co", "workindia.in",
}

OFFICIAL_GOV_SUFFIXES = (".gov.in", ".nic.in", ".gov", ".ac.in", ".edu")

MESSAGING_REDIRECT_DOMAINS = {
    "t.me", "telegram.me", "telegram.dog", "wa.me", "chat.whatsapp.com",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "shorturl.at",
    "is.gd", "tiny.cc", "ow.ly", "t.co", "goo.gl", "rebrand.ly",
}

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com",
    "live.com", "rediffmail.com", "icloud.com", "proton.me", "protonmail.com",
    "aol.com", "zoho.com",
}

DISPOSABLE_EMAIL_DOMAINS = {
    "mailinator.com", "tempmail.com", "guerrillamail.com", "10minutemail.com",
    "yopmail.com", "trashmail.com", "sharklasers.com",
}

HIGH_RISK_TLDS = (
    ".xyz", ".top", ".buzz", ".vip", ".icu", ".click", ".loan",
    ".win", ".cfd", ".sbs", ".tk", ".ml", ".ga", ".cf",
)

BRAND_KEYWORDS = (
    "indeed", "linkedin", "naukri", "sbi", "hdfc", "icici", "axis",
    "paytm", "phonepe", "gpay", "amazon", "flipkart", "fedex", "dhl",
    "bluedart", "epfo", "aadhaar", "uidai", "trai", "rbi", "customs",
)


def _base_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-1] == "in" and parts[-2] in ("co", "gov", "nic", "ac", "org"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _live_rdap_age(base: str) -> tuple[str | None, int | None]:
    """Return (registration_iso_date, age_days) via rdap.org, or (None, None) on timeout/error."""
    if os.environ.get("SCAM_SHIELD_LIVE_LINKS", "1") != "1":
        return None, None
    if base in RESERVED_TEST_DOMAINS or base.endswith(".example") or "." not in base:
        return None, None
    try:
        req = Request(f"https://rdap.org/domain/{base}", headers={"Accept": "application/rdap+json", "User-Agent": "ScamShield/1.0"})
        with urlopen(req, timeout=1.8) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                raw_dt = ev["eventDate"].replace("Z", "+00:00")
                dt = datetime.fromisoformat(raw_dt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days = max(0, (datetime.now(timezone.utc) - dt).days)
                return dt.date().isoformat(), days
    except (OSError, ValueError, URLError):
        pass
    return None, None


def _expand_shortener(url: str) -> str | None:
    """Resolve a shortened URL via HEAD without downloading page content."""
    if os.environ.get("SCAM_SHIELD_LIVE_LINKS", "1") != "1" or "://" not in url:
        return None
    try:
        req = Request(url, method="HEAD", headers={"User-Agent": "ScamShield/1.0"})
        with urlopen(req, timeout=1.8) as resp:
            final_url = resp.geturl()
            if final_url and final_url != url:
                return final_url
    except (OSError, ValueError, URLError):
        pass
    return None


def _live_dns_tls(host: str) -> tuple[bool, str | None]:
    """Verify DNS resolution and HTTPS TLS certificate metadata without fetching page content."""
    if os.environ.get("SCAM_SHIELD_LIVE_LINKS", "1") != "1":
        return True, None
    base = _base_domain(host)
    if base in RESERVED_TEST_DOMAINS or base.endswith(".example") or "." not in host:
        return True, None
    try:
        socket.setdefaulttimeout(1.8)
        socket.getaddrinfo(host, 443)
    except OSError:
        return False, f"DNS check: domain {host} does not resolve or is unreachable."

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=1.8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
        issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
        subject_parts = dict(x[0] for x in cert.get("subject", ()) if x)
        issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
        org = subject_parts.get("organizationName")
        exp = cert.get("notAfter")
        msg = f"TLS certificate valid (Issuer: {issuer}"
        if org:
            msg += f", Org: {org}"
        if exp:
            msg += f", Expires: {exp}"
        return True, msg + ")."
    except ssl.SSLCertVerificationError as err:
        return True, f"TLS certificate warning: {err.verify_message}."
    except OSError:
        return True, "No valid HTTPS/TLS service responded on port 443."


PARKED_CUES = (
    "domain is for sale", "buy this domain", "sedo", "hugedomains",
    "godaddy", "domain parking", "parked free", "under construction",
    "account suspended", "this site can't be reached", "default web site page",
)


def _live_site_preview(host: str) -> dict | None:
    """Safely fetch the homepage title/status (max 32 KB, no JS) to identify what site is hosted."""
    if os.environ.get("SCAM_SHIELD_LIVE_LINKS", "1") != "1":
        return None
    base = _base_domain(host)
    if base in RESERVED_TEST_DOMAINS or base.endswith(".example") or "." not in host:
        return None
    try:
        req = Request(
            f"https://{host}",
            headers={"User-Agent": "Mozilla/5.0 ScamShield/1.0", "Accept": "text/html"},
        )
        with urlopen(req, timeout=2.5) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read(32768).decode("utf-8", errors="ignore")
        title_m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
        title = html.unescape(" ".join(title_m.group(1).split()))[:120] if title_m else ""
        lower = raw.lower()
        parked = any(cue in lower for cue in PARKED_CUES)
        return {"status": status, "title": title, "parked": parked, "final_url": resp.geturl()}
    except (OSError, ValueError, URLError):
        return None


def inspect_links(ids: dict[str, list[str]]) -> list[dict]:
    """Analyze every extracted URL, domain, Telegram handle, and WhatsApp link."""
    findings: list[dict] = []
    seen: set[str] = set()

    targets = list(ids.get("url", []))
    for dom in ids.get("domain", []):
        if not any(dom in u.lower() for u in targets):
            targets.append(dom)

    for raw in targets:
        key = raw.lower()
        if key in seen:
            continue
        seen.add(key)

        has_scheme = "://" in raw
        try:
            parsed = urlsplit(raw if has_scheme else "//" + raw)
            host = (parsed.hostname or "").lower().removeprefix("www.").rstrip(".")
        except ValueError:
            continue
        if not host:
            continue
        base = _base_domain(host)
        reasons: list[str] = []
        risk = "Low"
        status = "Unverified external link"
        proof = (
            "Search the domain independently and check its official company website/registration "
            "before entering details or paying."
        )

        if "@" in parsed.netloc:
            risk = "High"
            status = "Deceptive URL (@ credential masking)"
            reasons.append("Contains '@' in the host section to disguise the real destination.")
            proof = "Do not open this link—attackers use '@' to make a malicious site look like a trusted brand."
        elif re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            risk = "High"
            status = "Raw IP address URL"
            reasons.append("Points directly to an IP address instead of a registered company domain.")
            proof = "Legitimate employers, banks, and couriers do not send raw IP links for verification or payments."
        elif "xn--" in host:
            risk = "High"
            status = "Punycode / lookalike domain"
            reasons.append("Uses internationalized punycode ('xn--') which can mimic legitimate brand letters.")
            proof = "Verify the exact spelling by typing the official website address yourself."
        elif host in MESSAGING_REDIRECT_DOMAINS or base in MESSAGING_REDIRECT_DOMAINS:
            risk = "High"
            status = "Off-platform messaging redirect"
            reasons.append("Redirects into Telegram or WhatsApp where scammers operate anonymously.")
            proof = (
                "Real employers and banks do not conduct official hiring, task payouts, or KYC "
                "exclusively through anonymous Telegram/WhatsApp invite links."
            )
        elif host in SHORTENER_DOMAINS or base in SHORTENER_DOMAINS:
            risk = "High"
            status = "URL shortener (hidden destination)"
            expanded = _expand_shortener(raw) if has_scheme else None
            if expanded:
                reasons.append(f"Masks the real destination: redirects to {expanded}.")
                proof = f"Shortened link resolves to {expanded} — verify that destination domain independently before trusting."
            else:
                reasons.append("Masks the true destination URL behind a link shortener.")
                proof = "Do not click shortened links in unsolicited job, delivery, or bank messages."
        elif host in KNOWN_JOB_PLATFORMS or base in KNOWN_JOB_PLATFORMS:
            risk = "Verify"
            status = "Known job platform (verify employer)"
            reasons.append(f"Hosted on recognized job portal ({base}), which still requires checking the employer.")
            proof = (
                "The portal domain itself is legitimate, but scammers post fake WFH/lead-generation listings "
                "there and move victims to Telegram/WhatsApp. Never pay registration/kit fees or share OTPs; "
                "verify the company on its own official website."
            )
        elif any(host.endswith(suf) for suf in OFFICIAL_GOV_SUFFIXES):
            risk = "Low"
            status = "Official government/academic domain pattern"
            reasons.append(f"Uses restricted suffix ({host.split('.')[-1]}).")
            proof = "Verify the exact department URL directly from an official government directory."
        elif any(host.endswith(tld) for tld in HIGH_RISK_TLDS):
            risk = "High"
            status = "High-risk domain extension"
            reasons.append(f"Uses a low-cost TLD commonly abused in phishing ({'.' + host.split('.')[-1]}).")
            proof = "Do not log in or make payments on unfamiliar domains with high-risk extensions."
        elif any(brand in host for brand in BRAND_KEYWORDS) and base not in KNOWN_JOB_PLATFORMS:
            risk = "High"
            status = "Possible brand lookalike domain"
            reasons.append("Contains a well-known brand name inside an unofficial domain.")
            proof = "Type the official company URL manually instead of using this link."

        if has_scheme and parsed.scheme == "http":
            reasons.append("Uses unencrypted HTTP instead of HTTPS.")
            if risk == "Low":
                risk = "Moderate"
                status = "Unencrypted HTTP link"

        if base not in KNOWN_JOB_PLATFORMS and base not in MESSAGING_REDIRECT_DOMAINS and base not in SHORTENER_DOMAINS:
            dns_ok, tls_note = _live_dns_tls(host)
            if not dns_ok:
                risk = "High"
                status = "Website does not exist / unreachable"
                reasons.append(f"'{host}' could not be found on the internet.")
                proof = "A real company or bank website is active online. Do not trust links or emails from a domain that does not exist."
            elif tls_note:
                if "warning" in tls_note.lower() or "no valid https" in tls_note.lower():
                    risk = "High"
                    status = "No valid security certificate (HTTPS)"
                    reasons.append("This site does not have a valid security certificate.")
                    proof = "Legitimate banks, job portals, and companies use valid HTTPS security. Avoid entering any details here."
                else:
                    reasons.append("Website is active with a valid HTTPS security certificate.")

            reg_date, age_days = _live_rdap_age(base)
            if reg_date is not None and age_days is not None:
                if age_days < 90:
                    risk = "High"
                    status = f"Brand-new website ({age_days} days old)"
                    reasons.append(f"'{base}' was created very recently on {reg_date} ({age_days} days ago).")
                    proof = "Scammers often create brand-new websites that disappear after a few weeks. Be very careful."
                else:
                    reasons.append(f"Website registered since {reg_date} ({age_days} days old).")

            if dns_ok:
                preview = _live_site_preview(host)
                if preview and preview.get("parked"):
                    risk = "High"
                    status = "Parked / for-sale website"
                    reasons.append(f"Checked https://{host} — shows a parked or for-sale page.")
                    proof = "Legitimate businesses do not host official offers on parked or for-sale domains."
                elif preview and preview.get("title"):
                    reasons.append(f"Website title: \"{preview['title']}\".")
                    if risk == "Low":
                        status = "Active website found (check if it matches)"
                        proof = f"We checked {host} and its website title is \"{preview['title']}\". Confirm this matches who contacted you."

        findings.append({
            "target": raw,
            "host": host,
            "status": status,
            "risk": risk,
            "reasons": reasons or ["External domain with no local reputation record."],
            "proof": proof,
        })

    for email in ids.get("email", []):
        advisory = lookup_email_advisory(email)
        if advisory:
            findings.append({
                "target": email,
                "host": email.rpartition("@")[2].lower(),
                "status": advisory["status"],
                "risk": advisory["risk"],
                "reasons": [advisory["reason"]],
                "proof": advisory["proof"],
            })
            continue
        dom = email.rpartition("@")[2].lower()
        if not dom:
            continue
        if dom in DISPOSABLE_EMAIL_DOMAINS:
            findings.append({
                "target": email,
                "host": dom,
                "status": "Temporary / disposable email",
                "risk": "High",
                "reasons": [f"'{dom}' is a temporary throwaway email service."],
                "proof": "Real companies and recruiters never use disposable throwaway email addresses.",
            })
        elif dom in FREE_EMAIL_DOMAINS:
            findings.append({
                "target": email,
                "host": dom,
                "status": "Free personal email (not a company domain)",
                "risk": "Verify",
                "reasons": [f"Uses a free personal email provider ({dom}) rather than an official company domain."],
                "proof": "Anyone can create a free Gmail/Yahoo/Outlook account. If they claim to be a bank, government office, or big company, do not trust it without independent verification.",
            })
        else:
            dns_ok, _ = _live_dns_tls(dom)
            reg_date, age_days = _live_rdap_age(dom)
            if not dns_ok:
                findings.append({
                    "target": email,
                    "host": dom,
                    "status": "Fake or inactive email domain",
                    "risk": "High",
                    "reasons": [f"The domain '{dom}' does not have an active website or does not exist."],
                    "proof": "If a company's email domain doesn't work on the web, be very cautious—verify the company name independently before replying or paying.",
                })
            elif age_days is not None and age_days < 90:
                findings.append({
                    "target": email,
                    "host": dom,
                    "status": f"Brand-new email domain ({age_days} days old)",
                    "risk": "High",
                    "reasons": [f"The domain '{dom}' was registered only {age_days} days ago ({reg_date})."],
                    "proof": "Scammers frequently register brand-new lookalike domains to impersonate real companies.",
                })
            else:
                preview = _live_site_preview(dom)
                if preview and preview.get("parked"):
                    findings.append({
                        "target": email,
                        "host": dom,
                        "status": "Parked / for-sale domain (not a real business)",
                        "risk": "High",
                        "reasons": [f"Checked https://{dom} — it shows a parked/for-sale page ({preview.get('title') or 'no active business site'})."],
                        "proof": "Scammers often use parked or inactive domains so the email looks official. Do not trust offers from this address.",
                    })
                elif preview and preview.get("title"):
                    note = f"Checked https://{dom} — Website title: \"{preview['title']}\"" + (f" (registered {reg_date})." if reg_date else ".")
                    findings.append({
                        "target": email,
                        "host": dom,
                        "status": "Active website found (check if it matches)",
                        "risk": "Verify",
                        "reasons": [note],
                        "proof": f"We checked {dom} and its website title is \"{preview['title']}\". Does that match the company that contacted you? If not, it may be unrelated or spoofed.",
                    })
                else:
                    note = f"Domain '{dom}' resolves on DNS, but no active homepage responded at https://{dom}" + (f" (registered {reg_date})." if reg_date else ".")
                    findings.append({
                        "target": email,
                        "host": dom,
                        "status": "No active business website at domain",
                        "risk": "High",
                        "reasons": [note],
                        "proof": f"A real company almost always has a working website at its email domain ({dom}). Be very careful if nothing loads there.",
                    })

    for handle in ids.get("telegram", []):
        findings.append({
            "target": f"@{handle}",
            "host": "t.me",
            "status": "Telegram handle / channel",
            "risk": "High",
            "reasons": ["Unverified Telegram contact—commonly used in off-platform job and crypto task scams."],
            "proof": "Do not pay deposits, complete prepaid tasks, or share ID/OTP with Telegram HR or mentor handles.",
        })

    for wa in ids.get("whatsapp", []):
        findings.append({
            "target": wa,
            "host": "whatsapp",
            "status": "WhatsApp invite / direct chat",
            "risk": "Moderate",
            "reasons": ["Direct WhatsApp chat or group invite link."],
            "proof": "Verify the sender's official company email and domain before paying or sharing documents.",
        })

    return findings
