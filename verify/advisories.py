"""Publicly documented cyber-awareness advisory indicators (non-accusatory classifications)."""

PUBLIC_EMAIL_ADVISORIES = {
    "khas@hello.org.in": {
        "status": "CERT-In educational phishing example",
        "risk": "High",
        "reason": "Appears as an illustrative phishing sender in a CERT-In awareness publication (fake bank account-deactivation example).",
        "proof": "Educational phishing indicator—do not label as a proven criminal mailbox, but treat any real message using this address as a phishing risk.",
    },
    "alert@rbi.org": {
        "status": "RBI-confirmed impersonation warning (2012)",
        "risk": "High",
        "reason": "RBI publicly warned that it did not send emails from this address and does not use the @rbi.org domain.",
        "proof": "Official RBI impersonation indicator. Verify any RBI communication only via rbi.org.in, and remember visible 'From' headers can be spoofed.",
    },
    "ncov2019@gov.in": {
        "status": "CERT-In anticipated spoofed sender example (2020)",
        "risk": "High",
        "reason": "CERT-In warned attackers could spoof or create this address in COVID-related phishing campaigns.",
        "proof": "Anticipated spoof indicator—visible 'From' headers can be forged; verify official advisories directly on cert-in.org.in or gov.in portals.",
    },
}


def lookup_email_advisory(email: str) -> dict | None:
    return PUBLIC_EMAIL_ADVISORIES.get(email.strip().lower())
