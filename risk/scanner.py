import re

from parsing.message import clean, identifiers
from risk.patterns import COMPILED_RULES, RULE_META
from verify.recruiter import compare

NEGATION_PREFIX = re.compile(
    r"(?:never|do not|don't|must not|avoid|beware of|scam alert:?)\s+(?:ever\s+)?$",
    re.I,
)

MONEY_SIGNAL = re.compile(
    r"(?:₹|\brs\.?\b|\binr\b|\busd\b|\$|\bupi\b|\butr\b|\bbank\b|\baccount\b|"
    r"\bpaid\b|\bpay\b|\btransfer(?:red)?\b|\bdeposit(?:ed)?\b|\bdebited\b|\blost\b|"
    r"\bmoney\b|\bamount\b|\bfee\b|\brefund\b|\bcash\b|\bwallet\b|\bcard\b)",
    re.I,
)


def _assess_potential(flags: list[str], ids: dict, text: str) -> tuple[dict, list[str], str]:
    """Compute scam risk potential, prioritized protective measures, and case category."""
    if not flags:
        has_ids = bool(ids)
        score = 35 if has_ids else (20 if len(text.split()) < 6 else 10)
        level = "Moderate" if has_ids else "Low"
        summary = (
            "Contains payment or contact identifiers without a known scam phrase—verify the sender before acting."
            if has_ids
            else "No known scam pattern matched, though new or unusually phrased scams can still exist."
        )
        measures = [
            "Verify the sender using an official phone number or website you look up yourself.",
            "Never share OTPs, PINs, or send money to unverified accounts under time pressure.",
        ]
        if has_ids:
            measures.append("Cross-check any UPI ID, link, or phone number before making a payment or clicking.")
        return {
            "level": level,
            "score": score,
            "summary": summary,
            "impacts": ["Unverified contact or payment destination"] if has_ids else [],
        }, measures, "Other incident"

    base = max(RULE_META[f]["weight"] for f in flags)
    combo_bonus = min(30, (len(flags) - 1) * 14)
    id_bonus = min(18, sum(len(v) for v in ids.values()) * 6)
    score = min(98, base + combo_bonus + id_bonus)

    if score >= 75:
        level = "Critical"
    elif score >= 52:
        level = "High"
    else:
        level = "Moderate"

    impacts: list[str] = []
    measures: list[str] = []
    for flag in flags:
        meta = RULE_META[flag]
        for item in meta["impacts"]:
            if item not in impacts:
                impacts.append(item)
        for step in meta["measures"]:
            if step not in measures:
                measures.append(step)

    top_flag = max(flags, key=lambda f: RULE_META[f]["weight"])
    category = RULE_META[top_flag]["category"]
    summary = (
        f"{level} scam potential ({score}/100): matches {', '.join(flags)}. "
        f"Primary risk: {', '.join(impacts[:2]).lower()}."
    )
    return {
        "level": level,
        "score": score,
        "summary": summary,
        "impacts": impacts[:5],
    }, measures[:6], category


def scan(message: str) -> dict:
    text = clean(message)
    flags = []
    checks = []
    for label, pattern, check in COMPILED_RULES:
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 35):match.start()]
            if NEGATION_PREFIX.search(prefix):
                continue
            flags.append(label)
            checks.append(check)
            break
    ids = identifiers(text)
    email = re.search(r"Recruiter email:\s*([^\s]+)", message, re.I)
    website = re.search(r"Company website:\s*([^\s]+)", message, re.I)
    if email and website:
        checks.append(compare(email[1], website[1]))
    verdict = "Warning signs found" if flags else "No known flags found"
    if not flags and (len(text.split()) < 6 or ids):
        verdict = "Unsure"
    potential, measures, suggested_category = _assess_potential(flags, ids, text)
    financial_risk = bool(MONEY_SIGNAL.search(text)) and bool(
        flags or ids or any(w in text.lower() for w in ("paid", "debited", "lost", "transferred", "utr", "upi"))
    )
    report_recommended = bool(
        potential["level"] in ("High", "Critical")
        or (flags and financial_risk)
        or len(flags) >= 2
    )
    if financial_risk and any(
        f in flags for f in ("Credential request", "Shopping or QR payment trick", "Unknown app or remote access")
    ):
        recommended_recipient = "Bank fraud team"
    elif report_recommended:
        recommended_recipient = "Cybercrime police"
    else:
        recommended_recipient = "Platform support"

    if report_recommended and financial_risk:
        escalation_reason = (
            "Serious financial / money risk detected. Take immediate protective measures "
            "and start a Case Taking Session to report to your bank or cybercrime police (1930)."
        )
    elif report_recommended:
        escalation_reason = (
            f"{potential['level']} risk scam detected. Open a Case Taking Session to preserve "
            "evidence and prepare an official report."
        )
    else:
        escalation_reason = ""

    return {
        "verdict": verdict,
        "confidence": "Moderate" if flags else "Limited",
        "flags": flags,
        "identifiers": ids,
        "next_checks": checks
        or ["Check the sender through an official channel you find independently."],
        "potential": potential,
        "measures": measures,
        "suggested_category": suggested_category,
        "financial_risk": financial_risk,
        "report_recommended": report_recommended,
        "recommended_recipient": recommended_recipient,
        "escalation_reason": escalation_reason,
    }
