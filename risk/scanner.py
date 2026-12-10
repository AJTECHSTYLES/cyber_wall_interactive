import re

from ml.classifier import predict_scam
from parsing.message import clean, identifiers
from risk.patterns import COMPILED_RULES, RULE_META
from verify.links import inspect_links
from verify.recruiter import compare
from verify.registries import suggest_registries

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
            "You entered a link, email, or payment ID without the full message. "
            "Check the Link & Domain details below, and paste the full message they sent you for a complete scam check."
            if has_ids
            else "No known scam phrases found. If something still feels off, never pay upfront fees or share OTPs/PINs."
        )
        measures = [
            "Paste the full message (not just the email or link) if you received an offer, alert, or payment request.",
            "Verify the sender using an official phone number or website you look up yourself on Google.",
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
    proof_details = []
    for label, pattern, check in COMPILED_RULES:
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 35):match.start()]
            if NEGATION_PREFIX.search(prefix):
                continue
            snippet = match.group(0).strip()
            flags.append(label)
            checks.append(check)
            why = RULE_META[label].get("proof_why") or check
            proof_details.append({
                "scam_type": label,
                "matched_text": snippet[:140],
                "proof": f"Matched '{snippet[:100]}' — {why}",
            })
            break
    ids = identifiers(text)
    link_analysis = inspect_links(ids)
    authority_checks = suggest_registries(text, flags, ids, link_analysis)
    ai = predict_scam(text)
    # Respect negation advice (e.g. "Never share your OTP") and short 1-token lookups
    is_negated_advice = bool(
        not flags and re.search(r"\b(?:never|do not|don't|must not|avoid|beware of)\b", text, re.I)
    )
    if is_negated_advice:
        ai = {"probability": min(ai["probability"], 0.15), "label": "safe", "top_signals": []}
    elif not flags and len(text.split()) >= 5 and ai["probability"] >= 0.72:
        flags.append("AI scam pattern")
        sig = ", ".join(ai["top_signals"][:4]) or "high-risk wording"
        checks.append("Verify the sender independently before paying, clicking links, or sharing details.")
        proof_details.append({
            "scam_type": "AI scam pattern",
            "matched_text": sig,
            "proof": f"Built-in AI classifier scored {int(ai['probability'] * 100)}% scam likelihood based on signals: {sig}.",
        })
    email = re.search(r"Recruiter email:\s*([^\s]+)", message, re.I)
    website = re.search(r"Company website:\s*([^\s]+)", message, re.I)
    if email and website:
        checks.append(compare(email[1], website[1]))
    for item in link_analysis:
        if item["risk"] in ("High", "Verify") and item["proof"] not in checks:
            checks.append(item["proof"])
    verdict = "Warning signs found" if flags else "No known flags found"
    if not flags and (len(text.split()) < 6 or ids):
        verdict = "Unsure"
    potential, measures, suggested_category = _assess_potential(
        [f for f in flags if f in RULE_META], ids, text
    )
    if "AI scam pattern" in flags and potential["score"] < 55:
        ai_score = max(45, int(ai["probability"] * 70))
        potential["score"] = max(potential["score"], ai_score)
        potential["level"] = "High" if potential["score"] >= 52 else "Moderate"
        potential["summary"] = (
            f"{potential['level']} scam potential ({potential['score']}/100): "
            f"flagged by built-in AI classifier ({int(ai['probability'] * 100)}% likelihood)."
        )
    if any(item["risk"] == "High" for item in link_analysis) and potential["score"] < 55:
        potential["score"] = min(98, potential["score"] + 25)
        if potential["score"] >= 52:
            potential["level"] = "High"
        if "Suspicious or off-platform link" not in potential["impacts"]:
            potential["impacts"].append("Suspicious or off-platform link")
    for item in link_analysis:
        if item["risk"] in ("High", "Verify") and item["proof"] not in measures:
            measures.append(item["proof"])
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

    top_flag = max((f for f in flags if f in RULE_META), key=lambda f: RULE_META[f]["weight"], default=None)
    # keep existing return fields plus ai_assessment
    return {
        "verdict": verdict,
        "confidence": "Moderate" if flags else "Limited",
        "flags": flags,
        "proof_details": proof_details,
        "identifiers": ids,
        "link_analysis": link_analysis,
        "authority_checks": authority_checks,
        "ai_assessment": ai,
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
