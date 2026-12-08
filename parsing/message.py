import re
import unicodedata

PATTERNS = {
    "email": r"(?<![\w.])[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    "upi": r"(?<![\w.])[\w.-]{2,}@[a-z]{2,}(?![\w.])",
    "domain": r"(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|org|net|in|io|co|xyz|top|app|online|site|info)\b",
    "telegram": r"(?:t\.me/|(?<![\w.])@)([a-z][\w]{3,31})",
    "phone": r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)",
    "wallet": r"\b(?:0x[a-f0-9]{40}|bc1[a-z0-9]{25,62})\b",
    "apk": r"\b[\w.-]+\.apk\b",
    "sha256": r"\b[0-9a-f]{64}\b",
}


def clean(text: str) -> str:
    return ' '.join(unicodedata.normalize('NFKC', text).replace('\u200b', '').split())


def identifiers(text: str) -> dict[str, list[str]]:
    result = {}
    for kind, pattern in PATTERNS.items():
        values = re.findall(pattern, text, re.I)
        if kind == "phone":
            values = ["+91" + re.sub(r"\D", "", value)[-10:] for value in values]
        elif kind != "apk":
            values = [value.lower() for value in values]
        if values:
            result[kind] = sorted(set(values))
    return result
