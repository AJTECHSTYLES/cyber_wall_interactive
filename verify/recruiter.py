from urllib.parse import urlsplit


def compare(email: str, website: str) -> str:
    """Compare submitted strings offline. Matching is not employer verification."""
    mail = email.strip().lower().rpartition("@")[2]
    try:
        site = urlsplit(website if "://" in website else "//" + website).hostname or ""
    except ValueError:
        site = ""
    site = site.lower().removeprefix("www.").rstrip(".")
    if not site or "." not in site or not mail or "@" not in email:
        return "Insufficient details for a domain comparison."
    if mail == site or mail.endswith("." + site):
        return "The supplied domains match. Confirm the vacancy on the independently located company website."
    return "The supplied domains differ. Confirm the recruiter through the company's independently located website."
