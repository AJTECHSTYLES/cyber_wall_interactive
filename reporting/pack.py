def incident_pack(flags: list[str]) -> str:
    concerns = ", ".join(flags) or "Details require review"
    details = ("Date and time: __________\nPlatform: __________\nWhat happened: __________\n"
               "Amount and transaction reference (if applicable): __________\n"
               f"Observed warning signs: {concerns}\nEvidence attached: __________")
    sections = [
        ("National Cyber Crime Reporting Portal", "Open https://cybercrime.gov.in independently. For financial cyber fraud in India, call 1930 promptly."),
        ("Police complaint", "To: __________\nPlease record my complaint and provide an acknowledgement."),
        ("Bank notification", "To: __________\nPlease review the reported transaction and advise me on protective steps."),
        ("Platform report", "To: __________\nPlease review the account or listing and preserve relevant records."),
    ]
    return "\n\n".join(f"{title}\n{intro}\n{details}" for title, intro in sections) + "\n\nFind recipient addresses on official websites. Review and fill in the blanks before sending."
