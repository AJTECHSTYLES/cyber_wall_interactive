"""Compiled scam-detection pattern rules built from combinatorial phrase banks."""

import re


def _alt(terms: tuple[str, ...]) -> str:
    return "(?:" + "|".join(terms) + ")"


def _words(terms: tuple[str, ...]) -> str:
    return r"\b(?:" + "|".join(terms) + r")\b"


# Reusable phrase banks (combining these yields >100,000 distinct scam phrasings)
_PAY_VERBS = _words((
    "pay", "paid", "paying", "deposit", "deposited", "send", "sent",
    "remit", "remitted", "transfer", "transferred", "credit", "credited",
    "wire", "wired", "advance", "clear", "cleared", "settle", "settled",
    "submit", "submitted", "contribute", "fund", "gpay", "phonepe", "paytm", "upi",
))

_FEE_TYPES = _alt((
    "registration", "training", "visa", "offer letter", "joining",
    "interview", "document", "verification", "agreement", "background check",
    "kit", "laptop", "id card", "onboarding", "processing", "withdrawal",
    "tax", "gst", "tds", "clearance", "unlock", "activation", "file",
    "sanction", "loan", "insurance", "stamp duty", "security", "caution",
    "membership", "platform", "service", "account opening", "noc",
))

_MONEY_NOUNS = _alt((
    "fee", "fees", "charge", "charges", "amount", "money", "deposit",
    "cost", "payment", "balance", "₹", r"rs\.?\b", r"inr\b", r"usd\b", r"\$",
))

_TASK_VERBS = _words((
    "like", "rate", "review", "subscribe", "follow", "comment", "watch",
    "click", "promote", "boost", "complete", "finish", "share", "view",
))

_TASK_TARGETS = _alt((
    "videos?", "reels?", "posts?", "youtube", "instagram", "telegram",
    "whatsapp", "amazon", "flipkart", "google maps?", "hotels?",
    "restaurants?", "products?", "apps?", "tasks?", "orders?", "missions?",
    "pages?", "channels?", "links?", "ads?",
))

_TASK_REWARDS = _alt((
    "earn", "income", "salary", "commission", "bonus", "reward",
    "cashback", "profit", "daily pay", "weekly pay", "per task",
    "per day", "per hour", "per like", "work from home", r"wfh\b", "part.?time",
))

_GUARANTEE_MODS = _alt((
    "guaranteed", "assured", "fixed", "100%", "risk.?free", "instant",
    "daily", "weekly", "monthly", "high", "huge", "massive", "double",
    "triple", "10x", "2x", "sure.?shot", "no.?loss",
))

_INVEST_NOUNS = _alt((
    "returns?", "profits?", "roi", "payouts?", "income", "dividends?",
    "yields?", "earnings?", "money", "crypto", "bitcoin", r"btc\b",
    r"usdt\b", "forex", "stocks?", "trading", "mining", "wealth",
))

_CRED_VERBS = _words((
    "share", "shared", "send", "sent", "tell", "told", "give", "gave",
    "provide", "provided", "enter", "entered", "confirm", "confirmed",
    "verify", "verified", "update", "updated", "submit", "submitted",
    "forward", "read", "disclose", "disclosed", "type", "typed",
    "reveal", "revealed", "pass", "dictate", "dictated",
))

_CRED_ITEMS = _alt((
    r"otp\b", "one.?time password", "upi pin", "atm pin", r"mpin\b",
    r"tpin\b", r"cvv\b", "password", "passcode", "login", "bank details",
    "card number", "aadhaar", "aadhar", "pan card", "kyc", "netbanking",
    "secret code", "security code", "verification code", "pin number",
))

_ACCOUNT_NOUNS = _alt((
    "kyc", "pan", "aadhaar", "aadhar", "bank", "account", "sim", "card",
    "wallet", "upi", "netbanking", "electricity", "power", "gas", "fastag",
    "demat", "credit card", "debit card",
))

_THREAT_STATES = _alt((
    "expir(?:e|ed|ing)", "block(?:ed|ing)?", "suspend(?:ed|ing)?",
    "deactivat(?:e|ed|ing)", "terminat(?:e|ed|ing)", "freez(?:e|ing)",
    "frozen", "disconnect(?:ed|ing)?", "locked", "compromised", "restricted",
    "blacklisted", "hold", "on hold",
))

_AUTH_ENTITIES = _alt((
    "digital arrest", "virtual arrest", "cyber crime", "cyber cell",
    r"\bcbi\b", r"\bed\b", r"\bncb\b", r"\brbi\b", r"\btrai\b",
    "income tax", "customs", "police", "court", "warrant", "summons?",
    "legal action", r"\bfir\b", "money laundering", "narcotics", "drugs",
    "illegal parcel", "enforcement directorate", "crime branch",
))

_AUTH_ACTIONS = _alt((
    "arrest", "suspend", "block", "freeze", "seize", "prosecut(?:e|ion)",
    "bail", "penalty", "fine", "settle", "compromise", "verify", "skype",
    "video call", "stay on call", "do not disconnect", "pay immediately",
    "transfer", "clear your name", "clearance",
))

_DELIVERY_NOUNS = _alt((
    "parcel", "package", "courier", "shipment", "consignment", "delivery",
    "speed post", "india post", "dhl", "fedex", "bluedart", "ups",
    "customs", "toll", "e.?challan", "challan", "electricity bill",
    "water bill", "gas bill",
))

_DELIVERY_ISSUES = _alt((
    "held", "stuck", "seized", "pending", "failed", "returned", "unpaid",
    "due", "overdue", "redelivery", "customs fee", "clearance fee",
    "pay.{0,15}fee", "address update", "incomplete address", "penalty", "fine",
))

_PRIZE_LURES = _alt((
    "prize", "lottery", "lucky draw", "jackpot", "winner", "won",
    "congratulations", "selected", "reward", "gift", "cashback", "refund",
    "unclaimed", "grant", "subsidy", "relief fund", "kbc", "bumper",
))

_ROMANCE_CUES = _alt((
    "love", "sweetheart", "darling", "dear", "babe", "honey", "fiance",
    "soldier", "army doctor", "stranded", "airport customs", "hospital",
    "emergency", "accident", "dating",
))

_ROMANCE_ASKS = _alt((
    "send money", "transfer money", "wire money", "gift cards?",
    "steam card", "apple card", "itunes", "send crypto", "send usdt",
    "urgent help", "flight ticket", "customs fee",
))

_MARKET_ROLES = _alt((
    "seller", "buyer", "item", "listing", "olx", "quikr",
    "facebook marketplace", "army officer", "military", "cisf", "crpf", "bsf",
))

_MARKET_TRICKS = _alt((
    "pay outside", "off.?platform", "advance payment", "booking amount",
    "token amount", "scan qr", "receive money", "accept payment",
    "enter pin", "upi pin to receive", "courier charge",
))

_REMOTE_TOOLS = _alt((
    r"\.apk\b", "anydesk", "teamviewer", "quicksupport", "rustdesk",
    "screen.?share", "remote.?access", "apk file", "mod app", "cracked app",
))

_INSTALL_VERBS = _words((
    "install", "installed", "download", "downloaded", "sideload", "sideloaded",
    "open", "opened", "update", "updated", "run", "ran", "allow", "allowed",
))

_RELEASE_VERBS = _words((
    "release", "unlock", "unfreeze", "withdraw", "activate", "claim", "unblock",
))

_RELEASE_FUNDS = _alt((
    "funds", "earnings", "balance", "salary", "commission", "profit",
    "winnings", "account", "wallet", "payout", "amount",
))

_URGENCY_CUES = _alt((
    "urgent", "immediately", r"within \d+ (?:hour|hr|minute|min)s?",
    "last warning", "final notice", "act now", "limited time", "expires? today",
    "verify now", "click (?:here|below|the link)", "tap (?:here|below|the link)",
))

_LINK_CUES = _alt((
    "https?://", r"www\.", r"bit\.ly/", r"tinyurl\.com/", r"t\.me/",
    r"wa\.me/", r"shorturl", r"cutt\.ly/", r"rb\.gy/",
    r"\.[a-z0-9-]+\.(?:xyz|top|buzz|vip|icu|click|loan|win|cfd|sbs)\b",
))

RAW_RULES = [
    (
        "Advance fee",
        rf"{_PAY_VERBS}.{{0,60}}{_FEE_TYPES}|"
        rf"{_FEE_TYPES}.{{0,35}}{_MONEY_NOUNS}|"
        rf"ജോലിക്ക്.{{0,20}}പണം നൽക|नौकरी.{{0,30}}पैसे दो|joli.{{0,25}}panam ayakku|"
        rf"paise bhejo.{{0,25}}(?:job|loan|registration)|fee bharo",
        "Verify the vacancy, loan, or service and any fees directly with the official organisation.",
    ),
    (
        "Task commission",
        rf"{_TASK_VERBS}.{{0,50}}{_TASK_TARGETS}.{{0,50}}{_TASK_REWARDS}|"
        rf"{_TASK_REWARDS}.{{0,45}}{_TASK_TARGETS}|"
        rf"(?:prepaid|recharge|merchant|welfare|vip|upgrade).{{0,40}}(?:task|commission|order|bonus)",
        "Verify who pays for the work before transferring or recharging any money.",
    ),
    (
        "Investment promise",
        rf"{_GUARANTEE_MODS}.{{0,35}}{_INVEST_NOUNS}|"
        rf"(?:double|triple|multiply).{{0,20}}(?:your )?(?:money|cash|crypto|investment)|"
        rf"(?:join|vip|premium|signal|ai).{{0,30}}(?:trading|crypto|forex|binary).{{0,30}}(?:group|channel|profit)",
        "Check the investment platform and its regulatory registration independently.",
    ),
    (
        "Credential request",
        rf"{_CRED_VERBS}.{{0,30}}{_CRED_ITEMS}|"
        rf"{_ACCOUNT_NOUNS}.{{0,45}}{_THREAT_STATES}.{{0,45}}(?:update|verify|click|link|call|otp|kyc)|"
        rf"(?:otp|ഒടിപി|ओटीपी).{{0,15}}(?:ayakku|അയക്കൂ|भेजो|बताओ|batao)",
        "Open the service’s official app or website directly to check your account—never share OTPs or PINs.",
    ),
    (
        "Impersonation threat",
        rf"{_AUTH_ENTITIES}.{{0,55}}{_AUTH_ACTIONS}|"
        rf"digital arrest|virtual arrest",
        "Contact the named organisation using an independently obtained official number.",
    ),
    (
        "Delivery or utility fee",
        rf"{_DELIVERY_NOUNS}.{{0,55}}{_DELIVERY_ISSUES}|"
        rf"(?:pay|clear|settle).{{0,30}}(?:redelivery|customs|clearance|challan|overdue).{{0,20}}{_MONEY_NOUNS}",
        "Check the tracking number or bill in the carrier’s or utility’s official app.",
    ),
    (
        "Prize or refund lure",
        rf"{_PRIZE_LURES}.{{0,65}}(?:{_PAY_VERBS}|{_MONEY_NOUNS}|claim|click|verify|bank details|upi)",
        "Check the organiser and the published terms independently before paying or sharing details.",
    ),
    (
        "Personal payment appeal",
        rf"{_ROMANCE_CUES}.{{0,70}}{_ROMANCE_ASKS}",
        "Verify the person’s identity independently before sending money or gift cards.",
    ),
    (
        "Shopping or QR payment trick",
        rf"{_MARKET_ROLES}.{{0,60}}{_MARKET_TRICKS}|"
        rf"(?:scan|accept|click).{{0,35}}(?:qr|collect request|payment link).{{0,35}}(?:receive|get money|refund|cashback)",
        "You never need to enter a UPI PIN or scan a QR code to receive money. Pay only inside the official checkout.",
    ),
    (
        "Unknown app or remote access",
        rf"{_INSTALL_VERBS}.{{0,50}}{_REMOTE_TOOLS}",
        "Never install APK files from messages or grant remote-access apps like AnyDesk/TeamViewer to strangers.",
    ),
    (
        "Payment to release funds",
        rf"{_PAY_VERBS}.{{0,45}}{_RELEASE_VERBS}.{{0,30}}{_RELEASE_FUNDS}|"
        rf"(?:intimate|private|webcam).{{0,45}}(?:video|photo|recording).{{0,45}}(?:leak|upload|share|pay|delete)",
        "Check your balance directly with the payment provider; do not pay to unlock funds or yield to extortion.",
    ),
    (
        "Urgent suspicious link",
        rf"{_URGENCY_CUES}.{{0,70}}{_LINK_CUES}|{_LINK_CUES}.{{0,70}}{_URGENCY_CUES}",
        "Do not tap shortened or unfamiliar links in urgent messages; visit the official site manually.",
    ),
]

COMPILED_RULES = [
    (label, re.compile(pattern, re.I), check)
    for label, pattern, check in RAW_RULES
]

# Severity weights, potential impacts, Case Desk category, and immediate protective measures per rule.
RULE_META = {
    "Advance fee": {
        "weight": 38,
        "category": "Job or task offer",
        "impacts": ["Direct financial loss", "Repeated fee extortion"],
        "measures": [
            "Do not pay any registration, training, visa, or processing fee—legitimate employers and lenders do not charge upfront.",
            "If money was already sent, save the UTR/transaction ID and report immediately to your bank and cybercrime helpline (1930 / cybercrime.gov.in).",
            "Block the sender and stop responding; scammers often invent new fees after the first payment.",
        ],
    },
    "Task commission": {
        "weight": 40,
        "category": "Job or task offer",
        "impacts": ["Escalating prepaid-task losses", "Money-mule exposure"],
        "measures": [
            "Stop all 'prepaid' or 'merchant upgrade' tasks immediately—small initial payouts are used to lure larger deposits.",
            "Do not transfer money to unlock commissions or receive tasks via Telegram/WhatsApp groups.",
            "Preserve screenshots of the task group, wallet/UPI IDs, and payment receipts for reporting.",
        ],
    },
    "Investment promise": {
        "weight": 42,
        "category": "Payment or investment",
        "impacts": ["Major financial loss", "Fake trading dashboard manipulation"],
        "measures": [
            "Do not deposit more funds to 'withdraw' shown profits—fake trading apps display fabricated balances.",
            "Verify whether the platform or advisor is registered with SEBI/RBI before trusting any return claim.",
            "Exit any VIP signal group and report the payment handles and app links to your bank and cybercrime portal.",
        ],
    },
    "Credential request": {
        "weight": 50,
        "category": "Account or identity impersonation",
        "impacts": ["Unauthorized bank/UPI debit", "Full account takeover", "Identity theft"],
        "measures": [
            "Never share OTPs, UPI PINs, MPINs, CVVs, or passwords—if you already shared one, call your bank immediately to freeze cards and UPI.",
            "Change your banking, email, and social-media passwords from a clean, trusted device and enable 2FA.",
            "Check recent account activity and revoke unknown linked devices or sessions.",
        ],
    },
    "Impersonation threat": {
        "weight": 52,
        "category": "Account or identity impersonation",
        "impacts": ["Coerced high-value transfer", "Psychological intimidation", "Identity misuse"],
        "measures": [
            "Hang up immediately—police, CBI, RBI, TRAI, and customs never conduct 'digital arrests' or demand money over video calls.",
            "Verify any legal or KYC claim by calling the official number from the agency's government website.",
            "Do not stay on the call or share Aadhaar/PAN photos; report the caller number to Chakshu / 1930.",
        ],
    },
    "Delivery or utility fee": {
        "weight": 35,
        "category": "Shopping or delivery",
        "impacts": ["Card/UPI phishing", "Unauthorized small-to-large debits"],
        "measures": [
            "Do not pay via links in SMS/WhatsApp—check your parcel or utility bill only inside the official carrier or provider app.",
            "If you entered card or UPI details on a linked page, block the card/UPI ID immediately.",
            "Forward the suspicious SMS/link to your carrier's spam reporting number.",
        ],
    },
    "Prize or refund lure": {
        "weight": 35,
        "category": "Payment or investment",
        "impacts": ["Advance-fee loss", "Bank/UPI credential harvesting"],
        "measures": [
            "Legitimate prizes and refunds never require you to pay a tax, GST, or processing fee first.",
            "Verify any refund status directly inside the official merchant or bank app.",
            "Do not share bank account details or click claim links.",
        ],
    },
    "Personal payment appeal": {
        "weight": 36,
        "category": "Other incident",
        "impacts": ["Repeated emotional/financial exploitation", "Untraceable gift-card/crypto loss"],
        "measures": [
            "Stop sending money, gift cards, or crypto—verify the person's identity via an independent live video or known contact.",
            "Never share gift card codes; they cannot be reversed once redeemed.",
            "Report the profile on the platform where contact started.",
        ],
    },
    "Shopping or QR payment trick": {
        "weight": 44,
        "category": "Shopping or delivery",
        "impacts": ["Instant UPI debit via collect/QR", "Non-delivery of goods"],
        "measures": [
            "Remember: you NEVER scan a QR code or enter your UPI PIN to receive money—doing so sends money out.",
            "Reject any unexpected UPI collect requests and pay only through the marketplace's official checkout.",
            "Save the seller profile, chat, and QR/UPI ID for platform and bank reporting.",
        ],
    },
    "Unknown app or remote access": {
        "weight": 55,
        "category": "Account or identity impersonation",
        "impacts": ["Full device takeover", "Silent OTP/SMS interception", "Banking app drain"],
        "measures": [
            "Disconnect the phone from Wi-Fi/mobile data immediately if you installed an unknown APK or remote-access app (AnyDesk/TeamViewer).",
            "Uninstall the suspicious app right away, run Play Protect/antivirus, and call your bank to temporarily freeze outgoing transfers.",
            "Change banking and email passwords from a separate, clean device.",
        ],
    },
    "Payment to release funds": {
        "weight": 45,
        "category": "Payment or investment",
        "impacts": ["Compounding financial loss", "Extortion escalation"],
        "measures": [
            "Do not pay to 'unlock' or 'release' frozen funds—scammers will keep demanding more payments.",
            "If this involves blackmail or extortion, stop all contact, preserve screenshots/URLs, and report to cybercrime.gov.in.",
            "Verify any real account hold directly through your bank's official app or branch.",
        ],
    },
    "Urgent suspicious link": {
        "weight": 34,
        "category": "Account or identity impersonation",
        "impacts": ["Credential phishing", "Malicious download"],
        "measures": [
            "Do not tap shortened or unfamiliar links—open the official website or app manually to check your account.",
            "If you already tapped and entered details, change your password and alert your bank immediately.",
            "Enable browser/DNS phishing protection and delete the message after saving evidence.",
        ],
    },
}
