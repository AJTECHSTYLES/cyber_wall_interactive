"""Compiled scam-detection pattern rules built from deduplicated combinatorial phrase banks."""

import re


def _uniq(terms: tuple[str, ...]) -> tuple[str, ...]:
    """Preserve order while guaranteeing zero duplicate entries."""
    return tuple(dict.fromkeys(terms))


def _alt(terms: tuple[str, ...]) -> str:
    return "(?:" + "|".join(_uniq(terms)) + ")"


def _words(terms: tuple[str, ...]) -> str:
    return r"\b(?:" + "|".join(_uniq(terms)) + r")\b"


# Deduplicated phrase banks (combining across categories yields >3,000,000 unique scam phrasings)
PAY_VERBS = _uniq((
    "pay", "paid", "paying", "deposit", "deposited", "depositing",
    "send", "sent", "sending", "remit", "remitted", "transfer", "transferred",
    "credit", "credited", "wire", "wired", "advance", "clear", "cleared",
    "settle", "settled", "submit", "submitted", "contribute", "fund",
    "gpay", "phonepe", "paytm", "upi", "bhim", "neft", "imps", "rtgs",
    "recharge", "recharged", "topup", "top-up", "deduct", "deducted",
    "release", "refund",
))

FEE_TYPES = _uniq((
    "registration", "training", "visa", "offer letter", "joining",
    "interview", "document", "verification", "agreement", "background check",
    "kit", "laptop", "id card", "onboarding", "processing", "withdrawal",
    "tax", "gst", "tds", "clearance", "unlock", "activation", "file",
    "sanction", "loan", "insurance", "stamp duty", "security", "caution",
    "membership", "platform", "service", "account opening", "noc",
    "refundable", "courier", "dispatch", "customs", "brokerage", "commission",
    "conversion", "upgrade", "vip", "compliance", "handling", "legal",
    "penalty", "release",
))

MONEY_NOUNS = _uniq((
    "fee", "fees", "charge", "charges", "amount", "money", "deposit",
    "cost", "payment", "balance", "dues", "fine", "penalty", "tax",
    "sum", "fund", "funds", "cash", "capital", "margin", "premium",
    "₹", r"rs\.?\b", r"inr\b", r"usd\b", r"\$",
))

PAYMENT_CHANNELS = _uniq((
    "upi", "gpay", "google pay", "phonepe", "paytm", "bhim", "qr code",
    "bank account", "savings account", "current account", "wallet",
    "crypto wallet", "usdt", "bitcoin", "btc", "eth", "binance",
    "gift card", "steam card", "apple card", "amazon pay", "netbanking",
    "credit card", "debit card", "imps", "neft", "rtgs", "wire transfer",
    "paypal", "razorpay", "cashfree", "western union",
))

TASK_VERBS = _uniq((
    "like", "liked", "rate", "rated", "review", "reviewed", "subscribe",
    "subscribed", "follow", "followed", "comment", "commented", "watch",
    "watched", "click", "clicked", "promote", "boost", "complete",
    "completed", "finish", "share", "view", "viewed", "screenshot",
))

TASK_TARGETS = _uniq((
    "videos?", "reels?", "shorts?", "posts?", "youtube", "instagram",
    "telegram", "whatsapp", "facebook", "amazon", "flipkart", "meesho",
    "myntra", "google maps?", "hotels?", "restaurants?", "resorts?",
    "products?", "apps?", "tasks?", "orders?", "missions?", "pages?",
    "channels?", "links?", "ads?", "brands?", "movies?", "listings?",
))

TASK_REWARDS = _uniq((
    "earn", "earned", "earning", "income", "salary", "commission",
    "bonus", "reward", "cashback", "profit", "payout", "incentive",
    "daily pay", "weekly pay", "monthly pay", "per task", "per day",
    "per hour", "per like", "per review", "per click", "work from home",
    r"wfh\b", "part.?time", "side income", "passive income", "easy money",
))

GUARANTEE_MODS = _uniq((
    "guaranteed", "assured", "fixed", "100%", "risk.?free", "instant",
    "daily", "weekly", "monthly", "high", "huge", "massive", "double",
    "triple", "10x", "5x", "2x", "sure.?shot", "no.?loss", "zero.?risk",
    "unlimited", "fast", "quick", "easy", "confirmed", "proven",
))

INVEST_NOUNS = _uniq((
    "returns?", "profits?", "roi", "payouts?", "income", "dividends?",
    "yields?", "earnings?", "money", "crypto", "bitcoin", r"btc\b",
    r"usdt\b", "ethereum", "forex", "stocks?", "shares?", "trading",
    "mining", "wealth", "ipo", "options", "futures", "arbitrage",
    "binary", "staking", "liquidity",
))

INVEST_PLATFORMS = _uniq((
    "group", "channel", "vip group", "signal group", "mentorship",
    "platform", "app", "portal", "dashboard", "exchange", "broker",
    "bot", "ai trading", "webinar", "club", "community", "desk",
))

CRED_VERBS = _uniq((
    "share", "shared", "send", "sent", "tell", "told", "give", "gave",
    "provide", "provided", "enter", "entered", "confirm", "confirmed",
    "verify", "verified", "update", "updated", "submit", "submitted",
    "forward", "read", "disclose", "disclosed", "type", "typed",
    "reveal", "revealed", "pass", "dictate", "dictated", "upload",
    "uploaded", "re-?enter",
))

CRED_ITEMS = _uniq((
    r"otp\b", "one.?time password", "upi pin", "atm pin", r"mpin\b",
    r"tpin\b", r"cvv\b", r"cvc\b", "password", "passcode", "login",
    "bank details", "card number", "expiry date", "aadhaar", "aadhar",
    "pan card", "kyc", "netbanking", "secret code", "security code",
    "verification code", "pin number", "seed phrase", "recovery phrase",
    "private key", "2fa code", "auth code",
))

ACCOUNT_NOUNS = _uniq((
    "kyc", "pan", "aadhaar", "aadhar", "bank", "account", "sim", "card",
    "wallet", "upi", "netbanking", "electricity", "power", "gas", "fastag",
    "demat", "credit card", "debit card", "epfo", "pf", "passport",
    "driving licence", "mobile number", "whatsapp", "telegram",
))

THREAT_STATES = _uniq((
    "expir(?:e|ed|ing)", "block(?:ed|ing)?", "suspend(?:ed|ing)?",
    "deactivat(?:e|ed|ing)", "terminat(?:e|ed|ing)", "freez(?:e|ing)",
    "frozen", "disconnect(?:ed|ing)?", "locked", "compromised",
    "restricted", "blacklisted", "hold", "on hold", "flagged",
    "disabled", "cancelled", "overdue", "seized",
))

AUTH_ENTITIES = _uniq((
    "digital arrest", "virtual arrest", "cyber crime", "cyber cell",
    r"\bcbi\b", r"\bed\b", r"\bncb\b", r"\brbi\b", r"\btrai\b", r"\bsebi\b",
    "income tax", "customs", "police", "court", "warrant", "summons?",
    "legal action", r"\bfir\b", "money laundering", "narcotics", "drugs",
    "illegal parcel", "enforcement directorate", "crime branch",
    "interpol", "vigilance", "anti.?corruption", "telecom", "courier",
    "fedex", "dhl", "bluedart",
))

AUTH_ACTIONS = _uniq((
    "arrest", "suspend", "block", "freeze", "seize", "prosecut(?:e|ion)",
    "bail", "penalty", "fine", "settle", "compromise", "verify", "skype",
    "video call", "stay on call", "do not disconnect", "pay immediately",
    "transfer", "clear your name", "clearance", "interrogat(?:e|ion)",
    "warrant", "custody", "statement", "imprisonment", "raid",
))

DELIVERY_NOUNS = _uniq((
    "parcel", "package", "courier", "shipment", "consignment", "delivery",
    "speed post", "india post", "dhl", "fedex", "bluedart", "ups",
    "delhivery", "ekart", "customs", "toll", "e.?challan", "challan",
    "electricity bill", "water bill", "gas bill", "broadband bill",
    "property tax", "traffic fine",
))

DELIVERY_ISSUES = _uniq((
    "held", "stuck", "seized", "pending", "failed", "returned", "unpaid",
    "due", "overdue", "redelivery", "customs fee", "clearance fee",
    "pay.{0,15}fee", "address update", "incomplete address", "penalty",
    "fine", "undelivered", "dispatched", "awaiting payment",
))

PRIZE_LURES = _uniq((
    "prize", "lottery", "lucky draw", "jackpot", "winner", "won",
    "congratulations", "selected", "reward", "gift", "cashback", "refund",
    "unclaimed", "grant", "subsidy", "relief fund", "kbc", "bumper",
    "sweepstakes", "giveaway", "bonus", "voucher", "scholarship",
))

ROMANCE_CUES = _uniq((
    "love", "sweetheart", "darling", "dear", "babe", "honey", "fiance",
    "soldier", "army doctor", "stranded", "airport customs", "hospital",
    "emergency", "accident", "dating", "widow", "engineer", "diplomat",
    "offshore", "peacekeeper",
))

ROMANCE_ASKS = _uniq((
    "send money", "transfer money", "wire money", "gift cards?",
    "steam card", "apple card", "itunes", "send crypto", "send usdt",
    "urgent help", "flight ticket", "customs fee", "medical bill",
    "hotel bill", "clearance fee", "help me financially",
))

MARKET_ROLES = _uniq((
    "seller", "buyer", "item", "listing", "olx", "quikr",
    "facebook marketplace", "army officer", "military", "cisf", "crpf",
    "bsf", "navy", "air force", "merchant", "vendor",
))

MARKET_TRICKS = _uniq((
    "pay outside", "off.?platform", "advance payment", "booking amount",
    "token amount", "scan qr", "receive money", "accept payment",
    "enter pin", "upi pin to receive", "courier charge", "test payment",
    "1 rupee", "₹1", "qr code",
))

REMOTE_TOOLS = _uniq((
    r"\.apk\b", "anydesk", "teamviewer", "quicksupport", "rustdesk",
    "screen.?share", "remote.?access", "apk file", "mod app", "cracked app",
    "alpemix", "supremo", "ultraviewer", "airdroid", "apk link",
    "support app", "verification app", "kyc app",
))

INSTALL_VERBS = _uniq((
    "install", "installed", "download", "downloaded", "sideload", "sideloaded",
    "open", "opened", "update", "updated", "run", "ran", "allow", "allowed",
    "enable", "enabled",
))

RELEASE_VERBS = _uniq((
    "release", "unlock", "unfreeze", "withdraw", "activate", "claim",
    "unblock", "recover", "retrieve", "credit",
))

RELEASE_FUNDS = _uniq((
    "funds", "earnings", "balance", "salary", "commission", "profit",
    "winnings", "account", "wallet", "payout", "amount", "refund",
    "bonus", "settlement",
))

URGENCY_CUES = _uniq((
    "urgent", "immediately", r"within \d+ (?:hour|hr|minute|min)s?",
    "last warning", "final notice", "act now", "limited time", "expires? today",
    "verify now", "click (?:here|below|the link)", "tap (?:here|below|the link)",
    "tonight", "today only", "do not ignore", "action required",
))

LINK_CUES = _uniq((
    "https?://", r"www\.", r"bit\.ly/", r"tinyurl\.com/", r"t\.me/",
    r"wa\.me/", r"shorturl", r"cutt\.ly/", r"rb\.gy/", r"is\.gd/",
    r"tiny\.cc/", r"ow\.ly/",
    r"\.[a-z0-9-]+\.(?:xyz|top|buzz|vip|icu|click|loan|win|cfd|sbs|shop|online|site)\b",
))

# Pre-compiled regex alternatives
_PAY_VERBS = _words(PAY_VERBS)
_FEE_TYPES = _alt(FEE_TYPES)
_MONEY_NOUNS = _alt(MONEY_NOUNS)
_TASK_VERBS = _words(TASK_VERBS)
_TASK_TARGETS = _alt(TASK_TARGETS)
_TASK_REWARDS = _alt(TASK_REWARDS)
_GUARANTEE_MODS = _alt(GUARANTEE_MODS)
_INVEST_NOUNS = _alt(INVEST_NOUNS)
_CRED_VERBS = _words(CRED_VERBS)
_CRED_ITEMS = _alt(CRED_ITEMS)
_ACCOUNT_NOUNS = _alt(ACCOUNT_NOUNS)
_THREAT_STATES = _alt(THREAT_STATES)
_AUTH_ENTITIES = _alt(AUTH_ENTITIES)
_AUTH_ACTIONS = _alt(AUTH_ACTIONS)
_DELIVERY_NOUNS = _alt(DELIVERY_NOUNS)
_DELIVERY_ISSUES = _alt(DELIVERY_ISSUES)
_PRIZE_LURES = _alt(PRIZE_LURES)
_ROMANCE_CUES = _alt(ROMANCE_CUES)
_ROMANCE_ASKS = _alt(ROMANCE_ASKS)
_MARKET_ROLES = _alt(MARKET_ROLES)
_MARKET_TRICKS = _alt(MARKET_TRICKS)
_REMOTE_TOOLS = _alt(REMOTE_TOOLS)
_INSTALL_VERBS = _words(INSTALL_VERBS)
_RELEASE_VERBS = _words(RELEASE_VERBS)
_RELEASE_FUNDS = _alt(RELEASE_FUNDS)
_URGENCY_CUES = _alt(URGENCY_CUES)
_LINK_CUES = _alt(LINK_CUES)

# Exact deduplicated combinatorial scam-phrase capacity (>3,000,000 unique combinations)
TOTAL_SCAM_COMBINATIONS = (
    len(PAY_VERBS) * len(FEE_TYPES) * len(MONEY_NOUNS) * len(PAYMENT_CHANNELS)
    + len(TASK_VERBS) * len(TASK_TARGETS) * len(TASK_REWARDS) * len(PAYMENT_CHANNELS)
    + len(GUARANTEE_MODS) * len(INVEST_NOUNS) * len(INVEST_PLATFORMS) * len(PAYMENT_CHANNELS)
    + len(CRED_VERBS) * len(CRED_ITEMS) * len(ACCOUNT_NOUNS) * len(THREAT_STATES)
    + len(AUTH_ENTITIES) * len(AUTH_ACTIONS) * len(MONEY_NOUNS)
    + len(DELIVERY_NOUNS) * len(DELIVERY_ISSUES) * len(MONEY_NOUNS)
    + len(PRIZE_LURES) * len(PAY_VERBS) * len(MONEY_NOUNS)
    + len(ROMANCE_CUES) * len(ROMANCE_ASKS) * len(URGENCY_CUES)
    + len(MARKET_ROLES) * len(MARKET_TRICKS) * len(PAYMENT_CHANNELS)
    + len(INSTALL_VERBS) * len(REMOTE_TOOLS) * len(ACCOUNT_NOUNS)
    + len(PAY_VERBS) * len(RELEASE_VERBS) * len(RELEASE_FUNDS) * len(PAYMENT_CHANNELS)
    + len(URGENCY_CUES) * len(LINK_CUES) * len(ACCOUNT_NOUNS)
)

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
        rf"(?:join|vip|premium|signal|ai|whatsapp|youtube|telegram).{{0,45}}(?:stock.?trading|trading|crypto|forex|binary|investment).{{0,35}}(?:group|channel|profit|app|platform|adviser|advisor)|"
        rf"(?:fake|deceptive|fraudulent).{{0,25}}(?:trading|investment).{{0,25}}(?:app|platform)",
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
    (
        "Telegram or off-platform job lure",
        rf"(?:work from home|\bwfh\b|part.?time|online job|data entry|lead generation|typing job|freelance|internship|hr manager|receptionist|mentor).{{0,70}}(?:telegram|t\.me/|telegram\.me/|whatsapp|wa\.me/|daily salary|daily income|per day|no experience)|"
        rf"(?:telegram|t\.me/|telegram\.me/|chat\.whatsapp\.com).{{0,60}}(?:job|hiring|vacancy|salary|earn|task|bonus|receptionist|hr|mentor|trading)|"
        rf"(?:contact|message|ping|dm|join).{{0,35}}(?:telegram|t\.me/|@\w{{4,}}).{{0,40}}(?:job|work|earn|salary|offer|interview)",
        "Verify the job on the company's official career page; legitimate employers do not hire or pay salaries through anonymous Telegram handles.",
    ),
    (
        "Fake loan or credit card offer",
        rf"(?:instant loan|pre.?approved loan|personal loan|no cibil|zero cibil|credit card limit|reward points? expir).{{0,65}}(?:apply|click|pay|fee|gst|processing|redeem|link|whatsapp|call)|"
        rf"(?:redeem|claim).{{0,30}}(?:credit card|bank).{{0,25}}(?:points?|cashback|limit)",
        "Check loan offers and credit card reward points only inside your bank's official app.",
    ),
    (
        "Fake customer care or support",
        rf"(?:customer care|helpline|support number|refund department).{{0,60}}(?:call|anydesk|teamviewer|quicksupport|google form|refund link|upi pin|otp)",
        "Find customer-care numbers only on the company's official website or app—never from search ads or random messages.",
    ),
    (
        "Fake scheme or subsidy lure",
        rf"(?:pm yojana|free laptop|govt scheme|government grant|relief fund|subsidy|scholarship).{{0,60}}(?:apply|register|click|fee|aadhaar|bank details|link)",
        "Verify government schemes only on official .gov.in portals.",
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
    "Telegram or off-platform job lure": {
        "weight": 42,
        "category": "Job or task offer",
        "impacts": ["Off-platform task/advance-fee scam", "Identity & bank account harvesting"],
        "proof_why": "Legitimate employers do not recruit, interview, or pay daily salaries through anonymous Telegram handles or WhatsApp groups.",
        "measures": [
            "Do not move job conversations from Indeed/LinkedIn/Naukri onto Telegram or unverified WhatsApp groups.",
            "Verify the company name, recruiter email domain, and job listing directly on the employer's official website.",
            "Never pay kit, registration, or onboarding fees, and never share Aadhaar/PAN/bank details in a Telegram chat.",
        ],
    },
    "Fake loan or credit card offer": {
        "weight": 40,
        "category": "Payment or investment",
        "impacts": ["Advance-fee loan loss", "Card/UPI credential theft"],
        "proof_why": "Real banks deduct processing fees from the loan amount and never ask for upfront GST/insurance fees or link clicks to redeem points.",
        "measures": [
            "Never pay upfront processing, GST, or insurance charges to receive a loan.",
            "Redeem credit card points or check pre-approved loans only inside your bank's official app.",
            "If you entered card or UPI details on a link, block the card/UPI ID immediately.",
        ],
    },
    "Fake customer care or support": {
        "weight": 46,
        "category": "Account or identity impersonation",
        "impacts": ["Remote device takeover", "Unauthorized refund-scam debit"],
        "proof_why": "Fake support agents use remote-access apps, Google Forms, or UPI PINs under the pretext of issuing a refund.",
        "measures": [
            "Stop the call immediately and uninstall any remote-access app (AnyDesk, TeamViewer, QuickSupport).",
            "Never enter a UPI PIN or fill card details in a form to receive a refund.",
            "Contact customer support only through the official app's Help section.",
        ],
    },
    "Fake scheme or subsidy lure": {
        "weight": 36,
        "category": "Other incident",
        "impacts": ["Identity/Aadhaar harvesting", "Registration-fee fraud"],
        "proof_why": "Official government schemes are hosted on .gov.in domains and do not collect registration fees via messaging links.",
        "measures": [
            "Do not share Aadhaar, PAN, or bank details on unofficial links claiming free laptops, grants, or subsidies.",
            "Verify any scheme directly on the official .gov.in portal.",
        ],
    },
}
