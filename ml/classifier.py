"""Lightweight pure-Python N-gram Naive Bayes scam classifier (zero external runtime deps)."""

import json
import math
import re
from collections import Counter
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "model_weights.json"
_CACHE: dict | None = None

_TOKEN_RE = re.compile(r"[a-z0-9\u0900-\u097f\u0d00-\u0d7f₹$]+", re.I)


def _features(text: str) -> list[str]:
    clean = " ".join(text.lower().split())
    words = _TOKEN_RE.findall(clean)
    feats: list[str] = []
    feats.extend(f"w:{w}" for w in words)
    feats.extend(f"b:{words[i]}_{words[i + 1]}" for i in range(len(words) - 1))
    padded = f" {clean} "
    if len(padded) >= 4:
        feats.extend(f"c:{padded[i:i + 4]}" for i in range(0, min(len(padded) - 3, 240)))
    return feats


def train_and_save(dest: Path = MODEL_PATH) -> dict:
    scam_samples = [
        # Job / Task / WFH scams
        "Earn Rs 3000 daily by liking YouTube videos and rating Google Maps hotels on Telegram",
        "Work from home part time job opportunity, contact our HR manager on Telegram for daily salary",
        "Pay 500 registration fee to unlock your data entry offer letter and kit",
        "Complete prepaid merchant tasks and recharge 2000 to withdraw your 5000 bonus commission",
        "Hiring remote interns and typing staff, refundable security deposit of 1000 required before onboarding",
        "Join our Telegram welfare task group and earn 150 per review with instant UPI payout",
        "Your resume is shortlisted for Amazon WFH job, pay 750 document verification charge",
        "No experience needed, work 1 hour from mobile and earn 5000 per day, message @hr_desk",
        "Hotel reservation task online, deposit 3000 to complete order and unlock commission",
        "Prasar Bharati vacancy selected, submit application fee to confirm appointment letter",
        # Investment / Trading / Crypto scams
        "Guaranteed 100% daily returns on crypto trading, join our VIP signal WhatsApp group",
        "Double your money in 24 hours with our AI automated forex and binary trading bot",
        "Your trading account shows 85000 profit, pay 15% withdrawal tax to release funds",
        "Join stock market mentorship club for sure shot daily profits and IPO allotment",
        "Invest 5000 in USDT mining pool and receive fixed 2000 daily payout risk free",
        "SEBI registered advisor WhatsApp group offering institutional block deal profits",
        "Transfer 10000 to upgrade VIP trading tier and unlock your frozen wallet balance",
        # OTP / KYC / Bank / Credential phishing
        "Your bank account will be suspended tonight, click bit.ly/kyc-update and enter OTP",
        "Dear customer your PAN card is not linked, update KYC immediately or account blocked",
        "Share the 6 digit OTP sent to your phone to cancel the unauthorized debit",
        "Your credit card reward points worth 4500 are expiring today, redeem here",
        "Verify your netbanking login password and ATM PIN to avoid account deactivation",
        "SIM card will be deactivated within 2 hours, call customer care and share verification code",
        "RBI new security platform update required, download attached file and login",
        "Click link to reactivate your blocked UPI wallet and confirm MPIN",
        # Digital arrest / Impersonation / Threat
        "Mumbai Cyber Crime Police: illegal parcel with drugs seized in your name, join Skype video call",
        "You are under digital arrest by CBI and Enforcement Directorate, do not disconnect the call",
        "TRAI warning: your mobile number will be disconnected in 2 hours for illegal activity, press 1",
        "Customs officer holding your FedEx package, pay 25000 clearance penalty to avoid arrest warrant",
        "Income tax department notice: pay pending fine immediately or face court summons",
        "We recorded your private webcam video and will send it to your family unless you pay 10000",
        # Remote access / Customer care / APK
        "Amazon refund department: install AnyDesk support app and enter your UPI PIN to receive refund",
        "Download TeamViewer QuickSupport to complete your bank KYC verification on call",
        "Install this update.apk file to claim your cashback and view the courier receipt",
        "Customer care helpline asked me to fill Google Form with debit card CVV and expiry",
        # Delivery / Utility / Loan / Lottery / QR / Romance
        "Your electricity power will be disconnected tonight at 9pm due to unpaid bill, call immediately",
        "India Post parcel delivery failed due to incomplete address, pay 25 redelivery fee at link",
        "Pending traffic e-challan fine overdue, click shorturl to settle before court action",
        "Instant personal loan of 200000 approved with no CIBIL check, pay 1999 GST processing fee",
        "Congratulations! You won 25 lakh KBC lucky draw lottery, pay tax fee to claim prize",
        "OLX buyer army officer sending QR code, scan and enter UPI PIN to receive advance payment",
        "Sweetheart I am stranded at airport customs, please wire 500 dollars in gift cards urgently",
        "A caller pretending to be from bank asked me to share OTP and money was debited from my account",
        "I paid 15000 via UPI to a Telegram task group and now they blocked my withdrawal",
        "Urgent action required on your account, tap https://verify-kyc-now.xyz immediately",
        "Send money via PhonePe to clear verification charges and release your salary",
        "Loan sanctioned! Transfer stamp duty and insurance amount to receive funds in bank",
        "PM Yojana free laptop scheme registration open, submit Aadhaar and 250 fee",
        "Kindly transfer 5000 token booking amount outside the app to hold the item",
        "Free crypto giveaway: send 0.1 BTC to receive 1 BTC back instantly",
    ]

    safe_samples = [
        # Normal work / office / interviews
        "Hi team, our project review meeting is scheduled at 10am on Friday morning in the office",
        "Please bring your updated resume to the interview at the main campus on Monday",
        "Reminder: please submit your weekly timesheet before 5pm today",
        "Can you send me the quarterly presentation slides before the client call",
        "Your job application for Software Engineer was received, HR will schedule a Zoom round",
        "Let us meet for lunch at the cafeteria around 1pm after the standup",
        "Thank you for attending the technical interview, we will share feedback next week",
        "Please review the attached pull request and leave comments on GitHub",
        "The office will remain closed on Friday for the public holiday",
        "Welcome to the team! Your onboarding orientation starts Monday at 9:30 AM",
        # Safety advice / negated warnings (important!)
        "Never share your OTP, UPI PIN, CVV, or password with anyone, even bank staff",
        "Do not send money or click unknown links from strangers on WhatsApp or Telegram",
        "Beware of fake job offers asking for registration fees or security deposits",
        "Police and CBI never conduct digital arrests or ask for money on video calls",
        "Never scan a QR code or enter your UPI PIN to receive money",
        "Avoid installing APK files or remote access apps like AnyDesk for customer support",
        "RBI never sends emails asking for your bank password or account verification",
        "Do not share your Aadhaar or PAN details on unverified websites",
        # Normal transactional / delivery / personal messages (no scam lure)
        "Your Amazon order #402-123456 has been shipped and will arrive tomorrow by 8pm",
        "Your OTP for logging into your account is 482910. Valid for 5 minutes.",
        "Payment of Rs 450 to Grocery Store via UPI was successful. Ref 1234567890",
        "Your flight AI-502 departs at 06:45 from Terminal 2. Web check-in is open",
        "Appointment confirmed with Dr. Nair at 4:30 PM on Tuesday",
        "Happy birthday! Wishing you a wonderful year ahead",
        "Are you free this weekend to catch up over coffee",
        "The electricity bill for this month is generated, view it in your official provider app",
        "Your library book is due for return next Wednesday",
        "Please find the meeting notes and action items from today's session",
        "Class is rescheduled to Room 204 tomorrow morning at 10 AM",
        "Your parcel has been delivered to your security desk at 3:15 PM",
        "Thank you for shopping with us. Download your GST invoice from your order history",
        "Bank statement for November is now available in your official mobile banking app",
        "Hey, I reached home safely. Talk to you tomorrow morning!",
        "Please let me know if you need any help with the assignment",
        "Server maintenance is planned for Sunday 2am to 4am, no action is needed from users",
        "Your train ticket PNR 4512890123 is confirmed in Coach B2 Seat 14",
        "Can you pick up milk and bread on your way back home",
        "Join our college alumni meetup next Saturday at the auditorium",
    ]

    scam_counts: Counter[str] = Counter()
    safe_counts: Counter[str] = Counter()
    for text in scam_samples:
        scam_counts.update(_features(text))
    for text in safe_samples:
        safe_counts.update(_features(text))

    vocab = set(scam_counts) | set(safe_counts)
    vocab_size = len(vocab)
    total_scam = sum(scam_counts.values())
    total_safe = sum(safe_counts.values())
    prior_scam = len(scam_samples) / (len(scam_samples) + len(safe_samples))

    log_ratios: dict[str, float] = {}
    for feat in vocab:
        p_scam = (scam_counts[feat] + 1.0) / (total_scam + vocab_size)
        p_safe = (safe_counts[feat] + 1.0) / (total_safe + vocab_size)
        ratio = math.log(p_scam / p_safe)
        if abs(ratio) >= 0.35:
            log_ratios[feat] = round(ratio, 4)

    payload = {
        "version": 1,
        "prior_log_odds": round(math.log(prior_scam / (1.0 - prior_scam)), 4),
        "log_ratios": log_ratios,
        "scam_samples": len(scam_samples),
        "safe_samples": len(safe_samples),
    }
    dest.write_text(json.dumps(payload), encoding="utf-8")
    return payload


def _load_model() -> dict:
    global _CACHE
    if _CACHE is None:
        if not MODEL_PATH.exists():
            _CACHE = train_and_save(MODEL_PATH)
        else:
            _CACHE = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    return _CACHE


def predict_scam(text: str) -> dict:
    """Return AI scam probability (0..1), label, and top contributing word/bigram signals."""
    model = _load_model()
    ratios: dict[str, float] = model["log_ratios"]
    feats = _features(text)
    if not feats:
        return {"probability": 0.1, "label": "safe", "top_signals": []}

    # Weight word & bigram features higher than character 4-grams to avoid length bias
    score = model["prior_log_odds"]
    word_contribs: dict[str, float] = {}
    for feat in set(feats):
        w = ratios.get(feat)
        if w is None:
            continue
        weight = 1.0 if feat.startswith(("w:", "b:")) else 0.18
        contrib = w * weight
        score += contrib
        if feat.startswith(("w:", "b:")) and w > 0.5:
            word_contribs[feat[2:].replace("_", " ")] = w

    # Clamp exponent to avoid overflow
    score = max(-18.0, min(18.0, score))
    prob = 1.0 / (1.0 + math.exp(-score))
    top_signals = [k for k, _ in sorted(word_contribs.items(), key=lambda kv: -kv[1])[:5]]
    return {
        "probability": round(prob, 3),
        "label": "scam" if prob >= 0.6 else "safe",
        "top_signals": top_signals,
    }


if __name__ == "__main__":
    info = train_and_save()
    print(f"Trained AI classifier: {len(info['log_ratios'])} features from {info['scam_samples']} scam + {info['safe_samples']} safe samples.")
