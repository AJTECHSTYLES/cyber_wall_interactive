# Second Thoughts — The Evening Shift (Stall 09)

[![Live on GitHub Pages](https://img.shields.io/badge/Live%20Simulation-GitHub%20Pages-222222?style=for-the-badge&logo=githubpages)](https://ajtechstyles.github.io/cyber_wall_interactive/)
[![Scam Shield App](https://img.shields.io/badge/Scam%20Shield%20Scanner-Vercel-0e6b58?style=for-the-badge&logo=vercel)](https://cyber-wall-interactive.vercel.app)
[![Demo Branch](https://img.shields.io/badge/Branch-CYBER--WALL--PROJECT--DEMO-145850?style=for-the-badge&logo=github)](https://github.com/AJTECHSTYLES/cyber_wall_interactive/tree/CYBER-WALL-PROJECT-DEMO)

An interactive, browser-based cyber-fraud awareness simulation that lets players experience how common online scams unfold, rewind to investigate red flags, and practice safe real-world reporting—using fictional demo balances.

### 🔗 Project Connections
- **Live Simulation (`main` branch · GitHub Pages):** https://ajtechstyles.github.io/cyber_wall_interactive/
- **Scam Shield Scanner (`CYBER-WALL-PROJECT-DEMO` · Vercel):** https://cyber-wall-interactive.vercel.app
- **Scam Shield Case Desk (`CYBER-WALL-PROJECT-DEMO` · Vercel):** https://cyber-wall-interactive.vercel.app/case-desk.html
- **Scam Shield Source Branch:** https://github.com/AJTECHSTYLES/cyber_wall_interactive/tree/CYBER-WALL-PROJECT-DEMO

---

## 🎯 Goal

The goal of **Evening Shift** is to build practical digital-safety instincts against everyday financial and job scams before someone encounters them in real life. Instead of passive warnings, it puts the player in relatable, high-pressure scenarios and shows how scammers manufacture trust, urgency, and sunk-cost traps.

### Playable Scenarios
1. **Evening typing job** — A remote shift offer followed by a "refundable kit deposit" and dispatch fees.
2. **Paid café reviews** — A real small payout (`₹150`) used as bait before locking a "task wallet" behind recharge demands.
3. **Trading invitation** — A fake trading app displaying fabricated profits (`₹840` on a `₹500` deposit) and demanding release/verification fees.
4. **Ravi & Leela's roof fund** — A forwarded investment offer targeting a retired couple's `₹40,000` home-repair savings.

---

## 💡 How It Helps

- **Consequence-free learning:** Players use fictional demo tokens (`₹`) to see how quickly small fees escalate into major losses without risking real money.
- **Two-round "Rewind & Re-investigate" loop:**
  - **Round 1 (Follow the story):** Experience how convincing proof (offer letters, initial micro-payouts, fake app dashboards) leads to financial loss.
  - **Round 2 (Rewind):** Jump back to the critical decision point to practice independent verification—calling HR from an official directory, comparing app balances against a bank ledger, or checking broker registries.
- **Actionable incident response:** Coaches players on the right next steps depending on whether money was already sent (calling **1930**, alerting the bank, filing on [cybercrime.gov.in](https://cybercrime.gov.in/)) or an attempt was spotted early (preserving evidence and reporting to [I4C Report Suspect](https://cybercrime.gov.in/Webform/cyber_suspect.aspx) / [Kerala Police Cyberwall](https://cyberwall.keralapolice.gov.in/)).
- **Accessible & offline-ready:** Includes toggleable **Malayalam voice narration** with captions, keyboard focus management, `prefers-reduced-motion` support, and runs in a single self-contained HTML file with zero external runtime dependencies.

---

## 🛠️ Tech Stack Flowchart

The entire application is built as a **zero-dependency, single-file static web app** (`~3.2 MB`) with all graphics, animations, logic, and audio embedded inline.

```mermaid
flowchart TD
    A["Single-File Static Web App (HTML5)"] --> B["UI & Responsive Layout (CSS3)"]
    A --> C["Interactive Story & State Engine (Vanilla JS)"]
    A --> D["Procedural Visuals (Inline SVG + rAF)"]
    A --> E["Malayalam Narration (Embedded Base64 MP3)"]
    A --> F["Real-World Help Resources"]

    B --> B1["CSS Grid & Flexbox Layout"]
    B --> B2["Keyframe Animations & Reduced-Motion Support"]

    C --> C1["Scenario State Machine (table & render)"]
    C --> C2["JSON Checkpoint Rewind (Round 1 -> Round 2)"]
    C --> C3["Demo Wallet & Evidence Ledger (tx & receipt)"]

    D --> D1["Vector Scenes (city, bus, anu, veranda)"]
    D --> D2["requestAnimationFrame Timeline (makeFilm)"]
    D --> D3["Simulated Phone HUD & Chat Bubbles"]

    E --> E1["clips Dictionary (Text + Base64 Audio)"]
    E --> E2["HTMLAudioElement + Live Malayalam Captions"]

    F --> F1["1930 Helpline & Bank Fraud Alert"]
    F --> F2["cybercrime.gov.in / I4C / Kerala Police Cyberwall"]
```

---

## 🔀 How It Works — Execution Flowchart

*(Legend: **Circles** = Start/End, **Rectangles** = Processing, **Parallelograms** = Input/Output, **Rhombuses** = Decisions, **Arrows `-->`** = Control flow, **Static lines `---`** = Linked rendering subsystems)*

```mermaid
flowchart TD
    Start((Start)) --> Init["Initialize state via reset() & render('pick')"]
    Init --> Pick[/Input: User selects 1 of 4 scenarios/]
    Pick --> Fresh["Set demo wallet via startCash(path)"]

    Fresh --> Render["render(id) updates UI"]
    Render --- Sub1["DOM Story, Wallet & Receipt Ledger"]
    Render --- Sub2["SVG + requestAnimationFrame Scene"]
    Render --- Sub3["Base64 MP3 + Malayalam Captions"]

    Render --> R1["Round 1: Follow story & showProof()"]
    R1 --> SaveCP["Save JSON checkpoint"]
    SaveCP --> Pay1["Scripted fees deducted via tx(-n)"]
    Pay1 --> Loss[/Output: Demo wallet loss & impact/]

    Loss --> Rewind["Rewind: Restore JSON checkpoint (Round 2)"]
    Rewind --> R2Choice{Round 2 Decision?}

    R2Choice -->|Trust message| Warn["Show evidence warning"]
    Warn --> R2Choice

    R2Choice -->|Investigate| Check["Verify HR / Ledger / Broker"]
    Check --> Finding[/Output: Display independent finding/]
    Finding --> Route

    R2Choice -->|Refuse offer| Route

    Route{Money already sent?} -->|Yes: state.paid| PaidAct[/Input: Call 1930 & alert bank/]
    Route -->|No: Safe| SafeAct[/Input: Save proof & report to I4C/]

    PaidAct --> Eval{Correct response?}
    SafeAct --> Eval

    Eval -->|No: Block or Forward| Coach["Show coaching hint"]
    Coach --> Route

    Eval -->|Yes| Debrief[/Output: Compare Round 1 vs Round 2 wallet/]
    Debrief --> Next{Play another story?}
    Next -->|Yes| Init
    Next -->|No| Done((End))
```

---

## 🚀 Running & Hosting

- **Live GitHub Pages (`main`):** https://ajtechstyles.github.io/cyber_wall_interactive/
- **Live Scam Shield (`CYBER-WALL-PROJECT-DEMO`):** https://cyber-wall-interactive.vercel.app
- **Run locally:** Open `index.html` directly in any modern web browser—no server or build step required.
- **Host on GitHub Pages:** Ensure `index.html` is on `main` and enable **Settings → Pages → Deploy from a branch (`main` / `/ (root)`)**.
