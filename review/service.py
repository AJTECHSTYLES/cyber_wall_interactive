"""Transactional workflows shared by the local web endpoints."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from review.decision import TABLES, authenticate, decision, record
from graph.cases import candidates, add_case

SCHEMA = """
CREATE TABLE IF NOT EXISTS invites(code TEXT PRIMARY KEY, source TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS reset_new_link AFTER INSERT ON links BEGIN
 DELETE FROM votes WHERE token=NEW.token;
END;
CREATE TRIGGER IF NOT EXISTS reset_removed_link AFTER DELETE ON links BEGIN
 DELETE FROM votes WHERE token=OLD.token;
END;
"""

def setup(db):
    db.executescript(TABLES + SCHEMA)

def field(data, key, limit=200):
    value = data.get(key)
    if not isinstance(value,str) or not value.strip() or len(value)>limit:
        raise ValueError("Check the "+key+" field.")
    return value.strip()

def hash_code(code):
    return hashlib.sha256(code.encode()).hexdigest()

def dashboard(db):
    rows = []
    for kind,token,sources,evidence,first,last in candidates(db):
        votes = db.execute("SELECT count(*) FROM votes WHERE token=?",(token,)).fetchone()[0]
        held = bool(db.execute("SELECT 1 FROM holds WHERE token=?",(token,)).fetchone())
        rows.append(dict(kind=kind,token=token,sources=sources,evidence=evidence,
                         first=first,last=last,votes=votes,appealed=held))
    return {"reports":db.execute("SELECT count(*) FROM reports").fetchone()[0],"campaigns":rows}

def operate(db, data):
    name=field(data,"user")
    role=authenticate(db,name,field(data,"password"))
    action=field(data,"action")
    with db:
        db.execute("BEGIN IMMEDIATE")
        if action=="invite":
            source=field(data,"source")
            code=secrets.token_urlsafe(24)
            expiry=(datetime.now(timezone.utc)+timedelta(hours=24)).isoformat()
            # Stable pseudonym across invitations for the same verified source.
            import hmac
            key=bytes.fromhex(db.execute("SELECT secret FROM settings").fetchone()[0])
            opaque=hmac.new(key,source.casefold().encode(),"sha256").hexdigest()
            db.execute("INSERT INTO invites VALUES(?,?,?)",(hash_code(code),opaque,expiry))
            record(db,name,"issued source invitation")
            return {"invite":code}
        if action in ("approve","appeal","resolve"):
            if action=="resolve" and role!="admin":
                raise PermissionError("Administrator access required.")
            decision(db,name,field(data,"token"),action)
        elif action=="export":
            token=field(data,"token")
            row=next((r for r in dashboard(db)["campaigns"] if r["token"]==token),None)
            if not row or row["votes"]<2 or row["appealed"]:
                raise PermissionError("This link requires two approvals and a closed appeal.")
            record(db,name,"export "+token)
            return {"alert":row}
        elif action!="queue":
            raise ValueError("Choose a listed action.")
        record(db,name,"view queue")
        return dashboard(db)

def submit(db,data):
    if data.get("consent") is not True:
        raise ValueError("Consent is required to save a report.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        key=hash_code(field(data,"invite"))
        now=datetime.now(timezone.utc).isoformat()
        row=db.execute("SELECT source FROM invites WHERE code=? AND expires>?",(key,now)).fetchone()
        if not row:
            raise PermissionError("This invitation is invalid, expired or already used.")
        db.execute("DELETE FROM invites WHERE code=?",(key,))
        report=add_case(db,field(data,"message",8000),field(data,"kind"),field(data,"indicator"),row[0],True)
    return {"receipt":report}
