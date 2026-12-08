"""Offline analyst accounts, two-person decisions and appeals for candidate links."""
import getpass
import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone

from graph.cases import candidates

TABLES = """
CREATE TABLE IF NOT EXISTS analysts(name TEXT PRIMARY KEY,salt BLOB,hash BLOB,role TEXT);
CREATE TABLE IF NOT EXISTS votes(token TEXT,name TEXT,PRIMARY KEY(token,name));
CREATE TABLE IF NOT EXISTS holds(token TEXT PRIMARY KEY);
"""


def enroll(db, name, password, role):
    if role not in ("admin","analyst") or len(password)<12 or not name.strip():
        raise ValueError("Set a name, an allowed role and a password of at least 12 characters.")
    salt = secrets.token_bytes(16)
    hashed = hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1)
    db.execute("INSERT INTO analysts VALUES(?,?,?,?)",(name,salt,hashed,role))


def authenticate(db, name, password):
    row = db.execute("SELECT salt,hash,role FROM analysts WHERE name=?",(name,)).fetchone()
    if row and hmac.compare_digest(row[1],hashlib.scrypt(password.encode(),salt=row[0],n=16384,r=8,p=1)):
        return row[2]
    raise ValueError("Login failed.")


def record(db, actor, action):
    db.execute("INSERT INTO audit(actor,action,created) VALUES(?,?,?)",(actor,action,datetime.now(timezone.utc).isoformat()))


def decision(db, actor, token, action):
    eligible = {row[1] for row in candidates(db)}
    if token not in eligible:
        raise ValueError("Candidate needs three distinct source references and evidence hashes.")
    if action == "appeal":
        db.execute("INSERT OR IGNORE INTO holds VALUES(?)",(token,))
        db.execute("DELETE FROM votes WHERE token=?",(token,))
    elif action == "approve":
        if db.execute("SELECT 1 FROM holds WHERE token=?",(token,)).fetchone():
            raise ValueError("An appeal is open.")
        db.execute("INSERT OR IGNORE INTO votes VALUES(?,?)",(token,actor))
    elif action == "resolve":
        db.execute("DELETE FROM holds WHERE token=?",(token,))
    else:
        raise ValueError("Unknown action.")
    record(db,actor,action+" "+token)
    return db.execute("SELECT count(*) FROM votes WHERE token=?",(token,)).fetchone()[0]


def main():
    import argparse
    from graph.cases import open_cases
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["init","enroll","queue","approve","appeal","resolve","metrics"])
    parser.add_argument("--db",default="casework.sqlite3")
    parser.add_argument("--user",required=True)
    parser.add_argument("--new-user")
    parser.add_argument("--token")
    args=parser.parse_args()
    db=open_cases(args.db)
    db.executescript(TABLES)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            if args.action=="init":
                if db.execute("SELECT 1 FROM analysts").fetchone():
                    raise ValueError("An administrator already exists.")
                enroll(db,args.user,getpass.getpass("New admin password: "),"admin")
            else:
                role=authenticate(db,args.user,getpass.getpass("Password: "))
                if args.action in ("enroll","resolve") and role!="admin":
                    raise ValueError("Administrator required.")
                if args.action=="enroll":
                    enroll(db,args.new_user or "",getpass.getpass("New analyst password: "),"analyst")
                elif args.action=="queue":
                    for kind,token,count,_,first,last in candidates(db):
                        print(kind,token,count,first,last)
                elif args.action=="metrics":
                    print("Consented reports:",db.execute("SELECT COUNT(*) FROM reports").fetchone()[0])
                    print("Eligible candidate links:",len(candidates(db)))
                else:
                    total=decision(db,args.user,args.token,args.action)
                    print("Internal review:", "two reviewers approved" if total>=2 else "pending")
            record(db,args.user,args.action)
    except (ValueError,sqlite3.Error) as error:
        parser.exit(1,str(error)+"\n")
    finally:
        db.close()


if __name__=="__main__":
    main()
