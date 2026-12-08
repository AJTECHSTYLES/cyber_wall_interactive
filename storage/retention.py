"""Preview or apply expiry to local casework reports."""
import argparse
from datetime import datetime,timedelta,timezone
from graph.cases import open_cases


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--db",default="casework.sqlite3")
    parser.add_argument("--days",type=int,default=90)
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    if args.days<1:parser.error("Retention must be at least one day.")
    db=open_cases(args.db)
    cutoff=(datetime.now(timezone.utc)-timedelta(days=args.days)).isoformat()
    with db:
        count=db.execute("SELECT count(*) FROM reports WHERE created<?",(cutoff,)).fetchone()[0]
        if args.apply:db.execute("DELETE FROM reports WHERE created<?",(cutoff,))
    print("Expired reports:",count,"| Applied:",args.apply)
    db.close()


if __name__=="__main__":
    main()
