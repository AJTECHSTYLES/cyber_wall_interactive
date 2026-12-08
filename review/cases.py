"""Local operator tool. Run python -m review.cases --help."""
import argparse
from pathlib import Path

from graph.cases import add_case, candidates, open_cases


def main():
    parser = argparse.ArgumentParser(description="Offline consented case review")
    parser.add_argument("--db", default="casework.sqlite3")
    actions = parser.add_subparsers(dest="action",required=True)
    add = actions.add_parser("add")
    add.add_argument("--file",required=True,type=Path)
    add.add_argument("--kind",choices=["upi","wallet","sha256"],required=True)
    add.add_argument("--indicator",required=True)
    add.add_argument("--source",required=True,help="Verified pseudonymous source reference")
    add.add_argument("--consent",action="store_true")
    actions.add_parser("candidates")
    drop = actions.add_parser("withdraw")
    drop.add_argument("report")
    args = parser.parse_args()
    db = open_cases(args.db)
    if args.action == "add":
        if args.file.stat().st_size > 32768:
            parser.error("Evidence text exceeds 32 KiB.")
        print(add_case(db,args.file.read_text(encoding="utf-8"),args.kind,args.indicator,args.source,args.consent))
    elif args.action == "withdraw":
        with db:
            print("Reports removed:",db.execute("DELETE FROM reports WHERE id=?",(args.report,)).rowcount)
    else:
        for kind, token, sources, evidence, first, last in candidates(db):
            print(f"{kind} {token[:12]} | {sources} sources | {evidence} messages | {first} to {last}")
    db.close()


if __name__ == "__main__":
    main()
