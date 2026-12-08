import os
from pathlib import Path
from verify.evidence import Snapshot


def enrich(result):
    path=os.environ.get("SCAM_SHIELD_FEED")
    result["verification"]={"status":"No local reputation snapshot configured.","matches":[]}
    if not path:
        return result
    try:
        snapshot=Snapshot(Path(path))
        matches=[{"type":kind,"source":item.source,"observation":item.observation,
                  "expires":item.expires.isoformat()}
                 for kind,values in result["identifiers"].items()
                 for value in values for item in snapshot.lookup(kind,value)]
    except (ValueError,KeyError,OSError):
        result["verification"]["status"]="Snapshot unavailable. Verify through an official channel."
        return result
    result["verification"]={"status":"Current snapshot matches found." if matches else "No current match in the configured snapshot.","matches":matches}
    if matches and not result["flags"]:
        result["verdict"]="Unsure"
    return result
