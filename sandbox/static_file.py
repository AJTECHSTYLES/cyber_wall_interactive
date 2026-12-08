"""Offline static inventory. Never extracts files or executes submitted code."""
import hashlib
import json
import zipfile
from pathlib import Path


def inventory(path):
    if path.stat().st_size>16*1024*1024:
        raise ValueError("File exceeds 16 MiB.")
    raw=path.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    with zipfile.ZipFile(path) as archive:
        entries=archive.infolist()
        if len(entries)>4096 or sum(i.file_size for i in entries)>128*1024*1024:
            raise ValueError("Archive exceeds inventory limits.")
        names=set(archive.namelist())
    return {"sha256":digest,"manifest_present":"AndroidManifest.xml" in names,
            "dex_entries":sum(n.endswith(".dex") for n in names),"entries":len(entries),
            "verdict":"Unsure","scope":"Archive structure only. File reputation is unverified."}


if __name__=="__main__":
    print(json.dumps(inventory(Path("/sample/input.apk"))))
