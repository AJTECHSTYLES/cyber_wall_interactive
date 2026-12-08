"""Run untrusted parsers only in prebuilt, disposable offline containers."""
import json
import subprocess
import tempfile
from pathlib import Path


def inspect_bytes(kind, data):
    if kind not in ("image","apk"):
        raise ValueError("Choose a screenshot or APK.")
    image = "shield-ocr" if kind=="image" else "shield-static"
    options = ["docker","run","--rm","--pull=never","--network","none","--read-only",
               "--cap-drop","ALL","--security-opt","no-new-privileges","--memory","384m",
               "--cpus","1","--pids-limit","32","--tmpfs","/tmp:rw,noexec,nosuid,size=48m"]
    try:
        with tempfile.TemporaryDirectory() as folder:
            if kind=="apk":
                path=Path(folder,"input.apk")
                path.write_bytes(data)
                options+=["--mount",f"type=bind,src={path},dst=/sample/input.apk,readonly"]
            result=subprocess.run(options+["-i",image],input=data if kind=="image" else b"",
                                  capture_output=True,timeout=25,check=True)
        return json.loads(result.stdout)
    except (OSError,subprocess.SubprocessError,ValueError) as exc:
        raise RuntimeError("Attachment check unavailable. Check Docker and the local worker image, or paste the message.") from exc
