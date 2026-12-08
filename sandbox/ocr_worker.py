"""Only run inside the offline OCR container. Read one input, emit editable text."""
import io
import json
import subprocess
import sys
from PIL import Image

Image.MAX_IMAGE_PIXELS = 8000000

def extract(data):
    image=Image.open(io.BytesIO(data),formats=("PNG","JPEG"))
    if image.width*image.height>8000000 or getattr(image,"n_frames",1)!=1:
        raise ValueError("Choose a smaller single-frame image.")
    image=image.convert("RGB")
    image.thumbnail((2200,2200))
    image.save("/tmp/ocr.png")
    read=subprocess.run(["tesseract","/tmp/ocr.png","stdout","-l","eng+hin+mal"],capture_output=True,timeout=15,check=True)
    return read.stdout.decode("utf-8")[:8000]

if __name__=="__main__":
    raw=sys.stdin.buffer.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:sys.exit(2)
    print(json.dumps({"text":extract(raw)}))
