FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng tesseract-ocr-hin tesseract-ocr-mal python3-pil && rm -rf /var/lib/apt/lists/*
COPY ocr_worker.py /worker.py
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3","-IB","/worker.py"]
