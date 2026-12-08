FROM python:3.12-slim
COPY static_file.py /worker.py
USER 65532:65532
ENTRYPOINT ["python","-I","-B","/worker.py"]
