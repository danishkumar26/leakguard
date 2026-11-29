FROM python:3.12-slim

COPY leakguard.py /leakguard.py

ENTRYPOINT ["python", "/leakguard.py"]
