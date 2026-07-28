FROM python:3.12-slim
WORKDIR /app
COPY ../../src/kuangmark11 /app/src/kuangmark11/
COPY receiver.py /app/
EXPOSE 8443
ENTRYPOINT ["python", "receiver.py"]
CMD ["--tokens", "/data/tokens.json", "--port", "8443", "--log", "/data/alerts.jsonl"]
