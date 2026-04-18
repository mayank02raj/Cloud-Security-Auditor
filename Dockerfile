FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
COPY cloud_auditor/ cloud_auditor/

RUN pip install --no-cache-dir -e .
RUN mkdir -p /app/output

VOLUME ["/app/output"]

ENTRYPOINT ["python", "-m", "cloud_auditor"]
CMD ["--help"]
