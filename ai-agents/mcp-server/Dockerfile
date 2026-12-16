FROM python:3.12-slim
WORKDIR /app
COPY --chmod=0644 requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chmod=0644 server.py .
USER 65532
CMD ["python", "server.py"]
