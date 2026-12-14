FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ledger ./ledger
COPY node ./node
CMD ["python", "-m", "node.main"]
