FROM python:3.12-slim
WORKDIR /worker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY relay.py vault.py rules.py storage.py ./
USER 65532:65532
ENTRYPOINT ["python","-u","relay.py"]
