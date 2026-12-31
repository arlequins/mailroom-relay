FROM python:3.12-slim
WORKDIR /worker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY relay.py vault.py rules.py storage.py aws_job.py cloud_job.py gmail_api.py forwarding.py mail_view.py mail_health.py ./
USER 65532:65532
ENTRYPOINT ["python","-u","cloud_job.py"]
