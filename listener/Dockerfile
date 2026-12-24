# 승인 수신기 이미지. 저장소 루트에서 만든다:  docker build -f listener/Dockerfile -t incidentops-listener .
FROM python:3.14-slim
WORKDIR /app
COPY listener/requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt
COPY lambdas/approval_executor/approver ./approver
COPY listener/iolistener ./iolistener
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-m", "iolistener"]
