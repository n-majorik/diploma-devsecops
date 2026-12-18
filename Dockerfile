FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --gid 10001 flaskr && useradd --uid 10001 --gid flaskr --no-create-home flaskr \
    && install -d -o flaskr -g flaskr /data /app/instance
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY flaskr/ flaskr/
COPY wsgi.py LICENSE.txt ./
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "--access-logfile", "-", "wsgi:app"]
