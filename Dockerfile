FROM python:3.12-slim
WORKDIR /app
RUN groupadd --gid 10001 signsecure && useradd --uid 10001 --gid 10001 --create-home signsecure
COPY SignSecure-v7-PostgreSQL/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=10001:10001 SignSecure-v7-PostgreSQL/ ./
USER signsecure
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)"
CMD ["python","-m","streamlit","run","app.py","--server.address=0.0.0.0","--server.port=8501"]
