FROM python:3.12-slim

WORKDIR /srv
ENV PYTHONPATH=/srv \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    GAS_DIR=/srv/google-apps-script \
    PORT=8080

COPY docker/requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir -r /srv/requirements.txt

COPY lightwell_catalog_api.py lightwell_osv_advisories.py /srv/
COPY google-apps-script /srv/google-apps-script
COPY docker/app /srv/app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT','8080'))"

CMD ["sh", "-c", "exec gunicorn -b 0.0.0.0:${PORT:-8080} -w 2 --timeout 180 app.server:app"]
