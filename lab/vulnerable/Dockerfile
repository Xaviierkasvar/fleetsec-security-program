# Imagen base fijada por digest (no :latest). Gemela vulnerable: solo laboratorio.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
# uv fijado por versión y digest.
COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /usr/local/bin/uv
COPY requirements.txt ./
RUN uv pip install --system --no-cache --require-hashes -r requirements.txt
COPY app ./app
COPY documents /srv/documents
# Archivo "sensible" fuera de DOCUMENTS_DIR para demostrar el path traversal.
RUN echo 'SECRETO-LAB=flag-v06-path-traversal' > /srv/secret.txt && chmod 644 /srv/secret.txt
# Usuario sin privilegios (el defecto es de la app, no del contenedor).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin fleetsec
USER 10001
EXPOSE 8001
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8001/health')"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8001"]
