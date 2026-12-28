FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv
COPY imds.py ./
# Solo biblioteca estándar: sin dependencias que fijar.
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin imds
USER 10002
EXPOSE 80
CMD ["python","imds.py"]
