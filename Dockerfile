FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin devoperator \
    && install -d -o devoperator -g devoperator -m 700 /home/devoperator/keys /home/devoperator/model-gateway

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY devoperator ./devoperator
COPY docker/app-entrypoint.sh /usr/local/bin/devoperator-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/devoperator-entrypoint \
    && chmod 755 /usr/local/bin/devoperator-entrypoint

USER devoperator
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/devoperator-entrypoint"]
CMD ["python", "-m", "devoperator", "--host", "0.0.0.0"]
