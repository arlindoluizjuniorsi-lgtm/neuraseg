FROM python:3.12-slim

# curl só pra o healthcheck do compose -- nada mais além do runtime Python.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/neuraseg

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN mkdir -p /opt/neuraseg/data

# Fica como root DENTRO do container de propósito -- o volume ./data é
# montado do host, e um usuário não-root aqui esbarra em permissão toda
# vez que o dono do diretório no host não bate com o uid interno (é
# exatamente esse tipo de atrito que esse instalador existe pra evitar).
# O isolamento de verdade é o container em si, não esse usuário.
WORKDIR /opt/neuraseg/app
EXPOSE 8100
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8100/login || exit 1

CMD ["python", "wsgi.py"]
