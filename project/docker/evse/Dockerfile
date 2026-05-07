FROM ubuntu:22.04

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    POETRY_VIRTUALENVS_IN_PROJECT=true \
    POETRY_VERSION=1.3.2 \
    ISO15118_REPO_DIR=/opt/ext-switchev-iso15118

ARG EXT_SWITCHEV_REPO=https://github.com/EVerest/ext-switchev-iso15118.git
ARG EXT_SWITCHEV_REF=everest

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        git \
        iproute2 \
        make \
        netcat-openbsd \
        openssl \
        openjdk-17-jre-headless \
        python3 \
        python3-dev \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --upgrade pip \
    && python3 -m pip install "ocpp>=2.0.0" "poetry==${POETRY_VERSION}" "websockets>=13,<16"

RUN git clone --depth 1 --branch "${EXT_SWITCHEV_REF}" "${EXT_SWITCHEV_REPO}" "${ISO15118_REPO_DIR}"

COPY docker/common/patch_ext_switchev.py /tmp/patch_ext_switchev.py

WORKDIR ${ISO15118_REPO_DIR}

RUN chmod +x iso15118/shared/pki/create_certs.sh \
    && python3 /tmp/patch_ext_switchev.py "${ISO15118_REPO_DIR}" \
    && python3 -m compileall -q iso15118 \
    && (cd iso15118/shared/pki && ./create_certs.sh -v iso-2 && ./create_certs.sh -v iso-20) \
    && sed -i 's/python = "^3.9"/python = ">=3.10,<4.0"/' pyproject.toml \
    && grep 'python = ' pyproject.toml \
    && poetry config virtualenvs.in-project true \
    && poetry lock --no-update --no-interaction \
    && poetry install --only main --no-interaction --no-ansi \
    && poetry run python -m pip install aiofile python-dateutil \
    && rm -f /tmp/patch_ext_switchev.py

WORKDIR /app

COPY docker/evse/app/evse_client.py /app/evse_client.py
COPY docker/evse/app/evse_entrypoint.sh /app/evse_entrypoint.sh
COPY docker/evse/app/secc_launcher.sh /app/secc_launcher.sh

RUN chmod +x /app/evse_entrypoint.sh /app/secc_launcher.sh

CMD ["/app/evse_entrypoint.sh"]
