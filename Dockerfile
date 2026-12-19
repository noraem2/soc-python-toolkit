FROM docker.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY src ./src
RUN pip install . && rm -rf build src

COPY sample_data ./sample_data

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin soc
USER 10001

CMD ["soc-analyze", "sample_data/auth.log"]
