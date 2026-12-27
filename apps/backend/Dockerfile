ARG DEPS=locked
FROM python:3.13-slim AS locked
WORKDIR /srv
COPY requirements.txt requirements.lock .
RUN pip install --no-cache-dir -c requirements.lock -r requirements.txt && pip check
FROM zerotrace-backend:local AS offline
FROM ${DEPS} AS packages
FROM python:3.13-slim
WORKDIR /srv
COPY --from=packages /usr/local /usr/local
COPY requirements.lock .
RUN pip install --no-index --no-cache-dir -r requirements.lock && pip check
COPY . .
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001
