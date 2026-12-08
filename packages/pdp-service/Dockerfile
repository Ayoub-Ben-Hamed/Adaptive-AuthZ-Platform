# PDP image. Build from the repository root: docker compose --profile apps build pdp
# Two stages: uv resolves the workspace from uv.lock into /opt/venv; the runtime image gets only the venv,
# the migrations and the seed, and runs as an unprivileged user.
FROM astral/uv:0.13.10 AS uv

FROM python:3.14.10-slim-trixie AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY packages ./packages
RUN uv sync --frozen --no-dev --no-editable --package authz-pdp

FROM python:3.14.10-slim-trixie
RUN useradd --system --uid 10001 --no-create-home authz
COPY --from=build /opt/venv /opt/venv
COPY packages/pdp-service/alembic.ini /app/alembic.ini
COPY packages/pdp-service/migrations /app/migrations
COPY packages/pdp-service/seed /app/seed
COPY tests/fixtures/policy-scenarios.json /app/fixtures/policy-scenarios.json
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AUTHZ_SEED_DIR=/app/seed AUTHZ_ALEMBIC_INI=/app/alembic.ini \n    AUTHZ_POLICY_SCENARIOS=/app/fixtures/policy-scenarios.json
WORKDIR /app
USER authz
EXPOSE 8080
# As the owner: migrate to the Alembic head and create the runtime login; then serve as that login
# (proxy headers off: see authz_pdp/cli.py).
CMD ["sh", "-c", "alembic -c /app/alembic.ini upgrade head && authz-pdp db-user && exec authz-pdp serve --host 0.0.0.0 --port 8080"]
