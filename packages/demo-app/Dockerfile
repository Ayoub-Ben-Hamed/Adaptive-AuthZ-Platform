# Demo app image. Build from the repository root: docker compose --profile apps build demo
# Lab mode does not apply inside the container: the browser's connection arrives from Docker's gateway,
# not from loopback. Use `uv run authz-demo serve` for the lab (docs/modules/05-pep-demo-app).
FROM astral/uv:0.13.10 AS uv

FROM python:3.14.10-slim-trixie AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY packages ./packages
RUN uv sync --frozen --no-dev --no-editable --package authz-demo

FROM python:3.14.10-slim-trixie
RUN useradd --system --uid 10001 --no-create-home demo
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER demo
EXPOSE 8081
CMD ["authz-demo", "serve", "--host", "0.0.0.0", "--port", "8081"]
