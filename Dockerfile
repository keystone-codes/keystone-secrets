FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir uv \
    && uv sync --frozen --extra server --extra postgres --extra vault --no-dev \
    && uv pip install --system .

ENV PATH="/app/.venv/bin:$PATH"

ENTRYPOINT ["keystone-secrets"]
CMD ["serve"]