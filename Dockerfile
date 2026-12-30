# Container image of the webposture MCP server (`webposture mcp`).
#
# The server communicates over standard input and output and opens no port:
#
#   docker build -t webposture-mcp .
#   docker run -i --rm webposture-mcp
#
# What the tools can reach from inside a container is set out in docs/mcp.md
# ("Running in a container").

FROM python:3.13-slim AS build

# uv installs the dependency versions recorded in uv.lock, which are the versions the
# tests ran against. No other version is resolved at build time.
RUN pip install --no-cache-dir uv==0.11.32

ENV UV_PROJECT_ENVIRONMENT=/opt/webposture \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1

WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra mcp --no-editable


FROM python:3.13-slim

# The server needs no root right. The verification record and the scan log are kept in
# the home directory of this account (WEBPOSTURE_HOME, by default ~/.webposture).
RUN useradd --create-home --uid 10001 webposture \
    && install -d -o webposture -g webposture -m 700 /home/webposture/.webposture

COPY --from=build /opt/webposture /opt/webposture
ENV PATH="/opt/webposture/bin:${PATH}" \
    PYTHONUNBUFFERED=1

USER webposture
WORKDIR /home/webposture

ENTRYPOINT ["webposture", "mcp"]
