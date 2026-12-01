# syntax=docker/dockerfile:1

ARG PYTHON_IMAGE=python:3.13-slim-bookworm

FROM ${PYTHON_IMAGE} AS tooling

RUN apt-get update \
    && apt-get install --yes --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/1337/.venv \
    FUZZY1337_RUNTIME_WHEELHOUSE=/opt/1337/runtime-wheels

RUN groupadd --gid 1337 workbench \
    && useradd --create-home --gid workbench --shell /usr/sbin/nologin --uid 1337 workbench

WORKDIR /workspace

RUN python -m pip install --no-cache-dir uv==0.11.33

COPY pyproject.toml uv.lock README.md LICENSE ./

RUN uv sync --locked --extra dev --no-install-project \
    && mkdir -p /opt/1337/runtime-wheels \
    && uv export --locked --no-dev --no-emit-project --format requirements.txt \
        --output-file /opt/1337/runtime-wheels/requirements.txt \
    && python -m pip download --only-binary=:all: --require-hashes \
        --dest /opt/1337/runtime-wheels \
        --requirement /opt/1337/runtime-wheels/requirements.txt

COPY .gitignore AGENTS.md CHANGELOG.md DEVELOPMENT_PROTOCOL.md SECURITY.md ./
COPY contracts ./contracts
COPY docs ./docs
COPY src ./src
COPY tests ./tests
COPY tools ./tools

RUN uv sync --locked --extra dev \
    && chown --recursive workbench:workbench /opt/1337 /workspace

USER workbench

ENTRYPOINT ["uv", "run", "--locked", "--no-sync", "--extra", "dev"]
CMD ["1337", "--help"]

FROM tooling AS saved-workspace

RUN /opt/1337/.venv/bin/python -m build --no-isolation --outdir /tmp/m3-dist \
    && uv pip install --offline --no-index --no-deps --reinstall \
        --python /opt/1337/.venv/bin/python /tmp/m3-dist/*.whl \
    && /opt/1337/.venv/bin/python -I -c "import pathlib, sys, fuzzy1337; assert pathlib.Path(fuzzy1337.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())" \
    && rm -r /tmp/m3-dist

FROM tooling AS development

COPY --chown=workbench:workbench .dockerignore .gitattributes Dockerfile compose.yaml ./
COPY --chown=workbench:workbench CODE_OF_CONDUCT.md CONTRIBUTING.md _config.yml index.md llms.txt sitemap.xml ./
COPY --chown=workbench:workbench .github ./.github
COPY --chown=workbench:workbench _layouts ./_layouts
COPY --chown=workbench:workbench guide ./guide
COPY --chown=workbench:workbench prompts ./prompts
COPY --chown=workbench:workbench ru ./ru
COPY --chown=workbench:workbench static ./static
COPY --chown=workbench:workbench zh-cn ./zh-cn
