install:
    uv sync --locked

dev:
    uv run --group packaging python scripts/build_macos.py --no-dmg
    open dist/KeePassMac.app

test:
    uv run pytest

lint:
    uv run ruff check .

format:
    uv run ruff format .

app:
    uv run --group packaging python scripts/build_macos.py
