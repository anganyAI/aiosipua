.PHONY: rust-check peer interop install lint format typecheck test clean build-dist publish release

install:
	uv sync

lint:
	uv run ruff check src/ tests/

format:
	uv run ruff format src/ tests/
	uv run ruff check --fix src/ tests/

typecheck:
	uv run mypy src/

rust-check:
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo test --locked --workspace

export AIOSIPUA_TEST_PEER = $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)/debug/examples/loopback

peer:
	cargo build --locked --example loopback

interop: peer
	uv run --all-extras python -I -m pytest tests/test_native_interop.py -v

test: peer
	uv run --all-extras python -I -m pytest tests/ -v

clean:
	rm -rf dist/ build/ *.egg-info src/*.egg-info .mypy_cache .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +

build-dist: clean
	uv build

publish: build-dist
	uv publish --username __token__ --password "$$(grep password ~/.pypirc | head -1 | cut -d' ' -f3)"

release: rust-check lint typecheck test publish
