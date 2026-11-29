.PHONY: test build verify clean

test:
	python -m unittest discover -s tests -v

build:
	python -m build

verify:
	python -m compileall -q rovnaki
	python -m unittest discover -s tests

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

release:
	python -m build
	cd dist && sha256sum rovnaki-* > SHA256SUMS
