# Yieldpoint

Security boundary discovery, conflict analysis, and adversarial evaluation for AI agent harnesses.

Yieldpoint is built with zero mandatory third-party runtime dependencies (Python standard library only) and targets Python 3.10+.

## Installation

```bash
pip install -e .
```

Or run directly from source with `PYTHONPATH=src`:

```bash
PYTHONPATH=src python3 -m yieldpoint.cli --version
PYTHONPATH=src python3 -m yieldpoint.cli --help
```

## Package Layout

```text
src/yieldpoint/
├── __init__.py   # Package version and public domain model exports
├── models.py     # Strongly typed dataclasses, enums, and JSON serialization
└── cli.py        # CLI entry point (yieldpoint)
tests/
└── test_models.py
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
