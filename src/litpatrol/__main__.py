"""Entry point: PYTHONPATH=src python -m litpatrol run [--fixture|--live|--trap-pack DIR] [--dry-run]"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
