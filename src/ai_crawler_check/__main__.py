"""Allow execution via `python -m ai_crawler_check`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
