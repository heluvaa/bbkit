#!/usr/bin/env python3
"""Allow `python -m bbkit` and the `bbkit` console script."""

from .cli import app

if __name__ == "__main__":
    app()
