from datetime import datetime, timezone
from pathlib import Path

import pytest

from kqlhunt.hunts import load_hunts, load_tables

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 5, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="session")
def tables():
    return load_tables(ROOT / "data")


@pytest.fixture(scope="session")
def hunts():
    return load_hunts(ROOT / "hunts")
