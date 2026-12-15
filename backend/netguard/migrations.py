"""Bring the database schema up to date with the Alembic migrations.

Without this a fresh install has no tables at all: the API answered its first request
with ``no such table``. ``create_app`` and the standalone worker call it on start-up.
"""

from __future__ import annotations

from pathlib import Path

from alembic.config import Config

from alembic import command
from netguard.config import Settings
from netguard.logging import get_logger

log = get_logger("migrations")


def _alembic_root() -> Path | None:
    """The directory holding ``alembic.ini`` and ``alembic/``: next to the package in a
    source checkout, or the working directory in the container image."""
    for base in (Path(__file__).resolve().parents[1], Path.cwd()):
        if (base / "alembic.ini").is_file() and (base / "alembic").is_dir():
            return base
    return None


def upgrade_database(settings: Settings) -> bool:
    """Run ``alembic upgrade head``. Returns False when migrations are disabled or missing."""
    if not settings.run_auto_migrate:
        return False
    root = _alembic_root()
    if root is None:
        log.warning("alembic migrations not found; skipping the schema upgrade")
        return False
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    command.upgrade(cfg, "head")
    log.info("database schema is up to date")
    return True
