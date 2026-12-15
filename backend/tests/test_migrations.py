"""The schema a fresh install gets from the migrations must match the ORM models."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, inspect

from netguard import models  # noqa: F401  (register tables on Base.metadata)
from netguard.config import Settings
from netguard.db import Base
from netguard.migrations import upgrade_database


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    """A settings object pointing at an empty SQLite file, with auto-migration switched on."""
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    monkeypatch.setenv("NETGUARD_DATABASE_URL", url)
    monkeypatch.setenv("NETGUARD_AUTO_MIGRATE", "true")
    from netguard import config

    config.get_settings.cache_clear()
    yield Settings(), url
    config.get_settings.cache_clear()


def test_upgrade_creates_every_model_table(fresh):
    settings, url = fresh
    assert upgrade_database(settings) is True
    insp = inspect(create_engine(url))
    tables = set(insp.get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)


def test_migrated_columns_match_the_models(fresh):
    settings, url = fresh
    upgrade_database(settings)
    insp = inspect(create_engine(url))
    for name, table in Base.metadata.tables.items():
        have = {c["name"] for c in insp.get_columns(name)}
        want = {c.name for c in table.columns}
        assert have == want, f"{name}: migrations and models disagree"


def test_upgrade_twice_is_harmless(fresh):
    settings, _ = fresh
    assert upgrade_database(settings) is True
    assert upgrade_database(settings) is True


def test_auto_migrate_is_off_in_the_test_environment(monkeypatch):
    monkeypatch.setenv("NETGUARD_ENV", "test")
    monkeypatch.delenv("NETGUARD_AUTO_MIGRATE", raising=False)
    assert Settings().run_auto_migrate is False
    assert upgrade_database(Settings()) is False
    monkeypatch.setenv("NETGUARD_ENV", "production")
    assert Settings().run_auto_migrate is True
