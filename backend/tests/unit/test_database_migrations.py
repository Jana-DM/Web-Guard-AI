from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from app.config import get_settings
from app.database.base import Base
import app.models  # noqa: F401


def test_alembic_upgrade_schema_parity_and_downgrade(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "migration_test.db"
    db_url = f"sqlite:///{db_file}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    try:
        alembic_cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        command.upgrade(alembic_cfg, "head")

        engine = create_engine(db_url, connect_args={"check_same_thread": False})
        try:
            inspector = inspect(engine)
            actual_tables = set(inspector.get_table_names())
            expected_tables = set(Base.metadata.tables.keys())
            assert expected_tables.issubset(actual_tables)

            for table_name, table in Base.metadata.tables.items():
                actual_cols = {col["name"] for col in inspector.get_columns(table_name)}
                expected_cols = {col.name for col in table.columns}
                assert expected_cols == actual_cols

            with engine.connect() as conn:
                mc = MigrationContext.configure(conn)
                diff = compare_metadata(mc, Base.metadata)
                assert diff == []
        finally:
            engine.dispose()

        command.downgrade(alembic_cfg, "base")

        engine_after = create_engine(db_url, connect_args={"check_same_thread": False})
        try:
            remaining_tables = set(inspect(engine_after).get_table_names())
            assert not (set(Base.metadata.tables.keys()) & remaining_tables)
        finally:
            engine_after.dispose()
    finally:
        get_settings.cache_clear()
