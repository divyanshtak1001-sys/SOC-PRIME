"""Programmatic helper to run Alembic migrations for SOC Prime."""

from pathlib import Path

from alembic.config import Config

from alembic import command


def run_migrations_to_head(db_url: str | None = None) -> None:
    """Run all Alembic migrations up to head.

    Args:
        db_url: Optional database URL override.
    """
    repo_root = Path(__file__).resolve().parent.parent.parent
    ini_path = repo_root / "alembic.ini"
    alembic_cfg = Config(str(ini_path))
    if db_url:
        alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")
