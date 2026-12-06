import os

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker


def _database_url():
    url = os.getenv("DATABASE_URL")
    if url:
        # Neon and other hosted PostgreSQL providers commonly supply postgres:// URLs.
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+psycopg://", 1)
        elif url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+psycopg://", 1)
        return url

    # Vercel's deployment filesystem is read-only. /tmp is writable but ephemeral.
    if os.getenv("VERCEL"):
        return "sqlite:////tmp/cti.db"

    # Preserve the existing local-development SQLite behavior.
    return "sqlite:///./cti.db"


SQLALCHEMY_DATABASE_URL = _database_url()
IS_SQLITE = SQLALCHEMY_DATABASE_URL.startswith("sqlite")
IS_PERSISTENT = not (IS_SQLITE and os.getenv("VERCEL"))

engine_options = {"pool_pre_ping": True}
if IS_SQLITE:
    engine_options["connect_args"] = {"check_same_thread": False}
else:
    # Keep a small per-instance pool for serverless execution.
    engine_options.update({"pool_size": 1, "max_overflow": 0, "pool_recycle": 300})

engine = create_engine(SQLALCHEMY_DATABASE_URL, **engine_options)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
