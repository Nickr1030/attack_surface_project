from pathlib import Path

from sqlmodel import SQLModel, create_engine

import models


DATABASE_PATH = Path(__file__).resolve().parent / "data" / "attack_surface.db"
DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"


def create_database_engine(database_path: Path):
    database_path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(
        f"sqlite:///{database_path.as_posix()}",
        echo=False,
    )


engine = create_database_engine(DATABASE_PATH)


def init_db(database_engine=None):
    if database_engine is None:
        database_engine = engine
    SQLModel.metadata.create_all(database_engine)