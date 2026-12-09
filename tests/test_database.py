from sqlmodel import Session, select

from database import create_database_engine, init_db
from models import Asset, Vulnerability


def test_init_db_creates_missing_sqlite_parent_directory(tmp_path):
    database_path = tmp_path / "nested" / "data" / "test.db"
    test_engine = create_database_engine(database_path)

    try:
        init_db(test_engine)

        assert database_path.exists()
        with Session(test_engine) as session:
            assert session.exec(select(Asset)).all() == []
            assert session.exec(select(Vulnerability)).all() == []
    finally:
        test_engine.dispose()
