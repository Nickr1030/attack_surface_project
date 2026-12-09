from sqlmodel import Session, SQLModel, create_engine, select

import seed_demo_data
from models import Asset, Vulnerability
from risk_engine import calculate_risk


def test_seed_demo_data_is_idempotent_with_isolated_database(tmp_path, monkeypatch):
    test_engine = create_engine(f"sqlite:///{tmp_path / 'demo.db'}")
    monkeypatch.setattr(seed_demo_data, "engine", test_engine)
    monkeypatch.setattr(
        seed_demo_data,
        "init_db",
        lambda: SQLModel.metadata.create_all(test_engine),
    )

    first_run = seed_demo_data.seed_demo_data()
    second_run = seed_demo_data.seed_demo_data()

    with Session(test_engine) as session:
        assets = session.exec(select(Asset)).all()
        vulnerabilities = session.exec(select(Vulnerability)).all()

    assert first_run == {"assets_added": 1, "vulnerabilities_added": 1}
    assert second_run == {"assets_added": 0, "vulnerabilities_added": 0}
    assert len(assets) == 1
    assert assets[0].asset_name == "Cisco Edge Router"
    assert assets[0].vendor == "Cisco"
    assert assets[0].product == "IOS XE"
    assert assets[0].ip_address == "10.0.0.1"
    assert assets[0].criticality == "Critical"
    assert len(vulnerabilities) == 1
    assert vulnerabilities[0].cve_id == "CVE-2099-1001"
    assert vulnerabilities[0].vendor == "Cisco"
    assert vulnerabilities[0].product == "IOS XE"
    assert vulnerabilities[0].cvss_score == 9.8
    assert vulnerabilities[0].ransomware_flag is True
    assert vulnerabilities[0].date_added == "2026-12-08"
    assert "not a real vulnerability" in vulnerabilities[0].description
    assert calculate_risk(
        vulnerabilities[0].cvss_score,
        vulnerabilities[0].ransomware_flag,
        assets[0].criticality,
    ) == 19.8

    test_engine.dispose()
