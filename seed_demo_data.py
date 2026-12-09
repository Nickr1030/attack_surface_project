from pathlib import Path

from sqlmodel import Session, select

from database import engine, init_db
from models import Asset, Vulnerability


def seed_demo_data():
    init_db()

    with Session(engine) as session:
        asset_exists = session.exec(
            select(Asset).where(Asset.asset_name == "Cisco Edge Router")
        ).first()
        vulnerability_exists = session.exec(
            select(Vulnerability).where(Vulnerability.cve_id == "CVE-2099-1001")
        ).first()

        if asset_exists is None:
            session.add(
                Asset(
                    asset_name="Cisco Edge Router",
                    vendor="Cisco",
                    product="IOS XE",
                    ip_address="10.0.0.1",
                    criticality="Critical",
                )
            )

        if vulnerability_exists is None:
            session.add(
                Vulnerability(
                    cve_id="CVE-2099-1001",
                    vendor="Cisco",
                    product="IOS XE",
                    description=(
                        "Synthetic demo data only; this is not a real vulnerability."
                    ),
                    ransomware_flag=True,
                    date_added="2026-12-08",
                    cvss_score=9.8,
                )
            )

        session.commit()

    return {
        "assets_added": int(asset_exists is None),
        "vulnerabilities_added": int(vulnerability_exists is None),
    }


def main():
    Path("data").mkdir(parents=True, exist_ok=True)
    counts = seed_demo_data()
    print(
        "Demo seed complete: "
        f"{counts['assets_added']} asset(s) added, "
        f"{counts['vulnerabilities_added']} vulnerability(ies) added."
    )


if __name__ == "__main__":
    main()
