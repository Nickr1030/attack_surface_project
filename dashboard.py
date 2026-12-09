import streamlit as st
from sqlmodel import Session, select

from correlator import correlate_asset
from database import engine, init_db
from models import Asset, Vulnerability
from risk_engine import calculate_risk, classify_risk

st.set_page_config(
    page_title="Attack Surface Correlator",
    layout="wide",
)

st.title("Attack Surface Correlator")

init_db()

st.success("Dashboard Loaded Successfully")

st.header("Add an Asset")
with st.form("add_asset_form", clear_on_submit=True):
    asset_name_input = st.text_input("Asset name")
    vendor_input = st.text_input("Vendor")
    product_input = st.text_input("Product")
    ip_address_input = st.text_input("IP address")
    criticality_input = st.selectbox(
        "Criticality",
        ("Low", "Medium", "High", "Critical"),
    )
    submitted = st.form_submit_button("Add asset")

if submitted:
    asset_fields = (
        asset_name_input.strip(),
        vendor_input.strip(),
        product_input.strip(),
        ip_address_input.strip(),
    )
    if not all(asset_fields):
        st.error("Enter an asset name, vendor, product, and IP address.")
    else:
        with Session(engine) as session:
            session.add(
                Asset(
                    asset_name=asset_fields[0],
                    vendor=asset_fields[1],
                    product=asset_fields[2],
                    ip_address=asset_fields[3],
                    criticality=criticality_input,
                )
            )
            session.commit()
        st.success(f"Added {asset_fields[0]}.")

with Session(engine) as session:
    assets = session.exec(select(Asset)).all()
    vulnerabilities = session.exec(select(Vulnerability)).all()

search = st.text_input("Search Assets")
filtered_assets = [
    asset
    for asset in assets
    if search.lower() in asset.asset_name.lower()
]

col1, col2 = st.columns(2)

with col1:
    st.metric("Total Assets", len(assets))

with col2:
    st.metric("Total Vulnerabilities", len(vulnerabilities))

st.header("Assets")

for asset in filtered_assets:
    st.subheader(asset.asset_name)
    st.write(f"IP Address: {asset.ip_address}")
    st.write(f"Criticality: {asset.criticality}")

    matches = correlate_asset({"vendor": asset.vendor}, vulnerabilities)
    if matches:
        for vulnerability in matches:
            st.write(
                f"{vulnerability.cve_id} (CVSS {vulnerability.cvss_score})"
            )

        highest_cvss = max(
            matches,
            key=lambda vulnerability: vulnerability.cvss_score,
        ).cvss_score
        ransomware_exposure = any(
            vulnerability.ransomware_flag for vulnerability in matches
        )
        score = calculate_risk(
            highest_cvss,
            ransomware_exposure,
            asset.criticality,
        )
    else:
        st.write("No matching known exploited vulnerabilities found.")
        highest_cvss = None
        ransomware_exposure = False
        score = 0
    severity = classify_risk(score)

    st.write(f"Risk Score: {score}")
    if severity == "CRITICAL":
        st.error(f"Severity: {severity}")
    elif severity == "HIGH":
        st.warning(f"Severity: {severity}")
    else:
        st.info(f"Severity: {severity}")

    with st.expander("Risk assessment JSON"):
        st.json(
            {
                "asset_id": asset.id,
                "asset_name": asset.asset_name,
                "ip_address": asset.ip_address,
                "criticality": asset.criticality,
                "vulnerability_count": len(matches),
                "highest_cvss": highest_cvss,
                "ransomware_exposure": ransomware_exposure,
                "risk_score": score,
                "severity": severity,
            }
        )
