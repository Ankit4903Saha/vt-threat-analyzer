import streamlit as st
import pandas as pd
from app.vt_client import analyze_url, get_url_report, get_file_report_by_hash, vt_web_link
from app.utils import url_id_from_plain, parse_stats, verdict_from_stats, STATUS_BADGES
from app.db import init_db, insert_scan, fetch_recent

st.set_page_config(page_title="VirusTotal Threat Analyzer", page_icon="🛡️", layout="wide")

# Header
st.title("🛡️ VirusTotal Threat Analyzer")
st.caption("Analyze URLs and file hashes with VirusTotal v3 API (educational demo).")

# Sidebar info
with st.sidebar:
    st.header("About")
    st.write(
        "This app uses the VirusTotal v3 API to analyze submitted URLs and look up file hashes. "
        "Use ethically and respect API rate limits."
    )
    st.write("**Stack:** Python · Streamlit · Requests · SQLite")
    st.divider()
    st.write("Tip: On the free API plan, analyses may take a few seconds to complete.")

# DB init
init_db()

# Tabs
tab_url, tab_hash, tab_history = st.tabs(["🔗 URL Scan", "🔑 File Hash Lookup", "🗂️ History"])

# URL Scan
with tab_url:
    st.subheader("Scan a URL")
    url = st.text_input("Enter URL (e.g., https://example.com)")
    col_a, col_b = st.columns([1,1])
    with col_a:
        poll = st.checkbox("Wait for analysis result (poll)", value=True)
    with col_b:
        timeout_s = st.number_input("Polling timeout (seconds)", min_value=5, max_value=60, value=25, step=5)
    if st.button("Scan URL", type="primary", use_container_width=True):
        if not url.strip():
            st.warning("Please enter a URL.")
        else:
            with st.spinner("Submitting URL to VirusTotal..."):
                try:
                    analysis = analyze_url(url.strip(), poll=poll, timeout_s=timeout_s)
                except Exception as e:
                    st.error(f"API error: {e}")
                    st.stop()

            # Fetch URL object report for summary stats
            url_id = url_id_from_plain(url.strip())
            vt_link = vt_web_link("url", url_id)
            try:
                report = get_url_report(url_id)
                attrs = report.get("data", {}).get("attributes", {})
                stats = parse_stats(attrs.get("last_analysis_stats", {}))
                verdict = verdict_from_stats(stats)
            except Exception:
                stats = {"harmless": 0, "malicious": 0, "suspicious": 0, "undetected": 0, "timeout": 0}
                verdict = "undetected"

            # Save
            insert_scan({
                "input_type": "url",
                "input_value": url.strip(),
                "verdict": verdict,
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "harmless": stats["harmless"],
                "undetected": stats["undetected"],
                "timeout": stats["timeout"],
                "vt_link": vt_link
            })

            # Display
            st.success(f"Result: **{STATUS_BADGES.get(verdict, verdict)}**")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Malicious", stats["malicious"])
            c2.metric("Suspicious", stats["suspicious"])
            c3.metric("Harmless", stats["harmless"])
            c4.metric("Undetected", stats["undetected"])
            st.write(f"🔗 **VirusTotal report:** {vt_link}")

# Hash Lookup
with tab_hash:
    st.subheader("Check a File Hash (SHA256 / SHA1 / MD5)")
    h = st.text_input("Enter file hash (no spaces)")
    if st.button("Lookup Hash", type="primary", use_container_width=True):
        if not h.strip():
            st.warning("Please enter a hash.")
        else:
            with st.spinner("Querying VirusTotal..."):
                data, status = get_file_report_by_hash(h.strip())
            if status == 200 and data:
                attrs = data.get("data", {}).get("attributes", {})
                stats = parse_stats(attrs.get("last_analysis_stats", {}))
                verdict = verdict_from_stats(stats)
                vt_link = vt_web_link("file", h.strip())

                # Save
                insert_scan({
                    "input_type": "hash",
                    "input_value": h.strip(),
                    "verdict": verdict,
                    "malicious": stats["malicious"],
                    "suspicious": stats["suspicious"],
                    "harmless": stats["harmless"],
                    "undetected": stats["undetected"],
                    "timeout": stats["timeout"],
                    "vt_link": vt_link
                })

                st.success(f"Result: **{STATUS_BADGES.get(verdict, verdict)}**")
                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Malicious", stats["malicious"])
                c2.metric("Suspicious", stats["suspicious"])
                c3.metric("Harmless", stats["harmless"])
                c4.metric("Undetected", stats["undetected"])
                st.write(f"🔗 **VirusTotal report:** {vt_link}")

                vendors = attrs.get("last_analysis_results", {})
                flagged = [
                    {"engine": k, "category": v.get("category",""), "result": v.get("result","")}
                    for k, v in vendors.items() if v.get("category") in ("malicious","suspicious")
                ]
                if flagged:
                    st.markdown("**Vendors that flagged this hash:**")
                    df = pd.DataFrame(flagged).sort_values(by="category", ascending=False)
                    st.dataframe(df, use_container_width=True)
            else:
                st.error("Hash not found in VirusTotal (404) or API error. Try a different hash.")

# History
with tab_history:
    st.subheader("Recent Results (Local Cache)")
    rows = fetch_recent(limit=50)
    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True)
        st.download_button("Download CSV", data=df.to_csv(index=False), file_name="vt_history.csv", mime="text/csv")
    else:
        st.info("No scans yet. Your recent results will appear here.")
