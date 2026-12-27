# DDoS Traffic Monitor
# Run: streamlit run dashboard.py

from io import BytesIO
import pandas as pd
import streamlit as st
from scapy.all import rdpcap, IP, TCP, UDP, ICMP

st.set_page_config(page_title="DDoS Traffic Monitor", layout="wide")
st.title("DDoS Traffic Monitor")
st.caption("Upload an authorized PCAP/PCAPNG capture for offline traffic analysis.")

limit = st.sidebar.slider("Alert if packets per second are above", 10, 2000, 300)
window = st.sidebar.slider("Window size (seconds)", 1, 10, 3)

uploaded_file = st.file_uploader(
    "Upload a packet capture file", type=["pcap", "pcapng"]
)

def analyze_capture(file_bytes, window_seconds, threshold):
    packets = rdpcap(BytesIO(file_bytes))
    ip_packets = [packet for packet in packets if IP in packet]
    if not ip_packets:
        return pd.DataFrame()

    first_ts = min(float(packet.time) for packet in ip_packets)
    last_ts = max(float(packet.time) for packet in ip_packets)
    duration = max(0.0, last_ts - first_ts)
    window_count = max(1, int(duration // window_seconds) + 1)
    rows = []

    for index in range(window_count):
        start = first_ts + index * window_seconds
        end = start + window_seconds
        selected = [
            packet for packet in ip_packets
            if start <= float(packet.time) < end
        ]
        count = len(selected)
        total_size = sum(len(packet) for packet in selected)
        rate = count / window_seconds
        rows.append({
            "window": index + 1,
            "time": pd.to_datetime(start, unit="s").strftime("%H:%M:%S"),
            "packets": count,
            "packets_per_sec": round(rate, 2),
            "avg_size": round(total_size / count, 2) if count else 0,
            "TCP": sum(TCP in packet for packet in selected),
            "UDP": sum(UDP in packet for packet in selected),
            "ICMP": sum(ICMP in packet for packet in selected),
            "status": "Suspicious" if rate > threshold else "Normal",
        })
    return pd.DataFrame(rows)

if uploaded_file is None:
    st.info("Upload a PCAP or PCAPNG file to begin.")
    st.markdown(
        "1. Choose an authorized capture file.\n"
        "2. Set the alert threshold and time-window size in the sidebar.\n"
        "3. Review the traffic charts, protocol counts, and alerts."
    )
else:
    try:
        with st.spinner("Analyzing capture..."):
            df = analyze_capture(uploaded_file.getvalue(), window, limit)

        if df.empty:
            st.warning("No IPv4 packets were found in this capture.")
        else:
            suspicious = int((df["status"] == "Suspicious").sum())
            st.subheader("Traffic summary")
            a, b, c, d = st.columns(4)
            a.metric("Total IP packets", f'{int(df["packets"].sum()):,}')
            b.metric("Peak packets/second", f'{df["packets_per_sec"].max():.2f}')
            c.metric("Average packet size", f'{df["avg_size"].mean():.2f} bytes')
            d.metric("Suspicious windows", suspicious)

            if suspicious:
                st.error(
                    f"{suspicious} window(s) exceeded {limit} packets per second."
                )
            else:
                st.success("No window exceeded the configured threshold.")

            st.subheader("Packets per second over time")
            st.line_chart(df, x="time", y="packets_per_sec")
            st.subheader("Protocol counts")
            st.bar_chart(df, x="time", y=["TCP", "UDP", "ICMP"])
            st.subheader("Detailed analysis")
            st.dataframe(df, use_container_width=True)

            st.download_button(
                "Download analysis as CSV",
                data=df.to_csv(index=False).encode("utf-8"),
                file_name="ddos_traffic_analysis.csv",
                mime="text/csv",
            )
    except Exception as error:
        st.error(f"Could not analyze this capture: {error}")
        st.info("Please check that the uploaded file is a valid PCAP/PCAPNG file.")
