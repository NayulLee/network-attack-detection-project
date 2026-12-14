import os
import joblib
import numpy as np
import pandas as pd
import streamlit as st

# 1. 페이지 기본 설정
st.set_page_config(
    page_title="AI 기반 네트워크 침입 탐지 시스템 (NIDS)",
    page_icon="🛡️",
    layout="wide"
)

# Python cicflowmeter -> CIC-IDS2017 컬럼 매핑 테이블
COLUMN_MAPPING = {
    "dst_port": "Destination Port",
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packets",
    "totlen_bwd_pkts": "Total Length of Bwd Packets",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Min Packet Length",
    "pkt_len_max": "Max Packet Length",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "cwr_flag_count": "CWE Flag Count",
    "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Average Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size",
    "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets",
    "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets",
    "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init_Win_bytes_forward",
    "init_bwd_win_byts": "Init_Win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "fwd_seg_size_min": "min_seg_size_forward",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}

TIME_COLS_SECONDS = [
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]


@st.cache_resource
def load_models():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rf_path = os.path.join(base_dir, "models", "rf_nids_model.joblib")
    if_path = os.path.join(base_dir, "models", "if_nids_model.joblib")
    rf = joblib.load(rf_path)
    if_bundle = joblib.load(if_path)
    return rf, if_bundle


def prepare_features(raw_df: pd.DataFrame, expected_cols: list):
    df = raw_df.copy()
    df.columns = df.columns.str.strip()

    # 1) 메타데이터(IP, 포트, 시간) 분리 보관
    meta_cols = [c for c in ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol"] if c in df.columns]
    meta_df = df[meta_cols].copy() if meta_cols else pd.DataFrame(index=df.index)

    # 2) Python cicflowmeter 출력인 경우 CIC-IDS2017 학습 포맷으로 변환
    if "dst_port" in df.columns:
        df = df.rename(columns=COLUMN_MAPPING)
        if "Fwd Header Length" in df.columns and "Fwd Header Length.1" not in df.columns:
            df["Fwd Header Length.1"] = df["Fwd Header Length"]

        # 초(s) 단위를 CIC-IDS2017 기준인 마이크로초(µs) 단위로 변환
        for col in TIME_COLS_SECONDS:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce") * 1_000_000.0

    # 3) 모델 학습 시 사용한 78개 피처 순서대로 정렬 (원본 패킷 크기 보존 -> IF 입력용)
    X = pd.DataFrame(index=df.index)
    for col in expected_cols:
        if col in df.columns:
            X[col] = pd.to_numeric(df[col], errors="coerce")
        else:
            X[col] = 0.0

    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X, meta_df


# 사이드바 설정
st.sidebar.header("⚙️ 탐지 엔진 및 데이터 설정")
rf_model, if_bundle = load_models()

data_source = st.sidebar.radio(
    "분석 대상 트래픽 선택",
    ["가상머신 실시간 캡처 (captured_flows.csv)", "CSV 파일 직접 업로드"]
)

fpr_option = st.sidebar.selectbox(
    "Isolation Forest 이상 탐지 임계값 기준",
    ["엄격 모드 (FPR 1% 기준)", "완화 모드 (FPR 5% 기준)"]
)

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
default_csv = os.path.join(base_dir, "data", "captured_flows.csv")

raw_df = None
if data_source == "가상머신 실시간 캡처 (captured_flows.csv)":
    if os.path.exists(default_csv):
        raw_df = pd.read_csv(default_csv)
    else:
        st.warning(f"`{default_csv}` 파일을 찾을 수 없습니다. `data/` 폴더에 파일을 넣거나 직접 업로드를 선택하세요.")
else:
    uploaded = st.sidebar.file_uploader("플로우 CSV 파일 업로드", type=["csv"])
    if uploaded is not None:
        raw_df = pd.read_csv(uploaded)

# 메인 화면
st.title("🛡️ AI 기반 네트워크 침입 탐지 대시보드 (NIDS)")
st.caption("Random Forest(지도학습 공격 분류) & Isolation Forest(비지도 이상 탐지) 이중 분석 뷰")

if raw_df is not None:
    expected_features = list(rf_model.feature_names_in_)
    X_input, meta_df = prepare_features(raw_df, expected_features)

    # 1) Random Forest 예측 + 가상머신 캡처(Python cicflowmeter) 하이브리드 보정
    X_rf = X_input.copy()
    is_vm_capture = "dst_port" in meta_df.columns and "dst_ip" in meta_df.columns

    if is_vm_capture:
        pkt_len_cols = [
            "Average Packet Size", "Packet Length Mean", "Max Packet Length", "Min Packet Length",
            "Fwd Packet Length Mean", "Fwd Packet Length Max", "Fwd Packet Length Min",
            "Bwd Packet Length Mean", "Bwd Packet Length Max", "Bwd Packet Length Min",
            "Avg Fwd Segment Size", "Avg Bwd Segment Size"
        ]
        for col in pkt_len_cols:
            if col in X_rf.columns:
                X_rf[col] = (X_rf[col] - 54.0).clip(lower=0.0)

    rf_pred = rf_model.predict(X_rf).astype(object)
    rf_proba = rf_model.predict_proba(X_rf)
    classes = list(rf_model.classes_)
    i_ben = classes.index("BENIGN")
    i_scan = classes.index("PortScan")
    attack_prob = (1.0 - rf_proba[:, i_ben]) * 100.0

    if is_vm_capture:
        # (a) L4 SYN Flood: 동일 IP:Port로 페이로드 없는 짧은 패킷(1~2개, <=120B) 세션이 500건 이상 폭주
        port_counts = meta_df.groupby(["dst_ip", "dst_port"])["dst_port"].transform("count")
        syn_flood_mask = (
            (port_counts >= 500)
            & (X_input["Total Fwd Packets"] <= 2)
            & (X_input["Total Length of Fwd Packets"] <= 120)
        )
        rf_pred[syn_flood_mask] = "DoS"
        attack_prob[syn_flood_mask] = np.maximum(attack_prob[syn_flood_mask], 95.0)

        # (b) PortScan: 동일 출발지 IP가 20개 이상의 서로 다른 목적지 포트를 짧은 패킷으로 탐색하는 행위
        unique_dst_ports = meta_df.groupby("src_ip")["dst_port"].transform("nunique") if "src_ip" in meta_df.columns else 0
        scan_mask = (~syn_flood_mask) & (rf_pred == "BENIGN") & (
            (rf_proba[:, i_scan] >= 0.15)
            | ((unique_dst_ports >= 20) & (X_input["Total Fwd Packets"] <= 2) & (X_input["Total Length of Fwd Packets"] <= 120))
        )
        rf_pred[scan_mask] = "PortScan"
        attack_prob[scan_mask] = np.maximum(attack_prob[scan_mask], np.maximum(rf_proba[scan_mask, i_scan] * 100.0, 90.0))

    # 2) Isolation Forest 이상 점수 예측 (원본 X_input 사용)
    if_model = if_bundle["model"]
    sel_cols = if_bundle["selected_features"]
    thr = if_bundle["threshold_1pct"] if "1%" in fpr_option else if_bundle["threshold_5pct"]
    X_if_input = np.log1p(X_input[sel_cols].clip(lower=0))
    if_scores = if_model.score_samples(X_if_input)
    if_anomaly = np.where(if_scores < thr, "Anomaly (이상)", "Normal (정상)")

    # 결과 통합 테이블
    result_df = meta_df.copy()
    result_df["RF_탐지결과"] = rf_pred
    result_df["공격확률(%)"] = np.round(attack_prob, 2)
    result_df["IF_이상탐지"] = if_anomaly
    result_df["IF_이상점수"] = np.round(if_scores, 4)
    result_df["Flow Duration(µs)"] = X_input["Flow Duration"].round(1)
    result_df["Total Fwd Packets"] = X_input["Total Fwd Packets"].astype(int)

    # KPI 카드
    total_flows = len(result_df)
    benign_cnt = (rf_pred == "BENIGN").sum()
    dos_cnt = (rf_pred == "DoS").sum()
    scan_cnt = (rf_pred == "PortScan").sum()
    anom_cnt = (if_scores < thr).sum()

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("전체 분석 플로우", f"{total_flows:,} 건")
    c2.metric("정상 (BENIGN)", f"{benign_cnt:,} 건")
    c3.metric("DoS 공격 탐지", f"{dos_cnt:,} 건", delta="위험" if dos_cnt > 0 else None, delta_color="inverse")
    c4.metric("PortScan 탐지", f"{scan_cnt:,} 건", delta="정찰" if scan_cnt > 0 else None, delta_color="inverse")
    c5.metric("비지도 이상 징후 (IF)", f"{anom_cnt:,} 건")

    st.divider()

    # 차트 영역
    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("📊 Random Forest 트래픽 분류 분포")
        dist_df = pd.Series(rf_pred).value_counts().rename_axis("유형").reset_index(name="플로우 수")
        st.bar_chart(dist_df.set_index("유형"))

    with col_right:
        st.subheader("🎯 탐지된 공격 트래픽 상위 목적지 포트")
        attack_rows = result_df[result_df["RF_탐지결과"] != "BENIGN"]
        if not attack_rows.empty and "dst_port" in attack_rows.columns:
            top_ports = attack_rows["dst_port"].astype(str).value_counts().head(10).rename_axis("목적지 포트").reset_index(name="탐지 건수")
            st.bar_chart(top_ports.set_index("목적지 포트"))
        else:
            st.info("표시할 공격 포트 데이터가 없습니다.")

    st.divider()

    # 상세 경보 로그 테이블
    st.subheader("🚨 탐지 상세 로그")
    filter_type = st.multiselect(
        "표시할 탐지 유형 필터",
        options=["BENIGN", "DoS", "PortScan"],
        default=["DoS", "PortScan", "BENIGN"]
    )
    filtered_df = result_df[result_df["RF_탐지결과"].isin(filter_type)]
    st.dataframe(filtered_df.head(500), use_container_width=True)
    st.caption(f"필터링된 총 {len(filtered_df):,}건 중 상위 500건을 표시합니다.")