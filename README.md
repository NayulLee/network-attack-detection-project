# 네트워크 공격 트래픽 분석 및 탐지 (NIDS)

포트 스캔(Port Scan) 및 DoS 공격 트래픽이 정상(BENIGN) 트래픽과 통계적으로 어떻게 다른지 분석하고, 지도학습(Random Forest)과 비지도 이상 탐지(Isolation Forest) 모델을 구축·비교한 뒤 Streamlit 대시보드로 구현한 네트워크 침입 탐지(NIDS) 프로젝트입니다.

---

## 분석 질문

1. **특징 차이:** 정상 트래픽과 공격 트래픽(DoS, Port Scan)은 어떤 플로우 통계 특징에서 차이가 나는가?
2. **지도학습 성능:** 공격 라벨을 학습한 Random Forest는 낮은 오탐률(FPR) 조건에서 공격을 얼마나 정확하게 탐지하는가?
3. **비지도학습 한계 및 의의:** 공격 정답 없이 정상 데이터만 학습한 Isolation Forest는 어떤 탐지 특성과 한계를 보이는가?
4. **실전 환경 검증:** 격리된 가상머신 환경에서 직접 생성한 패킷을 변환해 투입했을 때 어떤 현상이 발생하는가?

---

## 진행 상황

- [x] **1단계:** 데이터 전처리, 탐색적 데이터 분석(EDA), Random Forest 분류 및 임계값·세부 공격별 검증
- [x] **2단계:** 정상 트래픽 기반 Isolation Forest 구축 및 동일 기준(FPR 1%, 5%) 성능 비교 분석
- [x] **3단계:** 격리된 가상머신(Kali Linux ↔ Ubuntu) 패킷 생성·수집, CICFlowMeter 특징 추출, Streamlit 탐지 대시보드 구현

---

## 실험 결과 요약

### 1. Random Forest vs. Isolation Forest 성능 비교 (동일 테스트셋 163,899건 기준)

| 비교 항목 | Random Forest (지도학습) | Isolation Forest (비지도 이상 탐지) |
| :--- | :--- | :--- |
| **학습 데이터** | 정상 + 공격 라벨(`BENIGN`, `DoS`, `PortScan`) 학습 | **정상(`BENIGN`) 트래픽만 학습** |
| **기본 성능** | 정확도 `99.94%` / FPR `0.05%` / Recall `99.94%` | 전체 AUC `0.7737` (12피처+`log1p`: `0.9328`) |
| **FPR ~1% 기준 성능** | 실제 FPR `1.11%` / **Recall `100.00%`** | 실제 FPR `0.99%` / **Recall `1.27%`** (12피처: `2.15%`) |
| **FPR ~5% 기준 성능** | 실제 FPR `2.16%` / **Recall `100.00%`** | 실제 FPR `4.99%` / **Recall `52.25%`** (12피처: `52.15%`) |
| **핵심 시사점** | 알려진 공격 탐지력·정밀도 최상. 신종(Zero-day) 공격 탐지 불가 | 신종 공격 탐지 가능성을 가지나, 단일 플로우 통계만으로는 정상 범위와 겹쳐 오탐 통제 시 탐지율이 급감함 |

### 2. 주요 분석 인사이트
- **상위 판별 피처:** `Flow IAT Max`(패킷 도착 간격 최댓값)와 `Packet Length Variance`, `Bwd Packet Length Std` 등 패킷 크기 분산·표준편차가 최상위 중요도를 기록했습니다. 자동화 툴이 일정한 크기·주기로 패킷을 전송하는 공격 행위 패턴이 반영된 결과입니다.
- **Port Scan 비지도 탐지의 한계:** 단일 플로우 단위 통계만으로는 포트 스캔(짧은 연결 시도)과 일반 연결 실패(RST/타임아웃)의 구분력이 낮아(전체 피처 기준 PortScan AUC `0.4653`), 시간·출발지 IP 단위의 집계(Aggregation) 피처가 필수적임을 확인했습니다.

---

## 데이터

CIC-IDS2017의 `MachineLearningCSV.zip` 중 아래 두 파일을 사용합니다.

| 파일 | 내용 |
| :--- | :--- |
| `Wednesday-workingHours.pcap_ISCX.csv` | 정상(`BENIGN`), DoS 계열 공격 (`Hulk`, `GoldenEye`, `slowloris`, `Slowhttptest`) |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 정상(`BENIGN`), 포트 스캔 (`PortScan`) |

원본 대용량 데이터와 학습된 모델 바이너리는 저장소에 포함하지 않습니다.

1. [CIC-IDS2017 공식 페이지](https://www.unb.ca/cic/datasets/ids-2017.html)에서 데이터셋을 내려받습니다.
2. 압축을 풀고 위 두 CSV 파일을 `data/` 폴더에 넣습니다.
3. 대시보드 빠른 시연을 위한 소용량 샘플 데이터(`data/demo_traffic.csv`, 650건)는 저장소에 포함되어 있습니다.

---

## 폴더 구조

```text
.
├── data/
│   └── demo_traffic.csv          # Streamlit 대시보드 시연용 혼합 샘플 데이터 (650건)
├── models/                       # 학습된 모델 저장 폴더 (Git 제외)
│   ├── rf_nids_model.joblib
│   └── if_nids_model.joblib
├── notebooks/                    # 단계별 분석 노트북
│   ├── 01_eda_preprocessing.ipynb
│   ├── 02_random_forest.ipynb
│   └── 03_isolation_forest.ipynb
├── docs/
│   ├── images/                  # 개인 학습용 image
│   └── concepts.md              # 개인 학습용 ipnby파일     
├── src/
│   └── app.py                    # Streamlit 기반 NIDS 탐지 대시보드
├── .gitignore
├── README.md
└── requirements.txt
