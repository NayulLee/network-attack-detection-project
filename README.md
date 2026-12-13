# 네트워크 공격 트래픽 분석 및 탐지

포트 스캔·DoS 공격 트래픽이 정상 트래픽과 어떻게 다른지 분석하고, 머신러닝으로 탐지하는 프로젝트

## 분석 질문

1. 정상 트래픽과 공격 트래픽은 어떤 특징에서 차이가 나는가?
2. 랜덤 포레스트는 공격을 얼마나 정확하게 탐지하는가?
3. 정상 데이터만 학습한 Isolation Forest는 어떤 차이를 보이는가?

## 진행 상황

- [✔️] 1단계: 전처리, 시각화, 랜덤 포레스트 분류 및 평가
- [✔️] 2단계: Isolation Forest와 비교
- [ ] 3단계: 격리된 가상머신에서 트래픽 생성, CICFlowMeter 특징 추출, Streamlit 대시보드

## 데이터

CIC-IDS2017의 `MachineLearningCSV.zip` 중 아래 두 파일을 사용합니다.

| 파일 | 내용 |
|---|---|
| `Wednesday-workingHours.pcap_ISCX.csv` | 정상, DoS 계열 공격 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 정상, 포트 스캔 |

원본 데이터는 저장소에 포함하지 않습니다.

1. [CIC-IDS2017 공식 페이지](https://www.unb.ca/cic/datasets/ids-2017.html)에서 신청 후 내려받습니다.
2. 압축을 풀고 위 두 파일을 `data/` 폴더에 넣습니다.

## 폴더 구조

```
.
├── data/              # 원본 데이터 (Git 제외)
├── notebooks/         # 분석 노트북
├── results/figures/   # 그래프 이미지
├── .gitignore
├── README.md
└── requirements.txt
```

## 실행 방법

```bash
pip install -r requirement.txt
jupyter notebook
```

## 평가 방법

- 지표: 정밀도, 재현율, 오탐률(정상을 공격으로 판단한 비율)
- 클래스 불균형: 클래스별 개수를 확인하고, 정확도만으로 판단하지 않습니다.
- 데이터 누수: 중복 행과, 정답을 간접적으로 알려주는 특징(예: 목적지 포트)을 점검합니다.

## 한계

- CIC-IDS2017은 특징값과 라벨 일부에 오류가 있는 것으로 보고되어 있습니다.
- 2017년의 실험 환경에서 만든 데이터라 현재의 실제 네트워크와 다릅니다.
- 따라서 이 결과를 실제 환경의 탐지 성능으로 일반화할 수 없습니다.

## 출처

Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. *ICISSP 2018*.
