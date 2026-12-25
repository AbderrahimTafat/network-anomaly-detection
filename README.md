# Unsupervised Anomaly Detection on Network Flows

## Goal
Build an unsupervised anomaly-detection pipeline: generate synthetic NetFlow-like traffic, profile normal behaviour, train four detectors on **normal traffic only**, and compare the same pipeline on a CIC-IDS2017 sample.

## Dataset
The synthetic traffic is **simulated** with pandas/NumPy (seed 42, exported to `synthetic_flows.csv`): 60,120 flows with 5% anomalies. The CIC-IDS2017 sample (`cicids2017_sample.csv`) is real data, but it is a sample of 56,661 flows (44,043 after cleaning) with about 49% attacks, not the full dataset. Generated datasets and CSV files are excluded from Git.

## Highlighted figure
![Detected anomalies on the PCA projection](figures/cell12_4.png)

## Key results
- On synthetic data, all four detectors rank anomalies well (ROC-AUC 0.957–0.985); LOF is best (F1 0.640, ROC-AUC 0.985, PR-AUC 0.937) and GMM is close (F1 0.630, ROC-AUC 0.978, PR-AUC 0.926).
- On the CIC-IDS2017 sample, GMM is best (F1 0.796, ROC-AUC 0.879, PR-AUC 0.893); Isolation Forest falls to F1 0.195 and recall 0.113.
- ROC-AUC drops for every model (by 0.095 to 0.146), showing synthetic-to-real transfer is weaker.
- The 95th-percentile threshold fixes FPR near 5%; precision is low on synthetic data because anomalies are only 5% of traffic.

## How to run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
jupyter lab Lab03_Unsupervised_Anomaly_Detection.ipynb
```
Run the notebook top to bottom to regenerate the synthetic flows and synthetic results. Part C looks for CIC-IDS2017 CSVs in the hard-coded directory `/MachineLearningCVE` (`CIC_DIR`); create that directory or adjust `CIC_DIR` locally and place the CIC-IDS2017 *MachineLearningCVE* CSV files or `cicids2017_sample.csv` there. The CSV files are not committed.

## Limitations
- The CIC sample has a very high attack rate and no `Destination Port`; results on the full dataset would differ.
- Single train/test split and a single seed.
- The 95th-percentile threshold fixes FPR near 5% by construction.
- Infiltration has only 36 flows, so its recall is not reliable.
- Stealthy attacks (WebAttack, Bot, BruteForce) remain hard for models trained only on benign flows.

Full methodology, tables and discussion are in [REPORT.md](REPORT.md).
