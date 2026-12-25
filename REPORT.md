---
title: "Lab 03 – Part 2: Unsupervised Learning for Threat and Anomaly Detection"
author: "Abderrahim Tafat – ESI-SBA, 3rd Year CyS – IA for Cybersecurity"
---

# 1. Objective
Build an unsupervised anomaly-detection pipeline on network flows: generate synthetic traffic, profile normal behaviour, detect attacks with models trained on **normal traffic only**, then run the same pipeline on CIC-IDS2017 and compare. Labels are never used for training; they are used only for the final evaluation.

# 2. Datasets

## 2.1 Synthetic dataset
Generator written with pandas/numpy (no packet simulation), seed 42, exported to `synthetic_flows.csv`. Configurable: number of flows, anomaly rate (1%, 5%, 10%), stealth fraction, seed.
Result: 60,120 flows, 5% anomalies, one label per flow.

**Normal profiles and distributions**

| Profile | Distribution choices | Port / protocol |
|---|---|---|
| Web browsing | log-normal duration and packet count; bytes_in ≫ bytes_out | 80/443 TCP |
| DNS | exponential duration, 2 packets, small sizes | 53 UDP |
| SSH | long log-normal sessions, many small packets | 22 TCP |
| Downloads / updates | log-normal, large inbound volume | 80/443 TCP |
| File transfer / backup | long log-normal, large outbound volume | 22/445/873 TCP |

Justification: sizes and durations are multiplicative effects, hence heavy-tailed log-normal; counts per time window are Poisson; inter-connection intervals are exponential (memoryless arrivals).

**Anomaly scenarios:** port scan (many ports, tiny flows), DDoS (very high connection count and rate), data exfiltration (large outbound volume, long duration), brute force (many short repeated logins on 22/21/3389). 30% of each attack is "stealthy" (parameters shifted toward normal), and backups resemble exfiltration, so classes overlap and separation is not artificially perfect.

**Features:** duration, packets, bytes_out, bytes_in, dst_port, protocol, connections per window, contacted ports per window, inter-arrival time.

![Feature distributions per traffic type (log scale)](figures/cell4_1.png)

## 2.2 CIC-IDS2017
Canadian Institute for Cybersecurity (University of New Brunswick), https://www.unb.ca/cic/datasets/ids-2017.html. A **sample** of the dataset was used (`cicids2017_sample.csv`): 56,661 flows, 44,043 after removing inf/NaN and duplicates.

| Class | Flows |
|---|---|
| BENIGN | 21,687 |
| DoS | 16,429 |
| WebAttack | 2,143 |
| BruteForce | 1,987 |
| Bot | 1,437 |
| PortScan | 324 |
| Infiltration | 36 |

**Important:** the sample is about 49% attacks, far from the ≈ 20% in the full dataset and from the 5% synthetic rate. The sample has no `Destination Port`, so 14 flow features were used (duration, packet counts, byte volumes, IAT mean, packet-length means, packets/s, bytes/s, SYN and ACK flag counts, packet length mean, average packet size).

# 3. Methodology

## 3.1 Preprocessing
- Missing values: ~0.2% injected in the synthetic data, imputed with the **training median**. inf/NaN rows removed in CIC.
- Duplicates dropped (synthetic and CIC).
- Outliers examined with the IQR rule on log-features; kept, since in anomaly detection they carry the signal.
- `log1p` on heavy-tailed features, binary `proto_udp`.
- Split 70/30 stratified; training set = normal flows only; StandardScaler and imputation parameters fitted on the training set, then applied to the test set without refitting.

## 3.2 Clustering of normal traffic (K-Means)
K-Means with k = 5 (matching the five designed profiles, silhouette checked for k = 2…9), visualized on a 2D PCA projection.

![Silhouette score vs k](figures/cell8_2.png)

![K-Means clusters of normal traffic, PCA 2D](figures/cell8_3.png)

## 3.3 Anomaly detectors (trained on normal traffic only)
| Method | Principle | Main parameters |
|---|---|---|
| Isolation Forest | random trees isolate points; anomalies have short paths | `n_estimators` |
| LOF (novelty) | compares local density with that of the k nearest training neighbours | `n_neighbors` |
| One-Class SVM (RBF) | learns a boundary around normal data in kernel space | `nu`, `gamma` |
| GMM | normal data as a mixture of Gaussians; low log-likelihood = anomaly | `n_components` |

These four cover different families (tree-based isolation, local density, kernel boundary, probabilistic density).

**Detection rule:** a flow is flagged if its anomaly score exceeds τ, where τ is the 95th percentile of the scores of the training normal flows (target FPR ≈ 5%, no labels needed).

# 4. Results on the synthetic dataset
Test set: 18,000 flows, 5% anomalies.

| Model | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| Isolation Forest | 0.441 | 0.833 | 0.577 | 0.055 | 0.969 | 0.700 |
| LOF | 0.481 | 0.958 | 0.640 | 0.054 | 0.985 | 0.937 |
| One-Class SVM | 0.492 | 0.907 | 0.638 | 0.049 | 0.957 | 0.887 |
| GMM | 0.478 | 0.923 | 0.630 | 0.053 | 0.978 | 0.926 |

Precision is about 0.45–0.5 because the threshold fixes FPR ≈ 5% while anomalies are only 5% of traffic, so false and true positives are roughly equal in number. Ranking quality (ROC/PR-AUC) is high; LOF and GMM are the best.

![Detected anomalies on the PCA projection (TP green, FP red, FN orange)](figures/cell12_4.png)

**False negatives (rate per attack type)**

| Attack | IF | LOF | OCSVM | GMM |
|---|---|---|---|---|
| Port scan | 0.000 | 0.000 | 0.000 | 0.000 |
| DDoS | 0.196 | 0.000 | 0.000 | 0.000 |
| Exfiltration | 0.154 | 0.178 | 0.388 | 0.210 |
| Brute force | 0.332 | 0.000 | 0.004 | 0.106 |

**False positives (rate per normal profile)**

| Profile | IF | LOF | OCSVM | GMM |
|---|---|---|---|---|
| Web | 0.006 | 0.050 | 0.029 | 0.132 |
| DNS | 0.000 | 0.057 | 0.025 | 0.001 |
| SSH | 0.111 | 0.069 | 0.109 | 0.000 |
| Download | 0.079 | 0.062 | 0.059 | 0.004 |
| Backup | 0.261 | 0.045 | 0.113 | 0.000 |

Misses concentrate on stealthy exfiltration (it looks like a backup) and, for Isolation Forest, brute force. Port scans are always detected. Isolation Forest flags rare but legitimate profiles (backup 26%, SSH 11%); GMM flags part of the web traffic (13%).

## 4.1 Hyperparameter sensitivity (synthetic)
![Sensitivity of F1 and PR-AUC to one hyperparameter per algorithm](figures/cell15_5.png)

| Model | Parameter | Observation |
|---|---|---|
| Isolation Forest | n_estimators 10→400 | F1 0.49 with 10 trees, ≈ 0.57–0.59 from 50 trees: needs ≥ 50 trees |
| LOF | n_neighbors 5→60 | best F1 at k = 20–35 (0.60–0.61); k = 5 gives FPR 0.109 |
| One-Class SVM | nu 0.01→0.2 | stable (F1 ≈ 0.62) |
| GMM | n_components 1→12 | PR-AUC rises from 0.909 to 0.977 at 12 components |

**Anomaly-rate sweep (F1):**

| Model | 1% | 5% | 10% |
|---|---|---|---|
| Isolation Forest | 0.246 | 0.577 | 0.724 |
| LOF | 0.281 | 0.640 | 0.782 |
| One-Class SVM | 0.259 | 0.638 | 0.764 |
| GMM | 0.271 | 0.630 | 0.789 |

F1 grows with the anomaly rate mainly because precision rises (the FPR is fixed at about 5%).

# 5. Results on CIC-IDS2017 (same pipeline)
Test set built from the 44,043 cleaned flows (BENIGN vs any attack).

| Model | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| Isolation Forest | 0.707 | 0.113 | 0.195 | 0.048 | 0.874 | 0.792 |
| LOF | 0.895 | 0.471 | 0.617 | 0.057 | 0.839 | 0.808 |
| One-Class SVM | 0.925 | 0.601 | 0.729 | 0.050 | 0.849 | 0.876 |
| GMM | 0.928 | 0.697 | 0.796 | 0.056 | 0.879 | 0.893 |

**Recall per attack category**

| Category | IF | LOF | OCSVM | GMM |
|---|---|---|---|---|
| DoS | 0.142 | 0.619 | 0.770 | 0.846 |
| PortScan | 0.075 | 0.934 | 0.443 | 0.830 |
| BruteForce | 0.003 | 0.019 | 0.251 | 0.416 |
| Bot | 0.028 | 0.000 | 0.030 | 0.354 |
| WebAttack | 0.042 | 0.007 | 0.042 | 0.043 |
| Infiltration (36 flows only) | 0.900 | 0.400 | 1.000 | 1.000 |

**Sensitivity on CIC (F1)**

| Model | Parameter values → F1 |
|---|---|
| Isolation Forest | 10: 0.664 · 50: 0.190 · 100: 0.221 · 200: 0.159 · 400: 0.164 |
| LOF | k=5: 0.704 · 10: 0.702 · 20: 0.739 · 35: 0.614 · 60: 0.635 |
| One-Class SVM | nu=0.01: 0.697 · 0.03: 0.721 · 0.05: 0.724 · 0.1: 0.717 · 0.2: 0.622 |
| GMM | k=1: 0.609 · 2: 0.633 · 4: 0.643 · 8: 0.795 · 12: 0.767 |

# 6. Comparison and discussion

**Summary (F1 / ROC-AUC / PR-AUC)**

| Model | Synthetic | CIC-IDS2017 | |ΔF1| | |ΔROC-AUC| |
|---|---|---|---|---|
| Isolation Forest | 0.577 / 0.969 / 0.700 | 0.195 / 0.874 / 0.792 | 0.382 | 0.095 |
| LOF | 0.640 / 0.985 / 0.937 | 0.617 / 0.839 / 0.808 | 0.023 | 0.146 |
| One-Class SVM | 0.638 / 0.957 / 0.887 | 0.729 / 0.849 / 0.876 | 0.091 | 0.108 |
| GMM | 0.630 / 0.978 / 0.926 | 0.796 / 0.879 / 0.893 | 0.166 | 0.099 |

*Caveat:* precision, F1 and PR-AUC depend on the anomaly prevalence (5% synthetic vs ≈ 50% in the CIC sample), so they are not directly comparable. ROC-AUC is the fairer cross-dataset metric.

**1. Are performances similar on both datasets?** No. ROC-AUC drops for every model (by 0.095 to 0.146), meaning the separation between normal and attack flows is clearly worse on real traffic. F1 and PR-AUC move in both directions only because of the different prevalence.

**2. Which algorithms vary the most?** Isolation Forest (F1 falls from 0.577 to 0.195 and recall to 0.113, and it is unstable across `n_estimators`: F1 0.664 with 10 trees vs 0.16–0.22 with 50 or more). LOF has the largest ROC-AUC drop (0.146) but a stable F1. GMM and One-Class SVM are the most robust overall, GMM being the best on CIC.

**3. Effect of the distributions.** Synthetic features are independent, parametric and well separated by design. CIC flows are heavy-tailed, strongly correlated and multi-modal. Several attacks look like benign flows: WebAttack recall is ≈ 4% for all models, Bot and BruteForce are mostly missed, while volumetric attacks (DoS, PortScan) are detected well by GMM and LOF. Isolation Forest's random axis-parallel splits suffer when many features are redundant and attacks sit inside the benign range.

**4. Why does a model good on synthetic data perform worse elsewhere?** The detector learns the generator's assumptions (known profiles, controlled overlap, independence), not the network itself. Real traffic has unknown profiles, correlated features, and attacks that mimic normal behaviour, so the learned "normal" region and the threshold do not transfer.

**5. Adaptations for a real environment.** Per-host or per-subnet baselines; time-window and behavioural features (per source/destination aggregation); drift handling with periodic retraining on recent clean traffic; threshold calibration on a small labelled validation slice and analyst feedback; ensembles / score fusion (e.g. GMM + LOF); alert triage to control false positives; and checking that "normal" training data is really clean.

# 7. Limitations
- The CIC data is a sample with a very high attack rate and no destination port; results on the full dataset would differ.
- Single train/test split and a single seed.
- The 95th-percentile threshold fixes FPR near 5% by construction.
- Infiltration has only 36 flows, so its recall is not reliable.

# 8. Conclusion
On synthetic data all four detectors rank anomalies well (ROC-AUC 0.957–0.985), with LOF and GMM best. On CIC-IDS2017 the ROC-AUC falls for all of them, GMM is the best and most robust, and Isolation Forest is the least reliable. Stealthy attacks (WebAttack, Bot, BruteForce) remain hard for purely unsupervised models trained on benign flows.

# 9. Deliverables
`Lab03_Unsupervised_Anomaly_Detection.ipynb` (executed notebook with outputs), figures in `figures/`, this report. The CSV datasets are excluded from Git; `synthetic_flows.csv` is regenerated by the notebook.
