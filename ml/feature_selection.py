"""
Feature Selection & Correlation Analysis Module.
Uses SelectKBest (ANOVA F-value) and Random Forest Feature Importance
to quantify and rank the most predictive flow-level attributes for DDoS detection.
"""

import os
import json
import pandas as pd
import numpy as np
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.ensemble import RandomForestClassifier
import joblib

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")
MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
os.makedirs(RESULTS_DIR, exist_ok=True)

def analyze_and_select_features(X_train, y_train, feature_cols, top_k=7):
    """
    Evaluates feature importance using two complementary statistical & ML approaches:
    1. ANOVA F-Score (SelectKBest)
    2. Gini Impurity Reduction (Random Forest Feature Importance)
    """
    print("[FEATURE SELECTION] Computing statistical ranking and importances...")

    # 1. SelectKBest (ANOVA F-statistic)
    selector = SelectKBest(score_func=f_classif, k="all")
    selector.fit(X_train, y_train)
    f_scores = selector.scores_
    p_values = selector.pvalues_

    # 2. Random Forest Importance
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X_train, y_train)
    rf_importances = rf.feature_importances_

    # 3. Compile ranking table
    feature_rank_df = pd.DataFrame({
        "feature": feature_cols,
        "f_score": [round(float(s), 2) for s in f_scores],
        "p_value": [float(p) for p in p_values],
        "rf_importance": [round(float(imp), 4) for imp in rf_importances],
        "rf_importance_pct": [round(float(imp) * 100, 2) for imp in rf_importances]
    }).sort_values(by="rf_importance", ascending=False).reset_index(drop=True)

    # Explanation dictionary for academic defense
    explanations = {
        "packet_rate": "Primary DDoS indicator: flooding attacks exhibit hundreds of packets/sec compared to sparse normal flows.",
        "byte_rate": "Flooding generates abnormal byte transmission velocity over short duration windows.",
        "avg_packet_size": "DDoS attacks typically use uniform, small payloads (64-128 bytes) to maximize packet frequency; normal traffic has variable, larger sizes.",
        "duration_sec": "DDoS attacks are concentrated bursts with low flow persistence before rules expire.",
        "packet_count": "Abnormally high packet accumulation over active flow lifespan.",
        "byte_count": "Total volume transferred during the flow rule lifetime.",
        "ip_proto": "DDoS tools frequently employ UDP (17) or raw ICMP (1) floods, while benign apps primarily use TCP (6).",
        "dst_port": "Attacks target specific service endpoints (port 80/8080/53) or random target ports.",
        "src_port": "Ephemeral port allocation patterns."
    }

    feature_rank_df["academic_justification"] = feature_rank_df["feature"].map(explanations)

    # Save to results JSON and CSV
    ranking_json_path = os.path.join(RESULTS_DIR, "feature_importance.json")
    ranking_csv_path = os.path.join(RESULTS_DIR, "feature_importance.csv")
    
    records = feature_rank_df.to_dict(orient="records")
    with open(ranking_json_path, "w") as f:
        json.dump(records, f, indent=2)
    feature_rank_df.to_csv(ranking_csv_path, index=False)

    print(f"[FEATURE SELECTION] Top features ranked and saved to {ranking_json_path}")
    for idx, row in feature_rank_df.iterrows():
        print(f"  {idx+1}. {row['feature']:<18} | RF Importance: {row['rf_importance_pct']:>5.2f}% | F-Score: {row['f_score']:>8.1f}")

    return feature_rank_df

if __name__ == "__main__":
    from preprocessing import preprocess_data
    X_train, X_test, y_train, y_test, feature_cols, _, _ = preprocess_data()
    analyze_and_select_features(X_train, y_train, feature_cols)
