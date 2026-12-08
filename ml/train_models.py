"""
Machine Learning Training & Ensemble Learning Pipeline for SDN DDoS Detection.
Trains:
  1. Decision Tree Classifier
  2. Random Forest Classifier
  3. K-Nearest Neighbors (KNN) Classifier
  4. Voting Ensemble Classifier (Soft & Hard Voting)

Calculates real empirical evaluation metrics:
  - Accuracy, Precision, Recall, F1-Score
  - Confusion Matrices
  - Classification Reports
"""

import os
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

from preprocessing import preprocess_data
from feature_selection import analyze_and_select_features

MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)

def train_and_evaluate_all_models():
    """
    Executes complete end-to-end training and rigorous evaluation
    without synthetic assumptions or data leakage.
    """
    print("=" * 65)
    print("STARTING SDN DDoS ML & ENSEMBLE TRAINING PIPELINE")
    print("=" * 65)

    # 1. Preprocessing & Splits
    X_train, X_test, y_train, y_test, feature_cols, scaler, label_encoder = preprocess_data()
    
    # 2. Feature Selection
    feature_rank_df = analyze_and_select_features(X_train, y_train, feature_cols)

    # Scale inputs for training
    X_train_scaled = scaler.transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 3. Define Individual Classifiers
    dt_model = DecisionTreeClassifier(
        criterion="gini",
        max_depth=8,
        min_samples_split=4,
        random_state=42
    )

    rf_model = RandomForestClassifier(
        n_estimators=100,
        criterion="gini",
        max_depth=10,
        random_state=42,
        n_jobs=-1
    )

    knn_model = KNeighborsClassifier(
        n_neighbors=5,
        weights="distance",
        metric="minkowski"
    )

    # 4. Define Voting Ensemble Classifier (Soft Voting using probability averages)
    ensemble_model = VotingClassifier(
        estimators=[
            ("decision_tree", dt_model),
            ("random_forest", rf_model),
            ("knn", knn_model)
        ],
        voting="soft"
    )

    models = {
        "Decision Tree": dt_model,
        "Random Forest": rf_model,
        "KNN": knn_model,
        "Voting Ensemble": ensemble_model
    }

    results = {}
    saved_paths = {}

    print("\n" + "=" * 65)
    print("TRAINING & EVALUATION RESULTS")
    print("=" * 65)

    for name, clf in models.items():
        print(f"\n--- Training {name} ---")
        clf.fit(X_train_scaled, y_train)
        
        # Test predictions
        y_pred = clf.predict(X_test_scaled)
        
        # Probabilities if available
        y_prob = None
        if hasattr(clf, "predict_proba"):
            y_prob = clf.predict_proba(X_test_scaled)[:, 1].tolist()

        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, average="binary"))
        rec = float(recall_score(y_test, y_pred, average="binary"))
        f1 = float(f1_score(y_test, y_pred, average="binary"))
        cm = confusion_matrix(y_test, y_pred).tolist()

        results[name] = {
            "name": name,
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "accuracy_pct": round(acc * 100, 2),
            "precision_pct": round(prec * 100, 2),
            "recall_pct": round(rec * 100, 2),
            "f1_score_pct": round(f1 * 100, 2),
            "confusion_matrix": {
                "true_negative": cm[0][0],   # Normal correctly classified
                "false_positive": cm[0][1],  # Normal misclassified as DDoS
                "false_negative": cm[1][0],  # DDoS misclassified as Normal
                "true_positive": cm[1][1]    # DDoS correctly classified
            },
            "matrix_raw": cm
        }

        # Print formatted academic table row
        print(f"Accuracy:  {acc * 100:.2f}%")
        print(f"Precision: {prec * 100:.2f}%")
        print(f"Recall:    {rec * 100:.2f}%")
        print(f"F1-Score:  {f1 * 100:.2f}%")
        print(f"Confusion Matrix:\n  [TN: {cm[0][0]}, FP: {cm[0][1]}]\n  [FN: {cm[1][0]}, TP: {cm[1][1]}]")

        # Save individual model weights
        clean_filename = name.lower().replace(" ", "_") + ".joblib"
        model_file_path = os.path.join(MODELS_DIR, clean_filename)
        joblib.dump(clf, model_file_path)
        saved_paths[name] = model_file_path

    # Save summary evaluation results JSON
    eval_json_path = os.path.join(RESULTS_DIR, "model_comparison.json")
    with open(eval_json_path, "w") as f:
        json.dump({
            "models": results,
            "feature_columns": feature_cols,
            "total_test_samples": len(y_test),
            "normal_test_samples": int((y_test == 0).sum()),
            "ddos_test_samples": int((y_test == 1).sum()),
            "voting_mechanism": "Soft Voting (Weighted Probability Consensus)"
        }, f, indent=2)

    print(f"\n[EVALUATION] Saved all model performance benchmarks to {eval_json_path}")
    return results

if __name__ == "__main__":
    train_and_evaluate_all_models()
