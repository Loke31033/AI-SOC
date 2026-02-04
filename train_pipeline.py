"""
Complete Training Pipeline
===========================
End-to-end training workflow for AI-SOC system.

Steps:
1. Generate sample data
2. Feature engineering
3. Train UEBA model
4. Train Alert Classifier
5. Evaluate models
6. Save models
"""

import os
import sys
import pandas as pd
import numpy as np
from datetime import datetime
import logging

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.ueba import UEBADetector, analyze_anomalies
from models.alert_classifier import AlertClassifier, print_classification_report

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def main():
    """Run ML training pipeline using engineered SOC features."""

    print("\n" + "=" * 80)
    print(" " * 20 + "AI-SOC MODEL TRAINING PIPELINE")
    print("=" * 80 + "\n")

    # -------------------------------------------------------------------------
    # STEP 1: Load Engineered Features (CRITICAL FIX)
    # -------------------------------------------------------------------------
    features_path = "data/processed_logs/features.csv"

    if not os.path.exists(features_path):
        raise FileNotFoundError(
            f"Engineered features not found at {features_path}. "
            "Run feature_engineering.py first."
        )

    df_featured = pd.read_csv(features_path)
    print(f"✓ Loaded {len(df_featured):,} engineered feature records")

    # -------------------------------------------------------------------------
    # STEP 2: Train UEBA Model (Anomaly Detection)
    # -------------------------------------------------------------------------
    print("\n" + "─" * 80)
    print("STEP 2: Training UEBA (Anomaly Detection)")
    print("─" * 80)

    # Train only on benign data
    df_normal = df_featured[df_featured["label"] == 0].copy()

    ueba = UEBADetector(contamination=0.1)
    ueba_metrics = ueba.train(df_normal)

    print(
        f"✓ Trained UEBA on {ueba_metrics['total_samples']:,} benign events | "
        f"Anomaly rate: {ueba_metrics['anomaly_rate']:.1%}"
    )

    # Run UEBA inference on full dataset
    df_with_ueba = ueba.predict(df_featured)

    # Save UEBA model
    os.makedirs("models", exist_ok=True)
    ueba_model_path = "models/ueba_model.pkl"
    ueba.save_model(ueba_model_path)

    print(f"✓ UEBA model saved to: {ueba_model_path}")

    # -------------------------------------------------------------------------
    # STEP 3: Train Alert Classification Model
    # -------------------------------------------------------------------------
    print("\n" + "─" * 80)
    print("STEP 3: Training Alert Classifier")
    print("─" * 80)

    classifier = AlertClassifier()
    metrics = classifier.train(
        df_with_ueba,
        target_col="label",
        balance=True
    )

    print("\n✓ Alert Classifier Training Results")
    print(f"  Train Accuracy : {metrics['train_accuracy']:.3f}")
    print(f"  Test Accuracy  : {metrics['test_accuracy']:.3f}")
    print(f"  Weighted F1    : {metrics['weighted_f1']:.3f}")
    print(f"  ROC-AUC        : {metrics['roc_auc']:.3f}")

    print_classification_report(metrics)

    # Save classifier
    classifier_model_path = "models/alert_classifier.pkl"
    classifier.save_model(classifier_model_path)

    print(f"✓ Alert Classifier saved to: {classifier_model_path}")

    # -------------------------------------------------------------------------
    # STEP 4: Generate Final Predictions
    # -------------------------------------------------------------------------
    print("\n" + "─" * 80)
    print("STEP 4: Generating Alert Predictions")
    print("─" * 80)

    df_predictions = classifier.predict(df_with_ueba)

    predictions_path = "data/processed_logs/predictions.csv"
    df_predictions.to_csv(predictions_path, index=False)

    print(f"✓ Predictions saved to: {predictions_path}")

    # -------------------------------------------------------------------------
    # FINAL SUMMARY
    # -------------------------------------------------------------------------
    print("\n" + "=" * 80)
    print("TRAINING PIPELINE COMPLETED SUCCESSFULLY")
    print("=" * 80)

    total_events = len(df_predictions)
    benign = (df_predictions["alert_severity"] == 0).sum()
    reduction = (benign / total_events) * 100

    print(f"""
📊 SUMMARY
────────────────────────────────────────────────────────
Total Events Processed : {total_events:,}
Benign (Auto-dismissed): {benign:,} ({reduction:.1f}%)
Models Saved           :
  • UEBA              → {ueba_model_path}
  • Alert Classifier  → {classifier_model_path}
────────────────────────────────────────────────────────
""")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logger.error("Training pipeline failed", exc_info=True)
        sys.exit(1)

