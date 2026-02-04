"""
Alert Classifier Module
========================
Classifies security alerts into severity levels using supervised ML.

Model: XGBoost
Classes:
  0 - Benign (no action needed)
  1 - Suspicious (investigate)
  2 - Critical (immediate response)
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from imblearn.over_sampling import SMOTE
import xgboost as xgb
import joblib
import logging
from typing import Dict, List, Tuple

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AlertClassifier:
    """ML-based alert severity classifier."""
    
    def __init__(self, random_state=42):
        """Initialize Alert Classifier."""
        self.random_state = random_state
        self.model = xgb.XGBClassifier(
            objective='multi:softmax',
            num_class=3,
            max_depth=6,
            learning_rate=0.1,
            n_estimators=100,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=random_state,
            eval_metric='mlogloss'
            # use_label_encoder removed – deleted in xgboost 2.1
        )
        self.scaler = StandardScaler()
        self.feature_names = []
        self.is_trained = False
        self.smote = SMOTE(random_state=random_state)
    
    def select_classification_features(self, df: pd.DataFrame) -> List[str]:
        """
        Select features for alert classification.
        
        Includes all behavioral, temporal, and UEBA features.
        """
        classification_features = []
        
        # All engineered features
        feature_candidates = [
            # Temporal
            'hour', 'day_of_week', 'is_weekend', 'is_night', 'is_business_hours',
            'time_since_last_event',
            
            # Behavioral
            'login_frequency_1h', 'failed_login_ratio', 'failed_login_count_1h',
            'unique_hosts_1h', 'unique_ips_1h', 'priv_esc_count_1h',
            
            # Statistical
            'daily_event_count', 'activity_zscore', 'is_unusual_activity',
            'is_rare_event',
            
            # IP-based
            'is_internal_ip', 'is_suspicious_ip', 'ip_reputation_score',
            
            # Sequence
            'attack_chain_score',
            
            # UEBA (if available)
            'ueba_anomaly_score', 'ueba_is_anomaly'
        ]
        
        # Only include features that exist in dataframe
        classification_features = [f for f in feature_candidates if f in df.columns]
        
        logger.info(f"Selected {len(classification_features)} classification features")
        return classification_features
    
    def prepare_data(self, df: pd.DataFrame, feature_cols: List[str] = None, 
                    target_col: str = 'label', balance: bool = True) -> Tuple:
        """
        Prepare data for training with optional SMOTE balancing.
        
        Args:
            df: DataFrame with features and labels
            feature_cols: Feature columns (auto-selected if None)
            target_col: Target column name
            balance: Whether to apply SMOTE for class balancing
        
        Returns:
            X_train, X_test, y_train, y_test, scaler
        """
        # Select features
        if feature_cols is None:
            feature_cols = self.select_classification_features(df)
        
        self.feature_names = feature_cols
        
        # Prepare features and target
        X = df[feature_cols].copy()
        y = df[target_col].copy()
        
        # Handle missing values
        X = X.fillna(0)
        X = X.replace([np.inf, -np.inf], 0)
        
        # Train-test split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=self.random_state, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Apply SMOTE for class balancing (on training data only)
        if balance:
            logger.info("Applying SMOTE for class balancing...")
            class_counts_before = pd.Series(y_train).value_counts().sort_index()
            logger.info(f"Class distribution before SMOTE:\n{class_counts_before}")
            
            X_train_scaled, y_train = self.smote.fit_resample(X_train_scaled, y_train)
            
            class_counts_after = pd.Series(y_train).value_counts().sort_index()
            logger.info(f"Class distribution after SMOTE:\n{class_counts_after}")
        
        return X_train_scaled, X_test_scaled, y_train, y_test
    
    def train(self, df: pd.DataFrame, feature_cols: List[str] = None, 
             target_col: str = 'label', balance: bool = True) -> Dict:
        """
        Train alert classifier.
        
        Args:
            df: DataFrame with features and labels
            feature_cols: Feature columns
            target_col: Target column
            balance: Apply SMOTE
        
        Returns:
            Training metrics
        """
        logger.info("Training Alert Classifier...")
        
        # Prepare data
        X_train, X_test, y_train, y_test = self.prepare_data(
            df, feature_cols, target_col, balance
        )
        
        # Train model
        self.model.fit(
            X_train, y_train,
            eval_set=[(X_test, y_test)],
            verbose=False
        )
        
        self.is_trained = True
        
        # Evaluate
        train_score = self.model.score(X_train, y_train)
        test_score = self.model.score(X_test, y_test)
        
        y_pred = self.model.predict(X_test)
        y_pred_proba = self.model.predict_proba(X_test)
        
        # Classification report
        report = classification_report(y_test, y_pred, output_dict=True, 
                                      target_names=['Benign', 'Suspicious', 'Critical'])
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        
        # ROC-AUC (one-vs-rest)
        try:
            roc_auc = roc_auc_score(y_test, y_pred_proba, multi_class='ovr')
        except:
            roc_auc = 0.0
        
        metrics = {
            'train_accuracy': train_score,
            'test_accuracy': test_score,
            'classification_report': report,
            'confusion_matrix': cm.tolist(),
            'roc_auc': roc_auc,
            'weighted_f1': report['weighted avg']['f1-score'],
            'weighted_precision': report['weighted avg']['precision'],
            'weighted_recall': report['weighted avg']['recall']
        }
        
        logger.info(f"Training complete - Test Accuracy: {test_score:.3f}, "
                   f"Weighted F1: {metrics['weighted_f1']:.3f}")
        
        return metrics
    
    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Classify alerts in new data.
        
        Args:
            df: DataFrame with features
        
        Returns:
            DataFrame with predictions and confidence scores
        """
        if not self.is_trained:
            raise ValueError("Model not trained. Call train() first.")
        
        # Prepare data
        X = df[self.feature_names].copy()
        X = X.fillna(0)
        X = X.replace([np.inf, -np.inf], 0)
        
        # Scale
        X_scaled = self.scaler.transform(X)
        
        # Predict
        predictions = self.model.predict(X_scaled)
        probabilities = self.model.predict_proba(X_scaled)
        
        # Add to dataframe
        results = df.copy()
        results['alert_severity'] = predictions
        results['alert_severity_label'] = results['alert_severity'].map({
            0: 'Benign',
            1: 'Suspicious',
            2: 'Critical'
        })
        
        # Confidence scores
        results['confidence_benign'] = probabilities[:, 0]
        results['confidence_suspicious'] = probabilities[:, 1]
        results['confidence_critical'] = probabilities[:, 2]
        results['prediction_confidence'] = probabilities.max(axis=1)
        
        logger.info(f"Classified {len(df)} alerts")
        logger.info(f"Distribution: Benign={np.sum(predictions==0)}, "
                   f"Suspicious={np.sum(predictions==1)}, Critical={np.sum(predictions==2)}")
        
        return results
    
    def get_feature_importance(self, top_n: int = 20) -> pd.DataFrame:
        """
        Get feature importance from XGBoost model.
        
        Args:
            top_n: Number of top features to return
        
        Returns:
            DataFrame with feature importance
        """
        if not self.is_trained:
            raise ValueError("Model not trained.")
        
        importance_scores = self.model.feature_importances_
        
        df_importance = pd.DataFrame({
            'feature': self.feature_names,
            'importance': importance_scores
        })
        
        df_importance = df_importance.sort_values('importance', ascending=False).head(top_n)
        
        return df_importance
    
    def save_model(self, filepath: str):
        """Save trained model to disk."""
        if not self.is_trained:
            raise ValueError("Model not trained.")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'smote': self.smote
        }
        
        joblib.dump(model_data, filepath)
        logger.info(f"Model saved to {filepath}")
    
    def load_model(self, filepath: str):
        """Load trained model from disk."""
        model_data = joblib.load(filepath)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.feature_names = model_data['feature_names']
        self.smote = model_data.get('smote')
        self.is_trained = True
        
        logger.info(f"Model loaded from {filepath}")


def print_classification_report(metrics: Dict):
    """Pretty print classification metrics."""
    print("\n" + "="*70)
    print("ALERT CLASSIFIER - EVALUATION REPORT")
    print("="*70)
    
    print(f"\nOverall Accuracy: {metrics['test_accuracy']:.3f}")
    print(f"Weighted F1-Score: {metrics['weighted_f1']:.3f}")
    print(f"ROC-AUC (OVR): {metrics['roc_auc']:.3f}")
    
    print("\n" + "-"*70)
    print("Per-Class Performance:")
    print("-"*70)
    
    report = metrics['classification_report']
    classes = ['Benign', 'Suspicious', 'Critical']
    
    print(f"{'Class':<15} {'Precision':<12} {'Recall':<12} {'F1-Score':<12} {'Support':<10}")
    print("-"*70)
    
    for cls in classes:
        if cls.lower() in report:
            cls_metrics = report[cls.lower()]
            print(f"{cls:<15} {cls_metrics['precision']:<12.3f} "
                  f"{cls_metrics['recall']:<12.3f} {cls_metrics['f1-score']:<12.3f} "
                  f"{int(cls_metrics['support']):<10}")
    
    print("\n" + "-"*70)
    print("Confusion Matrix:")
    print("-"*70)
    cm = np.array(metrics['confusion_matrix'])
    print(f"{'':>15} {'Pred Benign':<15} {'Pred Suspicious':<15} {'Pred Critical':<15}")
    for i, true_class in enumerate(classes):
        print(f"{true_class:<15} {cm[i][0]:<15} {cm[i][1]:<15} {cm[i][2]:<15}")
    
    print("="*70 + "\n")


if __name__ == "__main__":
    logger.info("Alert Classifier Module loaded successfully!")
    print("\nTo use:")
    print("1. classifier = AlertClassifier()")
    print("2. metrics = classifier.train(df, target_col='label')")
    print("3. results = classifier.predict(new_df)")
    print("4. print_classification_report(metrics)")
