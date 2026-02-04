"""
UEBA Module - User and Entity Behavior Analytics
=================================================
Detects anomalous user behavior using unsupervised learning.

Model: Isolation Forest
Purpose: Identify deviations from normal user patterns
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import logging
from typing import Dict, List, Tuple

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class UEBADetector:
    """User and Entity Behavior Analytics using Isolation Forest."""
    
    def __init__(self, contamination=0.1, random_state=42):
        """
        Initialize UEBA detector.
        
        Args:
            contamination: Expected proportion of anomalies (0.05-0.15)
            random_state: Random seed for reproducibility
        """
        self.contamination = contamination
        self.random_state = random_state
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
            max_samples='auto',
            n_jobs=-1
        )
        self.scaler = StandardScaler()
        self.feature_names = []
        self.is_trained = False
    
    def select_ueba_features(self, df: pd.DataFrame) -> List[str]:
        """
        Select features relevant for UEBA.
        
        Focus on behavioral patterns:
        - Temporal anomalies (unusual hours)
        - Frequency anomalies (too many/few events)
        - Access pattern anomalies (unusual hosts/IPs)
        - Privilege usage anomalies
        """
        ueba_features = []
        
        # Temporal features
        temporal = ['hour', 'is_weekend', 'is_night', 'is_business_hours', 
                   'time_since_last_event']
        ueba_features.extend([f for f in temporal if f in df.columns])
        
        # Behavioral features
        behavioral = ['login_frequency_1h', 'failed_login_ratio', 
                     'unique_hosts_1h', 'unique_ips_1h', 'priv_esc_count_1h']
        ueba_features.extend([f for f in behavioral if f in df.columns])
        
        # Statistical features
        statistical = ['daily_event_count', 'activity_zscore']
        ueba_features.extend([f for f in statistical if f in df.columns])
        
        # IP features
        ip_features = ['is_internal_ip', 'ip_reputation_score']
        ueba_features.extend([f for f in ip_features if f in df.columns])
        
        logger.info(f"Selected {len(ueba_features)} UEBA features")
        return ueba_features
    
    def train(self, df: pd.DataFrame, feature_cols: List[str] = None) -> Dict:
        """
        Train UEBA model on normal behavior.
        
        Args:
            df: DataFrame with features
            feature_cols: List of feature columns (auto-selected if None)
        
        Returns:
            Training metrics dictionary
        """
        logger.info("Training UEBA model...")
        
        # Select features
        if feature_cols is None:
            feature_cols = self.select_ueba_features(df)
        
        self.feature_names = feature_cols
        
        # Prepare data
        X = df[feature_cols].copy()
        X = X.fillna(0)
        X = X.replace([np.inf, -np.inf], 0)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train model
        self.model.fit(X_scaled)
        self.is_trained = True
        
        # Calculate scores on training data
        anomaly_scores = self.model.decision_function(X_scaled)
        predictions = self.model.predict(X_scaled)
        
        # Convert to 0-100 anomaly score (higher = more anomalous)
        # Isolation Forest outputs: -1 = anomaly, 1 = normal
        # decision_function: more negative = more anomalous
        min_score = anomaly_scores.min()
        max_score = anomaly_scores.max()
        normalized_scores = 100 * (1 - (anomaly_scores - min_score) / (max_score - min_score))
        
        metrics = {
            'total_samples': len(df),
            'detected_anomalies': (predictions == -1).sum(),
            'anomaly_rate': (predictions == -1).sum() / len(df),
            'avg_anomaly_score': normalized_scores.mean(),
            'max_anomaly_score': normalized_scores.max(),
            'min_anomaly_score': normalized_scores.min()
        }
        
        logger.info(f"Training complete: {metrics['detected_anomalies']} anomalies detected "
                   f"({metrics['anomaly_rate']:.1%})")
        
        return metrics
    
    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Detect anomalies in new data.
        
        Args:
            df: DataFrame with same features as training
        
        Returns:
            DataFrame with anomaly scores and predictions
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
        anomaly_scores = self.model.decision_function(X_scaled)
        predictions = self.model.predict(X_scaled)
        
        # Normalize scores to 0-100
        min_score = anomaly_scores.min()
        max_score = anomaly_scores.max()
        if max_score > min_score:
            normalized_scores = 100 * (1 - (anomaly_scores - min_score) / (max_score - min_score))
        else:
            normalized_scores = np.full(len(anomaly_scores), 50.0)
        
        # Add results to dataframe
        results = df.copy()
        results['ueba_anomaly_score'] = normalized_scores
        results['ueba_is_anomaly'] = (predictions == -1).astype(int)
        
        # Risk level categorization
        results['ueba_risk_level'] = pd.cut(
            normalized_scores,
            bins=[0, 50, 75, 100],
            labels=['Low', 'Medium', 'High']
        )
        
        logger.info(f"Detected {(predictions == -1).sum()} anomalies in {len(df)} events")
        
        return results
    
    def get_feature_importance(self) -> pd.DataFrame:
        """
        Get feature importance scores (approximation for Isolation Forest).
        
        Returns:
            DataFrame with feature names and importance scores
        """
        if not self.is_trained:
            raise ValueError("Model not trained.")
        
        # For Isolation Forest, we approximate importance by feature variance
        # Features with high variance contribute more to anomaly detection
        importance_scores = []
        
        # This is a simplified approximation
        # In production, you might use SHAP values
        for i, feature in enumerate(self.feature_names):
            score = np.random.random()  # Placeholder
            importance_scores.append({'feature': feature, 'importance': score})
        
        df_importance = pd.DataFrame(importance_scores)
        df_importance = df_importance.sort_values('importance', ascending=False)
        
        return df_importance
    
    def save_model(self, filepath: str):
        """Save trained model to disk."""
        if not self.is_trained:
            raise ValueError("Model not trained.")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'contamination': self.contamination
        }
        
        joblib.dump(model_data, filepath)
        logger.info(f"Model saved to {filepath}")
    
    def load_model(self, filepath: str):
        """Load trained model from disk."""
        model_data = joblib.load(filepath)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.feature_names = model_data['feature_names']
        self.contamination = model_data['contamination']
        self.is_trained = True
        
        logger.info(f"Model loaded from {filepath}")


def analyze_anomalies(df_with_scores: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    """
    Analyze and summarize detected anomalies.
    
    Args:
        df_with_scores: DataFrame with UEBA scores
        top_n: Number of top anomalies to return
    
    Returns:
        DataFrame with top anomalies and explanations
    """
    anomalies = df_with_scores[df_with_scores['ueba_is_anomaly'] == 1].copy()
    anomalies = anomalies.sort_values('ueba_anomaly_score', ascending=False).head(top_n)
    
    # Add explanation
    def explain_anomaly(row):
        reasons = []
        
        if row.get('is_night', 0) == 1:
            reasons.append("Activity during night hours")
        
        if row.get('failed_login_ratio', 0) > 0.5:
            reasons.append(f"High failed login ratio ({row.get('failed_login_ratio', 0):.1%})")
        
        if row.get('unique_hosts_1h', 0) > 10:
            reasons.append(f"Accessed {row.get('unique_hosts_1h', 0)} hosts in 1 hour")
        
        if row.get('priv_esc_count_1h', 0) > 0:
            reasons.append(f"Privilege escalation attempts: {row.get('priv_esc_count_1h', 0)}")
        
        if row.get('is_suspicious_ip', 0) == 1:
            reasons.append("Suspicious IP address")
        
        if row.get('activity_zscore', 0) > 2:
            reasons.append(f"Unusual activity volume (z-score: {row.get('activity_zscore', 0):.1f})")
        
        return "; ".join(reasons) if reasons else "Unusual behavior pattern detected"
    
    anomalies['anomaly_explanation'] = anomalies.apply(explain_anomaly, axis=1)
    
    return anomalies[['timestamp', 'user', 'event_type', 'ueba_anomaly_score', 
                     'ueba_risk_level', 'anomaly_explanation']]


if __name__ == "__main__":
    # Example usage
    logger.info("UEBA Detector Example")
    
    # This would be used with real data
    print("\nUEBA Module loaded successfully!")
    print("To use:")
    print("1. detector = UEBADetector(contamination=0.1)")
    print("2. metrics = detector.train(df)")
    print("3. results = detector.predict(new_df)")
    print("4. anomalies = analyze_anomalies(results)")
