"""
Feature Engineering Module
===========================
Extracts ML-ready features from normalized security logs.

Feature categories:
1. Temporal: Hour, day, time-based patterns
2. Behavioral: Login frequency, failure rates, access patterns
3. Contextual: IP reputation, geo-location, threat intel
4. Statistical: Aggregations, deviations, anomalies
"""

import pandas as pd
import numpy as np
from datetime import timedelta
from typing import Dict, List
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SecurityFeatureEngineer:
    """Extract security-relevant features from logs."""
    
    def __init__(self):
        self.feature_names = []
    
    def extract_temporal_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract time-based features.
        
        Features:
        - hour, day_of_week, month
        - is_weekend, is_night, is_business_hours
        - time_since_last_event (per user)
        """
        logger.info("Extracting temporal features...")
        
        # Basic temporal
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        df['month'] = df['timestamp'].dt.month
        df['day_of_month'] = df['timestamp'].dt.day
        
        # Derived temporal
        df['is_weekend'] = df['day_of_week'].isin([5, 6]).astype(int)
        df['is_night'] = df['hour'].isin(range(0, 6)).astype(int)
        df['is_business_hours'] = df['hour'].isin(range(9, 18)).astype(int)
        df['is_early_morning'] = df['hour'].isin(range(6, 9)).astype(int)
        df['is_late_evening'] = df['hour'].isin(range(18, 23)).astype(int)
        
        # Time since last event (per user)
        df = df.sort_values(['user', 'timestamp'])
        df['time_since_last_event'] = df.groupby('user')['timestamp'].diff().dt.total_seconds()
        df['time_since_last_event'] = df['time_since_last_event'].fillna(0)
        
        return df
    
    def extract_behavioral_features(self, df: pd.DataFrame, window_seconds: int = 3600) -> pd.DataFrame:
        """
        Extract user behavior features using a rolling time window.

        Approach that works on pandas 2.0 … 2.2+ and Python 3.13:
          1. Sort by (user, timestamp).
          2. Convert timestamp to epoch-seconds for arithmetic.
          3. For each numeric indicator column, do a simple
             "count of rows whose epoch is within *window_seconds*
             before the current row" via a merge-asof-style cumsum trick,
             or, more readably, a single pass with groupby + cumcount
             and a boolean mask.

        We keep it readable rather than micro-optimised because the
        dataset size in a SOC demo is modest (< 100 k rows).
        """
        logger.info("Extracting behavioral features...")

        df = df.sort_values(['user', 'timestamp']).reset_index(drop=True)

        # --------------- helper columns ---------------------------
        df['_epoch'] = df['timestamp'].astype(np.int64) // 10**9   # seconds

        df['is_failed_login'] = (
            df['event_type'].str.contains('failed', case=False, na=False).astype(int)
        )
        df['is_success_login'] = (
            df['event_type'].str.contains('success', case=False, na=False).astype(int)
        )
        df['is_priv_esc'] = (
            df['event_type']
            .str.contains('privilege|sudo|admin', case=False, na=False)
            .astype(int)
        )
        df['source_ip'] = df['source_ip'].fillna('unknown')

        # --------------- rolling-window aggregation --------------
        # We build one small DataFrame per user, then concat.
        # For each row i we look back *window_seconds* in _epoch.

        out_rows = []                          # collect per-user results

        for user, grp in df.groupby('user', sort=False):
            grp = grp.sort_values('_epoch').reset_index(drop=True)
            epochs = grp['_epoch'].to_numpy()
            n = len(grp)

            login_freq      = np.zeros(n, dtype=float)
            failed_count    = np.zeros(n, dtype=float)
            success_count   = np.zeros(n, dtype=float)
            unique_hosts    = np.zeros(n, dtype=float)
            unique_ips      = np.zeros(n, dtype=float)
            priv_esc_count  = np.zeros(n, dtype=float)

            # Pre-extract numpy arrays for speed
            is_login   = grp['event_type'].str.contains('login', case=False, na=False).to_numpy()
            is_failed  = grp['is_failed_login'].to_numpy()
            is_success = grp['is_success_login'].to_numpy()
            is_priv    = grp['is_priv_esc'].to_numpy()
            hosts      = grp['host'].to_numpy()
            ips        = grp['source_ip'].to_numpy()

            left = 0                           # sliding-window left pointer
            for i in range(n):
                # advance left pointer so window = [left, i]
                while epochs[i] - epochs[left] > window_seconds:
                    left += 1

                window_slice = slice(left, i + 1)

                login_freq[i]     = is_login[window_slice].sum()
                failed_count[i]   = is_failed[window_slice].sum()
                success_count[i]  = is_success[window_slice].sum()
                unique_hosts[i]   = len(set(hosts[window_slice]))
                unique_ips[i]     = len(set(ips[window_slice]))
                priv_esc_count[i] = is_priv[window_slice].sum()

            grp = grp.copy()
            grp['login_frequency_1h']     = login_freq
            grp['failed_login_count_1h']  = failed_count
            grp['success_login_count_1h'] = success_count
            grp['unique_hosts_1h']        = unique_hosts
            grp['unique_ips_1h']          = unique_ips
            grp['priv_esc_count_1h']      = priv_esc_count

            out_rows.append(grp)

        df = pd.concat(out_rows, ignore_index=True)

        # --------------- derived ratio -------------------------------------
        total_logins = df['failed_login_count_1h'] + df['success_login_count_1h']
        df['failed_login_ratio'] = np.where(
            total_logins > 0,
            df['failed_login_count_1h'] / total_logins,
            0.0
        )

        # drop helper epoch column
        df.drop(columns=['_epoch'], inplace=True, errors='ignore')

        return df
    
    def extract_statistical_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract statistical features.
        
        Features:
        - event_count_per_user (daily)
        - deviation_from_avg_activity
        - rare_event_flag
        """
        logger.info("Extracting statistical features...")
        
        # Daily event count per user
        df['date'] = df['timestamp'].dt.date
        daily_counts = df.groupby(['user', 'date']).size().reset_index(name='daily_event_count')
        df = df.merge(daily_counts, on=['user', 'date'], how='left')
        
        # Average daily activity per user
        avg_daily = df.groupby('user')['daily_event_count'].transform('mean')
        std_daily = df.groupby('user')['daily_event_count'].transform('std').fillna(1)
        
        # Z-score deviation
        df['activity_zscore'] = (df['daily_event_count'] - avg_daily) / std_daily
        df['is_unusual_activity'] = (np.abs(df['activity_zscore']) > 2).astype(int)
        
        # Rare event types (< 1% of all events)
        event_freq = df['event_type'].value_counts(normalize=True)
        rare_events = event_freq[event_freq < 0.01].index
        df['is_rare_event'] = df['event_type'].isin(rare_events).astype(int)
        
        return df
    
    def extract_ip_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract IP-based features.
        
        Features:
        - is_internal_ip
        - is_suspicious_ip (simple heuristic)
        - ip_reputation_score (placeholder for threat intel)
        """
        logger.info("Extracting IP features...")
        
        df['source_ip'] = df['source_ip'].fillna('0.0.0.0')
        
        # Internal IP detection (RFC 1918)
        def is_internal(ip):
            if pd.isna(ip) or ip == '0.0.0.0':
                return 0
            parts = ip.split('.')
            if len(parts) != 4:
                return 0
            try:
                first = int(parts[0])
                second = int(parts[1])
                return int(first == 10 or 
                          (first == 172 and 16 <= second <= 31) or
                          (first == 192 and second == 168))
            except:
                return 0
        
        df['is_internal_ip'] = df['source_ip'].apply(is_internal)
        
        # Simple suspicious IP heuristic (external IPs with failed logins)
        failed_ips = df[df['is_failed_login'] == 1]['source_ip'].unique()
        df['is_suspicious_ip'] = ((df['source_ip'].isin(failed_ips)) & 
                                  (df['is_internal_ip'] == 0)).astype(int)
        
        # Placeholder for threat intel score (would integrate with real threat feeds)
        df['ip_reputation_score'] = np.where(df['is_suspicious_ip'] == 1, 0.7, 0.1)
        
        return df
    
    def extract_sequence_features(self, df: pd.DataFrame, lookback=5) -> pd.DataFrame:
        """
        Extract sequence-based features for correlation.
        
        Features:
        - event_sequence (last N events per user)
        - attack_chain_indicator
        """
        logger.info("Extracting sequence features...")
        
        df = df.sort_values(['user', 'timestamp'])
        
        # Last N events per user (simplified)
        df['prev_event_1'] = df.groupby('user')['event_type'].shift(1)
        df['prev_event_2'] = df.groupby('user')['event_type'].shift(2)
        df['prev_event_3'] = df.groupby('user')['event_type'].shift(3)
        
        # Attack chain patterns (simplified rule-based)
        df['attack_chain_score'] = 0.0
        
        # Pattern 1: Failed login → Success → Priv Esc
        pattern1 = ((df['prev_event_2'].str.contains('failed', case=False, na=False)) &
                   (df['prev_event_1'].str.contains('success', case=False, na=False)) &
                   (df['event_type'].str.contains('privilege', case=False, na=False)))
        
        # Pattern 2: Priv Esc → Multiple host access
        pattern2 = ((df['prev_event_1'].str.contains('privilege', case=False, na=False)) &
                   (df['unique_hosts_1h'] > 10))
        
        # Pattern 3: Night activity + Data transfer
        pattern3 = ((df['is_night'] == 1) &
                   (df['event_type'].str.contains('transfer|exfil', case=False, na=False)))
        
        df.loc[pattern1, 'attack_chain_score'] += 0.3
        df.loc[pattern2, 'attack_chain_score'] += 0.4
        df.loc[pattern3, 'attack_chain_score'] += 0.3
        
        return df
    
    def create_ml_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create final ML-ready feature set.
        
        Returns:
            DataFrame with engineered features ready for ML models
        """
        logger.info("Creating ML feature set...")
        
        # Apply all feature extraction methods
        df = self.extract_temporal_features(df)
        df = self.extract_behavioral_features(df)
        df = self.extract_statistical_features(df)
        df = self.extract_ip_features(df)
        df = self.extract_sequence_features(df)
        
        # Fill missing values
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        df[numeric_cols] = df[numeric_cols].fillna(0)
        
        # Select final feature set for ML
        ml_features = [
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
            'attack_chain_score'
        ]
        
        # Ensure all features exist
        for feature in ml_features:
            if feature not in df.columns:
                logger.warning(f"Feature {feature} not found, creating with zeros")
                df[feature] = 0
        
        self.feature_names = ml_features
        
        logger.info(f"Created {len(ml_features)} ML features")
        return df


def prepare_training_data(input_file: str, output_file: str) -> pd.DataFrame:
    """
    Prepare training data with engineered features.
    
    Args:
        input_file: Path to raw logs CSV
        output_file: Path to save featured logs
    
    Returns:
        DataFrame with ML features
    """
    # Load data
    df = pd.read_csv(input_file, parse_dates=['timestamp'])
    logger.info(f"Loaded {len(df)} logs from {input_file}")
    
    # Engineer features
    engineer = SecurityFeatureEngineer()
    df_featured = engineer.create_ml_features(df)
    
    # Save
    df_featured.to_csv(output_file, index=False)
    logger.info(f"Saved featured data to {output_file}")
    
    # Print feature summary
    print("\n" + "="*60)
    print("FEATURE ENGINEERING SUMMARY")
    print("="*60)
    print(f"Total features: {len(engineer.feature_names)}")
    print("\nFeature list:")
    for i, feature in enumerate(engineer.feature_names, 1):
        print(f"  {i:2d}. {feature}")
    print("="*60 + "\n")
    
    return df_featured


if __name__ == "__main__":
    prepare_training_data(
        input_file="data/processed_logs/normalized_logs.csv",
        output_file="data/processed_logs/features.csv"
    )

