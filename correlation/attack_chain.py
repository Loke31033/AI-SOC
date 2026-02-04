"""
Attack Correlation Engine
==========================
Correlates multiple alerts into attack chains and incidents.

Detects multi-stage attacks:
- Reconnaissance → Exploitation → Privilege Escalation → Exfiltration
- Brute Force → Successful Login → Lateral Movement
- Initial Access → Persistence → Command & Control
"""

import pandas as pd
import numpy as np
from datetime import timedelta
from typing import List, Dict, Tuple
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AttackCorrelator:
    """Correlates security events into attack chains."""
    
    def __init__(self, time_window_minutes=60):
        """
        Initialize Attack Correlator.
        
        Args:
            time_window_minutes: Time window for correlating events
        """
        self.time_window = timedelta(minutes=time_window_minutes)
        
        # Define attack patterns (simplified MITRE ATT&CK mapping)
        self.attack_patterns = self._define_attack_patterns()
    
    def _define_attack_patterns(self) -> Dict:
        """
        Define known attack patterns with MITRE ATT&CK mappings.
        
        Returns:
            Dictionary of attack patterns
        """
        patterns = {
            'credential_stuffing': {
                'name': 'Credential Stuffing Attack',
                'mitre_id': 'T1110.004',
                'sequence': ['login_failed', 'login_failed', 'login_success'],
                'min_events': 10,
                'severity': 'Critical',
                'description': 'Multiple failed logins followed by success',
                'response': 'Force password reset, enable MFA, investigate account activity'
            },
            
            'privilege_escalation_chain': {
                'name': 'Privilege Escalation Chain',
                'mitre_id': 'T1548',
                'sequence': ['login_success', 'privilege_escalation', 'user_added_to_admin_group'],
                'min_events': 3,
                'severity': 'Critical',
                'description': 'User gains elevated privileges',
                'response': 'Revoke elevated privileges, review audit logs, interview user'
            },
            
            'lateral_movement': {
                'name': 'Lateral Movement',
                'mitre_id': 'T1021',
                'sequence': ['login_success', 'remote_access', 'remote_access'],
                'min_events': 5,
                'severity': 'Suspicious',
                'description': 'User accessing multiple systems rapidly',
                'response': 'Monitor network traffic, review accessed systems, check for data staging'
            },
            
            'data_exfiltration': {
                'name': 'Data Exfiltration',
                'mitre_id': 'T1041',
                'sequence': ['privilege_escalation', 'large_data_transfer', 'large_data_transfer'],
                'min_events': 3,
                'severity': 'Critical',
                'description': 'Privileged access followed by large data transfers',
                'response': 'Block external transfers, isolate system, forensic analysis'
            },
            
            'insider_threat': {
                'name': 'Insider Threat Activity',
                'mitre_id': 'Various',
                'sequence': ['sensitive_file_access', 'sensitive_file_access'],
                'time_of_day': 'night',
                'min_events': 10,
                'severity': 'Suspicious',
                'description': 'Unusual access to sensitive files outside business hours',
                'response': 'Review file access logs, interview user, check for data staging'
            }
        }
        
        return patterns
    
    def correlate_user_events(self, df: pd.DataFrame, user: str) -> List[Dict]:
        """
        Correlate events for a single user.
        
        Args:
            df: DataFrame with all events
            user: Username to analyze
        
        Returns:
            List of detected attack chains
        """
        # Filter events for this user
        user_events = df[df['user'] == user].sort_values('timestamp').copy()
        
        if len(user_events) < 3:
            return []
        
        detected_chains = []
        
        # Check each attack pattern
        for pattern_id, pattern in self.attack_patterns.items():
            chain = self._detect_pattern(user_events, pattern, pattern_id)
            if chain:
                detected_chains.extend(chain)
        
        return detected_chains
    
    def _detect_pattern(self, events: pd.DataFrame, pattern: Dict, 
                       pattern_id: str) -> List[Dict]:
        """
        Detect specific attack pattern in event sequence.
        
        Args:
            events: User's events sorted by time
            pattern: Attack pattern definition
            pattern_id: Pattern identifier
        
        Returns:
            List of detected attack chains
        """
        detected = []
        sequence = pattern['sequence']
        min_events = pattern.get('min_events', len(sequence))
        
        # Sliding window approach
        for i in range(len(events) - len(sequence) + 1):
            window_end = i + len(sequence)
            window_events = events.iloc[i:window_end]
            
            # Check time window
            time_diff = window_events.iloc[-1]['timestamp'] - window_events.iloc[0]['timestamp']
            if time_diff > self.time_window:
                continue
            
            # Check if sequence matches
            event_types = window_events['event_type'].tolist()
            
            # Flexible matching (subsequence)
            if self._matches_sequence(event_types, sequence):
                # Additional constraints
                if pattern.get('time_of_day') == 'night':
                    if not any(window_events['is_night'] == 1):
                        continue
                
                # Calculate risk score
                risk_score = self._calculate_chain_risk(window_events, pattern)
                
                chain = {
                    'pattern_id': pattern_id,
                    'pattern_name': pattern['name'],
                    'mitre_id': pattern['mitre_id'],
                    'user': window_events.iloc[0]['user'],
                    'start_time': window_events.iloc[0]['timestamp'],
                    'end_time': window_events.iloc[-1]['timestamp'],
                    'duration_minutes': time_diff.total_seconds() / 60,
                    'event_count': len(window_events),
                    'events': window_events.to_dict('records'),
                    'severity': pattern['severity'],
                    'risk_score': risk_score,
                    'description': pattern['description'],
                    'recommended_response': pattern['response']
                }
                
                detected.append(chain)
        
        return detected
    
    def _matches_sequence(self, event_types: List[str], pattern: List[str]) -> bool:
        """
        Check if event types match the pattern (flexible matching).
        
        Args:
            event_types: List of event types
            pattern: Pattern sequence to match
        
        Returns:
            True if pattern matches
        """
        # Simple subsequence matching
        pattern_idx = 0
        
        for event in event_types:
            if pattern_idx < len(pattern):
                # Partial string matching
                if pattern[pattern_idx].lower() in event.lower():
                    pattern_idx += 1
        
        return pattern_idx == len(pattern)
    
    def _calculate_chain_risk(self, events: pd.DataFrame, pattern: Dict) -> float:
        """
        Calculate risk score for attack chain.
        
        Args:
            events: Events in the chain
            pattern: Pattern definition
        
        Returns:
            Risk score (0-100)
        """
        base_score = {'Critical': 90, 'Suspicious': 60, 'Low': 30}
        score = base_score.get(pattern['severity'], 50)
        
        # Adjust based on UEBA scores (if available)
        if 'ueba_anomaly_score' in events.columns:
            avg_ueba = events['ueba_anomaly_score'].mean()
            score = (score + avg_ueba) / 2
        
        # Adjust based on time of day
        if events['is_night'].sum() > 0:
            score += 10
        
        # Adjust based on failed logins
        if 'failed_login_count_1h' in events.columns:
            if events['failed_login_count_1h'].max() > 10:
                score += 15
        
        # Adjust based on privilege escalation
        if events['event_type'].str.contains('privilege', case=False, na=False).any():
            score += 10
        
        return min(score, 100)
    
    def correlate_all(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Correlate events for all users.
        
        Args:
            df: DataFrame with all events
        
        Returns:
            DataFrame with detected incident chains
        """
        logger.info("Correlating events into attack chains...")
        
        all_chains = []
        unique_users = df['user'].unique()
        
        for user in unique_users:
            chains = self.correlate_user_events(df, user)
            all_chains.extend(chains)
        
        if not all_chains:
            logger.info("No attack chains detected")
            return pd.DataFrame()
        
        # Convert to DataFrame
        df_incidents = pd.DataFrame(all_chains)
        
        # Sort by risk score
        df_incidents = df_incidents.sort_values('risk_score', ascending=False)
        
        # Add incident ID
        df_incidents['incident_id'] = ['INC-' + str(i+1).zfill(6) 
                                       for i in range(len(df_incidents))]
        
        logger.info(f"Detected {len(df_incidents)} attack chains")
        logger.info(f"Critical: {(df_incidents['severity'] == 'Critical').sum()}")
        logger.info(f"Suspicious: {(df_incidents['severity'] == 'Suspicious').sum()}")
        
        return df_incidents
    
    def get_incident_summary(self, incident: Dict) -> str:
        """
        Generate human-readable incident summary.
        
        Args:
            incident: Incident dictionary
        
        Returns:
            Summary string
        """
        summary = f"""
INCIDENT: {incident['incident_id']}
Pattern: {incident['pattern_name']} ({incident['mitre_id']})
Severity: {incident['severity']} | Risk Score: {incident['risk_score']:.0f}/100

User: {incident['user']}
Timeline: {incident['start_time']} to {incident['end_time']}
Duration: {incident['duration_minutes']:.0f} minutes
Event Count: {incident['event_count']}

Description:
{incident['description']}

Recommended Response:
{incident['recommended_response']}
"""
        return summary


def generate_incident_report(df_incidents: pd.DataFrame, 
                            output_file: str = None) -> str:
    """
    Generate comprehensive incident report.
    
    Args:
        df_incidents: DataFrame with incidents
        output_file: Optional file path to save report
    
    Returns:
        Report as string
    """
    if len(df_incidents) == 0:
        return "No incidents detected."
    
    report = []
    report.append("="*80)
    report.append("SECURITY INCIDENT CORRELATION REPORT")
    report.append("="*80)
    report.append(f"\nTotal Incidents Detected: {len(df_incidents)}")
    report.append(f"Critical: {(df_incidents['severity'] == 'Critical').sum()}")
    report.append(f"Suspicious: {(df_incidents['severity'] == 'Suspicious').sum()}")
    report.append("\n" + "="*80)
    
    # Top 5 highest risk incidents
    report.append("\nTOP 5 HIGHEST RISK INCIDENTS:")
    report.append("-"*80)
    
    for idx, incident in df_incidents.head(5).iterrows():
        correlator = AttackCorrelator()
        summary = correlator.get_incident_summary(incident)
        report.append(summary)
        report.append("-"*80)
    
    report_text = "\n".join(report)
    
    if output_file:
        with open(output_file, 'w') as f:
            f.write(report_text)
        logger.info(f"Report saved to {output_file}")
    
    return report_text

def run_attack_correlation():
    """
    Run attack correlation on classified SOC alerts.
    """
    input_path = "data/processed_logs/predictions.csv"
    incidents_path = "data/processed_logs/incidents.json"
    report_path = "data/processed_logs/incident_report.txt"

    if not pd.io.common.file_exists(input_path):
        raise FileNotFoundError(
            f"{input_path} not found. Run train_pipeline.py first."
        )

    df = pd.read_csv(input_path, parse_dates=["timestamp"])

    correlator = AttackCorrelator(time_window_minutes=60)
    df_incidents = correlator.correlate_all(df)

    if df_incidents.empty:
        print("No attack chains detected.")
        return

    # Save incidents
    df_incidents.to_json(incidents_path, orient="records", indent=2, date_format="iso")
    print(f"✓ Incidents saved to: {incidents_path}")

    # Generate human-readable report
    report = generate_incident_report(df_incidents, report_path)
    print("\n" + report)



if __name__ == "__main__":
    try:
        run_attack_correlation()
    except Exception:
        logger.error("Attack correlation failed", exc_info=True)

