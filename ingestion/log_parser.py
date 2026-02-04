"""
Log Parser Module
==================
Ingests and normalizes logs from multiple sources into a unified format.

Supported formats:
- Linux auth.log
- Windows Event Logs (CSV export)
- Firewall logs
- Web server access logs
"""

import re
import pandas as pd
from datetime import datetime
from typing import Dict, List, Optional
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class LogParser:
    """Universal log parser for multiple security log formats."""
    
    def __init__(self):
        self.parsed_logs = []
        
    def parse_linux_auth(self, log_line: str) -> Optional[Dict]:
        """
        Parse Linux auth.log format.
        
        Example:
        Jan 15 10:32:15 server sshd[1234]: Failed password for root from 192.168.1.100
        """
        pattern = r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.+)'
        match = re.match(pattern, log_line)
        
        if not match:
            return None
            
        timestamp_str, host, process, message = match.groups()
        
        # Determine event type
        event_type = self._classify_auth_event(message)
        
        # Extract user and source IP
        user = self._extract_user(message)
        source_ip = self._extract_ip(message)
        
        return {
            'timestamp': self._normalize_timestamp(timestamp_str),
            'host': host,
            'process': process,
            'event_type': event_type,
            'user': user,
            'source_ip': source_ip,
            'message': message,
            'log_source': 'linux_auth'
        }
    
    def parse_windows_event(self, row: Dict) -> Dict:
        """
        Parse Windows Event Log (CSV format).
        
        Expected columns: Timestamp, EventID, Level, User, Message
        """
        event_id = int(row.get('EventID', 0))
        
        # Map Windows Event IDs to event types
        event_map = {
            4624: 'login_success',
            4625: 'login_failed',
            4672: 'privilege_escalation',
            4688: 'process_created',
            4689: 'process_terminated',
            4698: 'scheduled_task_created',
            4720: 'user_created',
            4726: 'user_deleted',
            4732: 'user_added_to_group',
            4756: 'user_added_to_admin_group'
        }
        
        event_type = event_map.get(event_id, 'unknown')
        
        return {
            'timestamp': pd.to_datetime(row['Timestamp']),
            'host': row.get('Computer', 'unknown'),
            'process': 'windows_event',
            'event_type': event_type,
            'user': row.get('User', 'unknown'),
            'source_ip': self._extract_ip(row.get('Message', '')),
            'message': row.get('Message', ''),
            'event_id': event_id,
            'log_source': 'windows_event'
        }
    
    def parse_firewall_log(self, log_line: str) -> Optional[Dict]:
        """
        Parse firewall log format.
        
        Example:
        2024-01-15 10:30:45 DENY 192.168.1.100 -> 10.0.0.5:443 TCP
        """
        pattern = r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\w+)\s+(\S+)\s+->\s+(\S+):(\d+)\s+(\w+)'
        match = re.match(pattern, log_line)
        
        if not match:
            return None
            
        timestamp_str, action, src_ip, dst_ip, dst_port, protocol = match.groups()
        
        return {
            'timestamp': pd.to_datetime(timestamp_str),
            'host': 'firewall',
            'process': 'firewall',
            'event_type': f'firewall_{action.lower()}',
            'user': 'system',
            'source_ip': src_ip,
            'destination_ip': dst_ip,
            'destination_port': int(dst_port),
            'protocol': protocol,
            'message': log_line,
            'log_source': 'firewall'
        }
    
    def parse_web_access_log(self, log_line: str) -> Optional[Dict]:
        """
        Parse Apache/Nginx access log format.
        
        Example:
        192.168.1.100 - - [15/Jan/2024:10:30:45 +0000] "GET /admin HTTP/1.1" 200 1234
        """
        pattern = r'(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"(\w+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)'
        match = re.match(pattern, log_line)
        
        if not match:
            return None
            
        ip, timestamp_str, method, path, status, size = match.groups()
        
        # Detect suspicious paths
        suspicious_paths = ['/admin', '/wp-admin', '/.env', '/config', '/phpmyadmin']
        is_suspicious = any(sp in path for sp in suspicious_paths)
        
        return {
            'timestamp': self._parse_web_timestamp(timestamp_str),
            'host': 'webserver',
            'process': 'httpd',
            'event_type': 'web_access',
            'user': 'anonymous',
            'source_ip': ip,
            'http_method': method,
            'http_path': path,
            'http_status': int(status),
            'bytes_sent': int(size),
            'is_suspicious': is_suspicious,
            'message': log_line,
            'log_source': 'web_access'
        }
    
    def _classify_auth_event(self, message: str) -> str:
        """Classify authentication event type from message."""
        message_lower = message.lower()
        
        if 'accepted' in message_lower or 'successful' in message_lower:
            return 'login_success'
        elif 'failed' in message_lower or 'invalid' in message_lower:
            return 'login_failed'
        elif 'sudo' in message_lower or 'privilege' in message_lower:
            return 'privilege_escalation'
        elif 'session opened' in message_lower:
            return 'session_start'
        elif 'session closed' in message_lower:
            return 'session_end'
        else:
            return 'unknown'
    
    def _extract_user(self, message: str) -> str:
        """Extract username from log message."""
        patterns = [
            r'for (\w+)',
            r'user[=\s]+(\w+)',
            r'by (\w+)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, message, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return 'unknown'
    
    def _extract_ip(self, message: str) -> Optional[str]:
        """Extract IP address from message."""
        pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        match = re.search(pattern, message)
        return match.group(0) if match else None
    
    def _normalize_timestamp(self, timestamp_str: str) -> pd.Timestamp:
        """Normalize various timestamp formats."""
        try:
            # Try parsing as "Jan 15 10:32:15"
            dt = datetime.strptime(timestamp_str, '%b %d %H:%M:%S')
            # Add current year
            dt = dt.replace(year=datetime.now().year)
            return pd.Timestamp(dt)
        except:
            return pd.Timestamp.now()
    
    def _parse_web_timestamp(self, timestamp_str: str) -> pd.Timestamp:
        """Parse web server timestamp format."""
        try:
            # Format: 15/Jan/2024:10:30:45 +0000
            dt = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            return pd.Timestamp(dt)
        except:
            return pd.Timestamp.now()
    
    def parse_file(self, filepath: str, log_type: str) -> pd.DataFrame:
        """
        Parse an entire log file.
        
        Args:
            filepath: Path to log file
            log_type: One of 'linux_auth', 'windows_event', 'firewall', 'web_access'
        
        Returns:
            DataFrame with normalized logs
        """
        logs = []
        
        if log_type == 'windows_event':
            # CSV format
            df = pd.read_csv(filepath)
            for _, row in df.iterrows():
                log_entry = self.parse_windows_event(row.to_dict())
                logs.append(log_entry)
        else:
            # Text file format
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    if log_type == 'linux_auth':
                        log_entry = self.parse_linux_auth(line)
                    elif log_type == 'firewall':
                        log_entry = self.parse_firewall_log(line)
                    elif log_type == 'web_access':
                        log_entry = self.parse_web_access_log(line)
                    else:
                        continue
                    
                    if log_entry:
                        logs.append(log_entry)
        
        if not logs:
            logger.warning(f"No logs parsed from {filepath}")
            return pd.DataFrame()
        
        df = pd.DataFrame(logs)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        
        logger.info(f"Parsed {len(df)} logs from {filepath}")
        return df


def normalize_logs(log_files: Dict[str, str]) -> pd.DataFrame:
    """
    Normalize multiple log files into unified format.
    
    Args:
        log_files: Dict mapping log_type -> filepath
        Example: {'linux_auth': 'auth.log', 'windows_event': 'events.csv'}
    
    Returns:
        Unified DataFrame with all normalized logs
    """
    parser = LogParser()
    all_logs = []
    
    for log_type, filepath in log_files.items():
        try:
            df = parser.parse_file(filepath, log_type)
            all_logs.append(df)
        except Exception as e:
            logger.error(f"Error parsing {filepath}: {e}")
    
    if not all_logs:
        return pd.DataFrame()
    
    # Combine all logs
    combined = pd.concat(all_logs, ignore_index=True)
    combined = combined.sort_values('timestamp')
    
    # Add derived fields
    combined['hour'] = combined['timestamp'].dt.hour
    combined['day_of_week'] = combined['timestamp'].dt.dayofweek
    combined['is_weekend'] = combined['day_of_week'].isin([5, 6])
    combined['is_night'] = combined['hour'].isin(range(0, 6))
    
    logger.info(f"Total normalized logs: {len(combined)}")
    return combined

def normalize_training_data():
    """
    Normalize generated training data into SOC standard format.
    """
    input_path = "data/processed_logs/training_data.csv"
    output_path = "data/processed_logs/normalized_logs.csv"

    df = pd.read_csv(input_path)

    # Select & rename to SOC standard fields
    normalized = pd.DataFrame({
        "timestamp": pd.to_datetime(df["timestamp"]),
        "user": df["user"],
        "source_ip": df["source_ip"],
        "event_type": df["event_type"],
        "host": df["host"],
        "process": df["process"],
        "label": df["label"]
    })

    normalized = normalized.sort_values("timestamp")
    normalized.to_csv(output_path, index=False)

    print(f"Normalized logs saved to: {output_path}")
    print(f"Total records: {len(normalized)}")



if __name__ == "__main__":
    normalize_training_data()
