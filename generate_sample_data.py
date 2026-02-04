"""
Sample Data Generator
=====================
Generates realistic security log data for training and testing.

Creates scenarios:
- Normal user behavior
- Failed login attempts (brute force)
- Privilege escalation
- Lateral movement
- Data exfiltration
- Insider threats
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import os

# Seed for reproducibility
np.random.seed(42)
random.seed(42)


class SecurityLogGenerator:
    """Generate realistic security logs with attack scenarios."""
    
    def __init__(self, num_days=30, users_count=100):
        self.num_days = num_days
        self.users_count = users_count
        
        # User profiles
        self.normal_users = [f"user{i:03d}" for i in range(1, users_count - 10)]
        self.admin_users = [f"admin{i:02d}" for i in range(1, 6)]
        self.suspicious_users = [f"contractor{i:02d}" for i in range(1, 6)]
        
        # IP pools
        self.internal_ips = [f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}" 
                           for _ in range(users_count)]
        self.external_ips = [f"{random.randint(100, 200)}.{random.randint(1, 255)}."
                           f"{random.randint(1, 255)}.{random.randint(1, 255)}" 
                           for _ in range(50)]
        
        self.start_date = datetime.now() - timedelta(days=num_days)
        self.logs = []
    
    def generate_normal_behavior(self):
        """Generate normal user login/logout patterns."""
        print("Generating normal user behavior...")
        
        for day in range(self.num_days):
            current_date = self.start_date + timedelta(days=day)
            
            # Skip weekends for most users
            if current_date.weekday() >= 5:
                if random.random() > 0.1:  # 10% work on weekends
                    continue
            
            for user in self.normal_users:
                # Login time: 8 AM - 10 AM
                login_hour = random.randint(8, 10)
                login_minute = random.randint(0, 59)
                login_time = current_date.replace(hour=login_hour, minute=login_minute)
                
                # Successful login
                self.logs.append({
                    'timestamp': login_time,
                    'user': user,
                    'source_ip': random.choice(self.internal_ips),
                    'event_type': 'login_success',
                    'host': 'workstation',
                    'process': 'sshd',
                    'message': f'Accepted password for {user}',
                    'label': 0  # Benign
                })
                
                # Random activities during work hours
                for _ in range(random.randint(5, 15)):
                    activity_hour = random.randint(login_hour, 17)
                    activity_time = current_date.replace(
                        hour=activity_hour,
                        minute=random.randint(0, 59)
                    )
                    
                    self.logs.append({
                        'timestamp': activity_time,
                        'user': user,
                        'source_ip': random.choice(self.internal_ips),
                        'event_type': random.choice(['file_access', 'process_created']),
                        'host': 'fileserver',
                        'process': 'smbd',
                        'message': f'{user} accessed file',
                        'label': 0
                    })
                
                # Logout: 5 PM - 6 PM
                logout_hour = random.randint(17, 18)
                logout_time = current_date.replace(hour=logout_hour, minute=random.randint(0, 59))
                
                self.logs.append({
                    'timestamp': logout_time,
                    'user': user,
                    'source_ip': random.choice(self.internal_ips),
                    'event_type': 'session_end',
                    'host': 'workstation',
                    'process': 'sshd',
                    'message': f'Session closed for {user}',
                    'label': 0
                })
    
    def generate_brute_force_attack(self):
        """Generate brute force login attempt pattern."""
        print("Generating brute force attack scenarios...")
        
        for _ in range(5):  # 5 brute force attacks
            attack_day = random.randint(min(5, self.num_days - 1), self.num_days - 1)
            attack_date = self.start_date + timedelta(days=attack_day)
            attack_hour = random.randint(0, 23)
            
            attacker_ip = random.choice(self.external_ips)
            sample_size = min(10, len(self.normal_users))
            target_users = random.sample(self.normal_users, sample_size)
            
            # Rapid failed login attempts
            for i in range(50):
                timestamp = attack_date.replace(
                    hour=attack_hour,
                    minute=random.randint(0, 59),
                    second=random.randint(0, 59)
                )
                
                self.logs.append({
                    'timestamp': timestamp,
                    'user': random.choice(target_users),
                    'source_ip': attacker_ip,
                    'event_type': 'login_failed',
                    'host': 'gateway',
                    'process': 'sshd',
                    'message': f'Failed password for {random.choice(target_users)} from {attacker_ip}',
                    'label': 2  # Critical
                })
    
    def generate_privilege_escalation(self):
        """Generate privilege escalation scenarios."""
        print("Generating privilege escalation scenarios...")
        
        for _ in range(3):
            _lo = min(10, self.num_days - 1)
            attack_day = random.randint(_lo, self.num_days - 1)
            attack_date = self.start_date + timedelta(days=attack_day)
            
            attacker = random.choice(self.suspicious_users)
            
            # Normal login
            login_time = attack_date.replace(hour=random.randint(9, 17), minute=0)
            self.logs.append({
                'timestamp': login_time,
                'user': attacker,
                'source_ip': random.choice(self.internal_ips),
                'event_type': 'login_success',
                'host': 'workstation',
                'process': 'sshd',
                'message': f'Accepted password for {attacker}',
                'label': 0
            })
            
            # Privilege escalation attempt (30 min later)
            priv_esc_time = login_time + timedelta(minutes=30)
            self.logs.append({
                'timestamp': priv_esc_time,
                'user': attacker,
                'source_ip': random.choice(self.internal_ips),
                'event_type': 'privilege_escalation',
                'host': 'server',
                'process': 'sudo',
                'message': f'{attacker} executed sudo command',
                'label': 2  # Critical
            })
            
            # Admin group addition
            admin_add_time = priv_esc_time + timedelta(minutes=5)
            self.logs.append({
                'timestamp': admin_add_time,
                'user': attacker,
                'source_ip': random.choice(self.internal_ips),
                'event_type': 'user_added_to_admin_group',
                'host': 'domain_controller',
                'process': 'net',
                'message': f'{attacker} added to Administrators group',
                'label': 2
            })
    
    def generate_data_exfiltration(self):
        """Generate data exfiltration scenarios."""
        print("Generating data exfiltration scenarios...")
        
        for _ in range(2):
            _lo = min(15, self.num_days - 1)
            attack_day = random.randint(_lo, self.num_days - 1)
            attack_date = self.start_date + timedelta(days=attack_day)
            
            attacker = random.choice(self.suspicious_users)
            
            # Large file transfers at unusual hours
            exfil_time = attack_date.replace(hour=random.randint(0, 5), minute=0)
            
            for _ in range(10):
                self.logs.append({
                    'timestamp': exfil_time + timedelta(minutes=random.randint(0, 60)),
                    'user': attacker,
                    'source_ip': random.choice(self.internal_ips),
                    'event_type': 'large_data_transfer',
                    'host': 'fileserver',
                    'process': 'sftp',
                    'message': f'{attacker} transferred 5GB to external server',
                    'bytes_transferred': random.randint(1000000000, 10000000000),
                    'label': 2
                })
    
    def generate_lateral_movement(self):
        """Generate lateral movement scenarios."""
        print("Generating lateral movement scenarios...")
        
        for _ in range(3):
            _lo = min(12, self.num_days - 1)
            attack_day = random.randint(_lo, self.num_days - 1)
            attack_date = self.start_date + timedelta(days=attack_day)
            
            attacker = random.choice(self.suspicious_users)
            
            # Access multiple servers rapidly
            start_time = attack_date.replace(hour=random.randint(10, 16), minute=0)
            
            for i in range(15):
                access_time = start_time + timedelta(minutes=i * 5)
                
                self.logs.append({
                    'timestamp': access_time,
                    'user': attacker,
                    'source_ip': random.choice(self.internal_ips),
                    'event_type': 'remote_access',
                    'host': f'server{random.randint(1, 30)}',
                    'process': 'psexec',
                    'message': f'{attacker} accessed remote server',
                    'label': 1  # Suspicious
                })
    
    def generate_insider_threat(self):
        """Generate insider threat scenarios."""
        print("Generating insider threat scenarios...")
        
        for _ in range(2):
            _lo = min(20, self.num_days - 1)
            attack_day = random.randint(_lo, self.num_days - 1)
            attack_date = self.start_date + timedelta(days=attack_day)
            
            insider = random.choice(self.suspicious_users)
            
            # Access sensitive files outside normal hours
            access_time = attack_date.replace(hour=random.randint(22, 23), minute=0)
            
            for _ in range(20):
                self.logs.append({
                    'timestamp': access_time + timedelta(minutes=random.randint(0, 120)),
                    'user': insider,
                    'source_ip': random.choice(self.internal_ips),
                    'event_type': 'sensitive_file_access',
                    'host': 'fileserver',
                    'process': 'explorer',
                    'message': f'{insider} accessed /finance/payroll.xlsx',
                    'label': 1
                })
    
    def generate_dataset(self, output_path='data/processed_logs'):
        """Generate complete dataset with all scenarios."""
        
        # Generate all scenarios
        self.generate_normal_behavior()
        self.generate_brute_force_attack()
        self.generate_privilege_escalation()
        self.generate_data_exfiltration()
        self.generate_lateral_movement()
        self.generate_insider_threat()
        
        # Convert to DataFrame
        df = pd.DataFrame(self.logs)
        df = df.sort_values('timestamp').reset_index(drop=True)
        
        # Add additional features
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        df['is_weekend'] = df['day_of_week'].isin([5, 6])
        df['is_night'] = df['hour'].isin(range(0, 6))
        
        # Ensure output directory exists
        os.makedirs(output_path, exist_ok=True)
        
        # Save
        output_file = os.path.join(output_path, 'training_data.csv')
        df.to_csv(output_file, index=False)
        
        print(f"\n{'='*60}")
        print(f"Dataset generated successfully!")
        print(f"{'='*60}")
        print(f"Total logs: {len(df):,}")
        print(f"Benign (0): {(df['label'] == 0).sum():,} ({(df['label'] == 0).sum()/len(df)*100:.1f}%)")
        print(f"Suspicious (1): {(df['label'] == 1).sum():,} ({(df['label'] == 1).sum()/len(df)*100:.1f}%)")
        print(f"Critical (2): {(df['label'] == 2).sum():,} ({(df['label'] == 2).sum()/len(df)*100:.1f}%)")
        print(f"\nSaved to: {output_file}")
        print(f"{'='*60}\n")
        
        return df


if __name__ == "__main__":
    generator = SecurityLogGenerator(num_days=30, users_count=100)
    df = generator.generate_dataset()
    
    # Display sample
    print("\nSample logs:")
    print(df.head(10))
    
    print("\nEvent type distribution:")
    print(df['event_type'].value_counts())
