import sqlite3
import json
from datetime import datetime
import logging
import numpy as np

logger = logging.getLogger(__name__)

class NumpyEncoder(json.JSONEncoder):
    """Custom JSON encoder to handle numpy types"""
    def default(self, obj):
        if isinstance(obj, np.integer):
            return int(obj)
        elif isinstance(obj, np.floating):
            return float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        return super(NumpyEncoder, self).default(obj)

class AttackDatabase:
    def __init__(self, db_path='iot_attacks.db'):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the database and create tables if they don't exist"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create attacks table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attacks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    severity TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    packet_data TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create statistics table for daily/hourly aggregations
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attack_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date TEXT NOT NULL,
                    hour INTEGER NOT NULL,
                    attack_type TEXT NOT NULL,
                    count INTEGER DEFAULT 1,
                    UNIQUE(date, hour, attack_type)
                )
            ''')
            
            # Create index for better query performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON attacks(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_attack_type ON attacks(attack_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_severity ON attacks(severity)')
            
            conn.commit()
            conn.close()
            logger.info("Database initialized successfully")
            
        except Exception as e:
            logger.error(f"Error initializing database: {e}")
    
    def save_attack(self, attack_data):
        """Save an attack record to the database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO attacks 
                (timestamp, attack_type, confidence, severity, source_ip, destination_ip, protocol, packet_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                attack_data['timestamp'],
                attack_data['attack_type'],
                attack_data['confidence'],
                attack_data['severity'],
                attack_data['source_ip'],
                attack_data['destination_ip'],
                attack_data['protocol'],
                json.dumps(attack_data.get('packet_data', {}), cls=NumpyEncoder)
            ))
            
            # Update statistics
            dt = datetime.fromisoformat(attack_data['timestamp'].replace('Z', '+00:00'))
            date_str = dt.strftime('%Y-%m-%d')
            hour = dt.hour
            
            cursor.execute('''
                INSERT OR REPLACE INTO attack_stats (date, hour, attack_type, count)
                VALUES (?, ?, ?, COALESCE((SELECT count FROM attack_stats WHERE date=? AND hour=? AND attack_type=?), 0) + 1)
            ''', (date_str, hour, attack_data['attack_type'], date_str, hour, attack_data['attack_type']))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error saving attack to database: {e}")
            return False
    
    def get_recent_attacks(self, limit=50):
        """Get recent attacks from the database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, timestamp, attack_type, confidence, severity, source_ip, destination_ip, protocol, packet_data
                FROM attacks 
                ORDER BY created_at DESC 
                LIMIT ?
            ''', (limit,))
            
            attacks = []
            for row in cursor.fetchall():
                # Parse packet data to get packet size
                packet_data = {}
                try:
                    if row[8]:  # packet_data field
                        packet_data = json.loads(row[8])
                except:
                    pass
                
                # Calculate packet size (simulate if not available)
                try:
                    packet_size = packet_data.get('packet_size', 64 + (row[0] % 1400) if isinstance(row[0], int) else 64 + hash(str(row[0])) % 1400)
                except:
                    packet_size = 64 + hash(str(row[1])) % 1400  # Use timestamp as fallback
                
                attacks.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'attack_type': row[2],
                    'confidence': row[3],
                    'severity': row[4],
                    'source_ip': row[5],
                    'destination_ip': row[6],
                    'protocol': row[7],
                    'packet_size': packet_size
                })
            
            conn.close()
            return attacks
            
        except Exception as e:
            logger.error(f"Error retrieving attacks from database: {e}")
            return []
    
    def get_attack_statistics(self):
        """Get attack statistics from the database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Total attacks
            cursor.execute('SELECT COUNT(*) FROM attacks')
            total_attacks = cursor.fetchone()[0]
            
            # Attacks by type
            cursor.execute('''
                SELECT attack_type, COUNT(*) 
                FROM attacks 
                WHERE attack_type != 'BenignTraffic'
                GROUP BY attack_type
            ''')
            attack_types = dict(cursor.fetchall())
            
            # Benign traffic count
            cursor.execute('SELECT COUNT(*) FROM attacks WHERE attack_type = "BenignTraffic"')
            benign_count = cursor.fetchone()[0]
            
            # Recent activity (last 24 hours)
            cursor.execute('''
                SELECT COUNT(*) FROM attacks 
                WHERE datetime(created_at) > datetime('now', '-24 hours')
            ''')
            recent_attacks = cursor.fetchone()[0]
            
            conn.close()
            
            return {
                'total_packets': total_attacks,
                'attacks_detected': total_attacks - benign_count,
                'benign_traffic': benign_count,
                'attack_types': attack_types,
                'recent_24h': recent_attacks
            }
            
        except Exception as e:
            logger.error(f"Error getting statistics from database: {e}")
            return {
                'total_packets': 0,
                'attacks_detected': 0,
                'benign_traffic': 0,
                'attack_types': {},
                'recent_24h': 0
            }
    
    def get_attacks_by_date_range(self, start_date, end_date):
        """Get attacks within a specific date range"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT timestamp, attack_type, confidence, severity, source_ip, destination_ip, protocol
                FROM attacks 
                WHERE date(created_at) BETWEEN ? AND ?
                ORDER BY created_at DESC
            ''', (start_date, end_date))
            
            attacks = []
            for row in cursor.fetchall():
                attacks.append({
                    'timestamp': row[0],
                    'attack_type': row[1],
                    'confidence': row[2],
                    'severity': row[3],
                    'source_ip': row[4],
                    'destination_ip': row[5],
                    'protocol': row[6]
                })
            
            conn.close()
            return attacks
            
        except Exception as e:
            logger.error(f"Error retrieving attacks by date range: {e}")
            return []
    
    def get_stats(self):
        """Get basic database statistics for blockchain API"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Total attacks
            cursor.execute('SELECT COUNT(*) FROM attacks')
            total_attacks = cursor.fetchone()[0]
            
            # Latest attack timestamp
            cursor.execute('SELECT timestamp FROM attacks ORDER BY created_at DESC LIMIT 1')
            latest_result = cursor.fetchone()
            latest_attack = latest_result[0] if latest_result else ''
            
            conn.close()
            
            return {
                'total_attacks': total_attacks,
                'latest_attack': latest_attack
            }
            
        except Exception as e:
            logger.error(f"Error getting basic stats from database: {e}")
            return {
                'total_attacks': 0,
                'latest_attack': ''
            }
    
    def clear_old_records(self, days_to_keep=30):
        """Clear old records to manage database size"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                DELETE FROM attacks 
                WHERE datetime(created_at) < datetime('now', '-{} days')
            '''.format(days_to_keep))
            
            cursor.execute('''
                DELETE FROM attack_stats 
                WHERE date < date('now', '-{} days')
            '''.format(days_to_keep))
            
            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()
            
            logger.info(f"Cleared {deleted_count} old records")
            return deleted_count
            
        except Exception as e:
            logger.error(f"Error clearing old records: {e}")
            return 0
