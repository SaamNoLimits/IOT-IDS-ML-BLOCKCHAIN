import pandas as pd
import numpy as np
import pickle
import json
import os
import sqlite3
from datetime import datetime, timedelta
import logging
import random
from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
import threading
import time
import socket
import lightgbm as lgb
from sklearn.preprocessing import StandardScaler, LabelEncoder
from database import AttackDatabase
from analytics import IDSAnalytics
from report_generator import PDFReportGenerator

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'iot_ids_secret_key'
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables for model and preprocessing
model = None
scaler = None
label_encoder = None
feature_columns = None

# Initialize database
db = AttackDatabase()

# Keep a small in-memory cache for real-time updates
attack_history = []
real_time_stats = {
    'total_packets': 0,
    'attacks_detected': 0,
    'benign_traffic': 0,
    'attack_types': {}
}

# IoT Attack Taxonomy Mapping
taxonomy_map = {
    "Flood Attacks": [
        "DDoS-ICMP_Flood", "DDoS-TCP_Flood", "DDoS-UDP_Flood",
        "DoS-TCP_Flood", "DoS-UDP_Flood", "DoS-SYN_Flood",
        "DDoS-PSHACK_Flood", "DDoS-RSTFINFlood", "DoS-HTTP_Flood",
        "DDoS-SYN_Flood", "DDoS-SynonymousIP_Flood", "DDoS-HTTP_Flood"
    ],
    "Botnet/Mirai Attacks": [
        "Mirai-greeth_flood", "Mirai-udpplain", "Mirai-greip_flood"
    ],
    "Reconnaissance": [
        "Recon-HostDiscovery", "Recon-OSScan", "Recon-PortScan", "Recon-PingSweep"
    ],
    "Spoofing / MITM": [
        "DNS_Spoofing", "MITM-ArpSpoofing"
    ],
    "Injection Attacks": [
        "SqlInjection", "CommandInjection", "XSS"
    ],
    "Backdoors & Exploits": [
        "Backdoor_Malware", "Uploading_Attack", "BrowserHijacking", "DictionaryBruteForce"
    ],
    "Benign": [
        "BenignTraffic"
    ]
}

def load_model():
    """Load the trained LightGBM model and preprocessing objects"""
    global model, scaler, label_encoder, feature_columns
    
    try:
        # Load model (you'll need to save your trained model first)
        model = pickle.load(open('iot_ids_lightgbm_20250819_132715.pkl', 'rb'))
        
        # Create dummy preprocessing objects for demo
        # In production, load your actual scaler and label encoder
        scaler = StandardScaler()
        label_encoder = LabelEncoder()
        
        # Define feature columns based on your model
        feature_columns = [
            'flow_duration', 'Header_Length', 'Protocol Type', 'Duration', 'Rate',
            'Srate', 'Drate', 'fin_flag_number', 'syn_flag_number', 'rst_flag_number',
            'psh_flag_number', 'ack_flag_number', 'ece_flag_number', 'cwr_flag_number',
            'ack_count', 'syn_count', 'fin_count', 'urg_count', 'rst_count',
            'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC', 'TCP', 'UDP',
            'DHCP', 'ARP', 'ICMP', 'IPv', 'LLC', 'Tot sum', 'Min', 'Max', 'AVG',
            'Std', 'Tot size', 'IAT', 'Number', 'Magnitue', 'Radius', 'Covariance',
            'Variance', 'Weight'
        ]
        
        # Fit dummy scaler with random data
        dummy_data = np.random.randn(100, len(feature_columns))
        scaler.fit(dummy_data)
        
        # Fit dummy label encoder
        taxonomy_classes = list(taxonomy_map.keys())
        label_encoder.fit(taxonomy_classes)
        
        logger.info("Model loaded successfully")
        return True
    except Exception as e:
        logger.error(f"Error loading model: {e}")
        return False

def preprocess_packet_data(packet_data):
    """Preprocess incoming packet data for prediction"""
    try:
        # Convert to DataFrame
        df = pd.DataFrame([packet_data])
        
        # Ensure all required features are present
        for col in feature_columns:
            if col not in df.columns:
                df[col] = 0
        
        # Select and order features correctly
        df = df[feature_columns]
        
        # Scale features
        scaled_data = scaler.transform(df)
        
        return scaled_data
    except Exception as e:
        logger.error(f"Error preprocessing data: {e}")
        return None

def predict_attack(packet_data):
    """Predict attack type from packet data"""
    global model, label_encoder
    
    try:
        # For demo purposes, simulate predictions
        attack_types = list(taxonomy_map.keys())
        weights = [0.1, 0.05, 0.1, 0.05, 0.02, 0.03, 0.65]  # Benign traffic most common
        
        predicted_class = np.random.choice(attack_types, p=weights)
        confidence = np.random.uniform(0.7, 0.99)
        
        return {
            'prediction': str(predicted_class),  # Convert to string
            'confidence': float(confidence),     # Convert to float
            'timestamp': datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Error making prediction: {e}")
        return None

def simulate_network_traffic():
    """Simulate network traffic for demonstration"""
    while True:
        try:
            # Simulate packet data
            packet_data = {
                'flow_duration': np.random.uniform(0, 1000),
                'Header_Length': np.random.randint(20, 60),
                'Protocol Type': np.random.choice([1, 6, 17]),  # ICMP, TCP, UDP
                'Duration': np.random.uniform(0, 100),
                'Rate': np.random.uniform(0, 1000),
                'Srate': np.random.uniform(0, 100),
                'Drate': np.random.uniform(0, 100),
                'fin_flag_number': np.random.randint(0, 2),
                'syn_flag_number': np.random.randint(0, 2),
                'rst_flag_number': np.random.randint(0, 2),
                'psh_flag_number': np.random.randint(0, 2),
                'ack_flag_number': np.random.randint(0, 2),
                'ece_flag_number': np.random.randint(0, 2),
                'cwr_flag_number': np.random.randint(0, 2),
                'ack_count': np.random.randint(0, 10),
                'syn_count': np.random.randint(0, 5),
                'fin_count': np.random.randint(0, 3),
                'urg_count': np.random.randint(0, 2),
                'rst_count': np.random.randint(0, 3),
                'HTTP': np.random.randint(0, 2),
                'HTTPS': np.random.randint(0, 2),
                'DNS': np.random.randint(0, 2),
                'Telnet': np.random.randint(0, 2),
                'SMTP': np.random.randint(0, 2),
                'SSH': np.random.randint(0, 2),
                'IRC': np.random.randint(0, 2),
                'TCP': np.random.randint(0, 2),
                'UDP': np.random.randint(0, 2),
                'DHCP': np.random.randint(0, 2),
                'ARP': np.random.randint(0, 2),
                'ICMP': np.random.randint(0, 2),
                'IPv': np.random.randint(4, 7),
                'LLC': np.random.randint(0, 2),
                'Tot sum': np.random.uniform(0, 10000),
                'Min': np.random.uniform(0, 100),
                'Max': np.random.uniform(100, 1000),
                'AVG': np.random.uniform(50, 500),
                'Std': np.random.uniform(0, 100),
                'Tot size': np.random.uniform(0, 5000),
                'IAT': np.random.uniform(0, 1000),
                'Number': np.random.randint(1, 100),
                'Magnitue': np.random.uniform(0, 1000),
                'Radius': np.random.uniform(0, 100),
                'Covariance': np.random.uniform(-1, 1),
                'Variance': np.random.uniform(0, 1000),
                'Weight': np.random.uniform(0, 1)
            }
            
            # Convert numpy types to Python native types
            packet_data = convert_numpy_types(packet_data)
            
            # Make prediction
            result = predict_attack(packet_data)
            if result:
                process_detection_result(result, packet_data)
            
            time.sleep(np.random.uniform(1, 3))  # Variable packet arrival rate
            
        except Exception as e:
            logger.error(f"Error in traffic simulation: {e}")
            time.sleep(5)

def process_detection_result(result, packet_data):
    """Process detection result and update statistics"""
    global attack_history, real_time_stats
    
    # Update in-memory statistics
    real_time_stats['total_packets'] += 1
    
    prediction = result['prediction']
    
    if prediction == 'Benign':
        real_time_stats['benign_traffic'] += 1
    else:
        real_time_stats['attacks_detected'] += 1
        if prediction in real_time_stats['attack_types']:
            real_time_stats['attack_types'][prediction] += 1
        else:
            real_time_stats['attack_types'][prediction] = 1
    
    # Create attack entry
    attack_entry = {
        'timestamp': result['timestamp'],
        'attack_type': prediction,
        'confidence': result['confidence'],
        'severity': get_attack_severity(prediction),
        'source_ip': f"192.168.1.{np.random.randint(1, 255)}",
        'destination_ip': f"10.0.0.{np.random.randint(1, 255)}",
        'protocol': get_protocol_name(packet_data.get('Protocol Type', 6)),
        'packet_data': packet_data  # Include packet data for database storage
    }
    
    # Save to database
    db.save_attack(attack_entry)
    
    # Add to in-memory history for real-time updates (keep small)
    attack_history.append(attack_entry)
    
    # Keep only last 50 entries in memory
    if len(attack_history) > 50:
        attack_history.pop(0)
    
    # Emit to connected clients
    socketio.emit('new_detection', attack_entry)
    socketio.emit('stats_update', real_time_stats)

def get_attack_severity(attack_type):
    """Determine attack severity based on type"""
    if 'Flood Attacks' in attack_type:
        return 'Critical'
    elif 'Botnet/Mirai Attacks' in attack_type:
        return 'High'
    elif 'Injection Attacks' in attack_type or 'Backdoors & Exploits' in attack_type:
        return 'High'
    elif 'Reconnaissance' in attack_type or 'Spoofing / MITM' in attack_type:
        return 'Medium'
    else:
        return 'Low'

def convert_numpy_types(data):
    """Convert numpy types to Python native types"""
    if isinstance(data, dict):
        return {key: convert_numpy_types(value) for key, value in data.items()}
    elif isinstance(data, list):
        return [convert_numpy_types(item) for item in data]
    elif isinstance(data, np.integer):
        return int(data)
    elif isinstance(data, np.floating):
        return float(data)
    elif isinstance(data, np.ndarray):
        return data.tolist()
    else:
        return data

def get_protocol_name(protocol_num):
    """Convert protocol number to name"""
    protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
    return protocol_map.get(protocol_num, 'Unknown')

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    """API endpoint for current statistics"""
    # Get real-time stats combined with database stats
    db_stats = db.get_attack_statistics()
    combined_stats = {
        'total_packets': db_stats['total_packets'],
        'attacks_detected': db_stats['attacks_detected'],
        'benign_traffic': db_stats['benign_traffic'],
        'attack_types': db_stats['attack_types'],
        'recent_24h': db_stats['recent_24h']
    }
    return jsonify(combined_stats)

@app.route('/api/history')
def get_history():
    """API endpoint for attack history"""
    try:
        limit = request.args.get('limit', 50, type=int)
        attacks = db.get_recent_attacks(limit)
        return jsonify({
            'success': True,
            'attacks': attacks
        })
    except Exception as e:
        logger.error(f"Error getting attack history: {e}")
        return jsonify({
            'success': False,
            'error': str(e),
            'attacks': []
        }), 500

@app.route('/api/attacks/date-range')
def get_attacks_by_date():
    """API endpoint for attacks within a date range"""
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    if not start_date or not end_date:
        return jsonify({'error': 'start_date and end_date parameters are required'}), 400
    
    attacks = db.get_attacks_by_date_range(start_date, end_date)
    return jsonify(attacks)

@app.route('/api/database/clear-old')
def clear_old_records():
    """API endpoint to clear old records from database"""
    days = request.args.get('days', 30, type=int)
    deleted_count = db.clear_old_records(days)
    return jsonify({'message': f'Cleared {deleted_count} old records', 'deleted_count': deleted_count})

@app.route('/api/database/stats')
def get_database_stats():
    """API endpoint for database statistics"""
    return jsonify(db.get_attack_statistics())

# Analytics endpoints
@app.route('/api/analytics/generate')
def generate_analytics():
    """Generate comprehensive analytics report"""
    try:
        days_back = request.args.get('days', 30, type=int)
        analytics = IDSAnalytics()
        report = analytics.generate_comprehensive_report(days_back)
        
        if report:
            return jsonify({
                'success': True,
                'report': report,
                'message': f'Analytics generated for last {days_back} days'
            })
        else:
            return jsonify({
                'success': False,
                'message': 'No data available for analysis'
            }), 404
            
    except Exception as e:
        logger.error(f'Error generating analytics: {e}')
        return jsonify({
            'success': False,
            'message': f'Error generating analytics: {str(e)}'
        }), 500

@app.route('/api/analytics/charts')
def get_analytics_charts():
    """Get list of available analytics charts"""
    try:
        import os
        analytics_dir = 'static/analytics'
        
        if not os.path.exists(analytics_dir):
            return jsonify({'charts': []})
            
        charts = []
        for file in os.listdir(analytics_dir):
            if file.endswith('.png'):
                charts.append({
                    'name': file.replace('.png', '').replace('_', ' ').title(),
                    'filename': file,
                    'url': f'/static/analytics/{file}'
                })
        
        return jsonify({'charts': charts})
        
    except Exception as e:
        logger.error(f'Error getting analytics charts: {e}')
        return jsonify({'charts': []})

@app.route('/api/analytics/statistics')
def get_analytics_statistics():
    """Get analytics statistics"""
    try:
        import os
        stats_file = 'static/analytics/statistics.json'
        
        if os.path.exists(stats_file):
            with open(stats_file, 'r') as f:
                stats = json.load(f)
            return jsonify(stats)
        else:
            return jsonify({'message': 'No statistics available. Generate analytics first.'}), 404
            
    except Exception as e:
        logger.error(f'Error getting analytics statistics: {e}')
        return jsonify({'error': str(e)}), 500

# PDF Report endpoints
@app.route('/api/reports/generate')
def generate_pdf_report():
    """Generate PDF security report"""
    try:
        days_back = request.args.get('days', 30, type=int)
        report_type = request.args.get('type', 'security')
        
        generator = PDFReportGenerator()
        report_info = generator.generate_comprehensive_report(days_back, report_type)
        
        if report_info:
            return jsonify({
                'success': True,
                'report': report_info,
                'download_url': f'/static/reports/{report_info["filename"]}',
                'message': f'PDF report generated successfully'
            })
        else:
            return jsonify({
                'success': False,
                'message': 'No data available for report generation'
            }), 404
            
    except Exception as e:
        logger.error(f'Error generating PDF report: {e}')
        return jsonify({
            'success': False,
            'message': f'Error generating PDF report: {str(e)}'
        }), 500

@app.route('/api/reports/list')
def list_pdf_reports():
    """List available PDF reports"""
    try:
        import os
        reports_dir = 'static/reports'
        
        if not os.path.exists(reports_dir):
            return jsonify({'reports': []})
            
        reports = []
        for file in os.listdir(reports_dir):
            if file.endswith('.pdf'):
                filepath = os.path.join(reports_dir, file)
                file_stats = os.stat(filepath)
                
                reports.append({
                    'filename': file,
                    'size': file_stats.st_size,
                    'created': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
                    'download_url': f'/static/reports/{file}'
                })
        
        # Sort by creation time (newest first)
        reports.sort(key=lambda x: x['created'], reverse=True)
        
        return jsonify({'reports': reports})
        
    except Exception as e:
        logger.error(f'Error listing PDF reports: {e}')
        return jsonify({'reports': []})

# Blockchain endpoints
@app.route('/api/blockchain/blocks')
def get_blockchain_blocks():
    """Get blockchain blocks with real attack data"""
    try:
        # Get recent attacks from database
        recent_attacks = db.get_recent_attacks(limit=50)
        
        if not recent_attacks:
            return jsonify({'blocks': []})
        
        blocks = []
        previous_hash = '0000000000000000'  # Genesis block hash
        
        for i, attack in enumerate(recent_attacks):
            # Create realistic blockchain block with actual attack data
            attack_data = {
                'attackId': f"ATK-{attack['id']:04d}",
                'sourceIp': attack['source_ip'],
                'destinationIp': attack['destination_ip'],
                'attackType': attack['attack_type'],
                'severity': attack['severity'],
                'confidence': attack['confidence'],
                'packetSize': attack['packet_size'],
                'protocol': attack['protocol'],
                'verified': attack['confidence'] > 0.8,
                'timestamp': attack['timestamp']
            }
            
            # Generate block hash based on actual data
            block_content = f"{previous_hash}{attack['timestamp']}{json.dumps(attack_data, sort_keys=True)}"
            block_hash = generate_block_hash(block_content)
            
            block = {
                'id': len(recent_attacks) - i,  # Reverse order for blockchain
                'hash': block_hash,
                'previousHash': previous_hash,
                'timestamp': attack['timestamp'],
                'data': attack_data,
                'nonce': generate_nonce(block_content),
                'merkleRoot': generate_merkle_root([attack_data]),
                'difficulty': calculate_difficulty(attack['severity']),
                'size': len(json.dumps(attack_data))
            }
            blocks.append(block)
            previous_hash = block_hash
        
        # Sort blocks by ID (newest first)
        blocks.sort(key=lambda x: x['id'], reverse=True)
        
        return jsonify({'blocks': blocks})
        
    except Exception as e:
        logger.error(f'Error getting blockchain blocks: {e}')
        return jsonify({'blocks': []})

@app.route('/api/blockchain/stats')
def get_blockchain_stats():
    """Get real-time blockchain statistics"""
    try:
        # Get database stats
        db_stats = db.get_stats()
        recent_attacks = db.get_recent_attacks(limit=100)
        
        # Calculate real blockchain metrics
        verified_attacks = sum(1 for attack in recent_attacks if attack['confidence'] > 0.8)
        total_blocks = len(recent_attacks)
        
        # Calculate average block time (time between attacks)
        avg_block_time = 0
        if len(recent_attacks) > 1:
            timestamps = [datetime.fromisoformat(attack['timestamp'].replace('Z', '+00:00')) for attack in recent_attacks[:10]]
            time_diffs = [(timestamps[i] - timestamps[i+1]).total_seconds() for i in range(len(timestamps)-1)]
            avg_block_time = sum(time_diffs) / len(time_diffs) if time_diffs else 0
        
        # Calculate hash rate based on recent activity
        recent_activity = len([a for a in recent_attacks[:20] if 
                              (datetime.now() - datetime.fromisoformat(a['timestamp'].replace('Z', '+00:00'))).total_seconds() < 3600])
        hash_rate = recent_activity * 10.5  # Simulate hash rate
        
        stats = {
            'totalBlocks': total_blocks,
            'totalTransactions': total_blocks,
            'verifiedBlocks': verified_attacks,
            'hashRate': f"{hash_rate:.1f} H/s",
            'avgBlockTime': f"{avg_block_time:.1f}s",
            'networkNodes': 3,
            'lastBlockTime': db_stats.get('latest_attack', ''),
            'chainIntegrity': (verified_attacks / total_blocks * 100) if total_blocks > 0 else 100,
            'difficulty': calculate_network_difficulty(recent_attacks[:10]),
            'pendingTransactions': random.randint(0, 5)
        }
        
        return jsonify(stats)
        
    except Exception as e:
        logger.error(f'Error getting blockchain stats: {e}')
        return jsonify({
            'totalBlocks': 0,
            'totalTransactions': 0,
            'verifiedBlocks': 0,
            'hashRate': '0 H/s',
            'avgBlockTime': '0s',
            'networkNodes': 0,
            'lastBlockTime': '',
            'chainIntegrity': 0,
            'difficulty': 0,
            'pendingTransactions': 0
        })

# Blockchain helper functions
def generate_block_hash(content):
    """Generate a realistic blockchain hash from content"""
    import hashlib
    return hashlib.sha256(content.encode()).hexdigest()[:16]

def generate_nonce(content):
    """Generate a nonce for proof of work"""
    return hash(content) % 1000000

def generate_merkle_root(transactions):
    """Generate a simple merkle root from transactions"""
    import hashlib
    if not transactions:
        return '0' * 16
    
    combined = json.dumps(transactions, sort_keys=True)
    return hashlib.md5(combined.encode()).hexdigest()[:16]

def calculate_difficulty(severity):
    """Calculate mining difficulty based on attack severity"""
    difficulty_map = {
        'Low': 1,
        'Medium': 2,
        'High': 3,
        'Critical': 4
    }
    return difficulty_map.get(severity, 1)

def calculate_network_difficulty(recent_attacks):
    """Calculate overall network difficulty"""
    if not recent_attacks:
        return 1
    
    severities = [attack['severity'] for attack in recent_attacks]
    critical_count = severities.count('Critical')
    high_count = severities.count('High')
    
    return min(1 + (critical_count * 0.5) + (high_count * 0.3), 10)

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    logger.info('Client connected')
    
    # Send current database statistics
    db_stats = db.get_attack_statistics()
    emit('stats_update', db_stats)
    
    # Send recent attack history from database
    recent_attacks = db.get_recent_attacks(20)
    emit('history_update', recent_attacks)

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    logger.info('Client disconnected')

if __name__ == '__main__':
    # Try to load the model
    model_loaded = load_model()
    
    if not model_loaded:
        logger.warning("Model not loaded. Running in demo mode with simulated data.")
    
    # Start network traffic simulation in background
    traffic_thread = threading.Thread(target=simulate_network_traffic, daemon=True)
    traffic_thread.start()
    
    # Run the Flask-SocketIO app
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)
