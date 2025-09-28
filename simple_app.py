#!/usr/bin/env python3
"""
Simplified IoT IDS Dashboard - Works with minimal dependencies
"""

import json
import time
import random
import threading
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
import os

# Global variables
attack_history = []
real_time_stats = {
    'total_packets': 0,
    'attacks_detected': 0,
    'benign_traffic': 0,
    'attack_types': {}
}

# IoT Attack Taxonomy
attack_types = [
    "Flood Attacks", "Botnet/Mirai Attacks", "Reconnaissance", 
    "Spoofing / MITM", "Injection Attacks", "Backdoors & Exploits", "Benign"
]

def simulate_network_traffic():
    """Simulate network traffic for demonstration"""
    global attack_history, real_time_stats
    
    while True:
        try:
            # Simulate attack detection
            weights = [0.1, 0.05, 0.1, 0.05, 0.02, 0.03, 0.65]  # Benign traffic most common
            predicted_class = random.choices(attack_types, weights=weights)[0]
            confidence = random.uniform(0.7, 0.99)
            
            # Update statistics
            real_time_stats['total_packets'] += 1
            
            if predicted_class == 'Benign':
                real_time_stats['benign_traffic'] += 1
            else:
                real_time_stats['attacks_detected'] += 1
                if predicted_class in real_time_stats['attack_types']:
                    real_time_stats['attack_types'][predicted_class] += 1
                else:
                    real_time_stats['attack_types'][predicted_class] = 1
            
            # Add to attack history
            attack_entry = {
                'timestamp': datetime.now().isoformat(),
                'attack_type': predicted_class,
                'confidence': confidence,
                'severity': get_attack_severity(predicted_class),
                'source_ip': f"192.168.1.{random.randint(1, 255)}",
                'destination_ip': f"10.0.0.{random.randint(1, 255)}",
                'protocol': random.choice(['TCP', 'UDP', 'ICMP'])
            }
            
            attack_history.append(attack_entry)
            
            # Keep only last 100 entries
            if len(attack_history) > 100:
                attack_history.pop(0)
            
            print(f"Detected: {predicted_class} (Confidence: {confidence:.2f})")
            
            time.sleep(random.uniform(1, 3))  # Variable packet arrival rate
            
        except Exception as e:
            print(f"Error in traffic simulation: {e}")
            time.sleep(5)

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

class IDSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/':
            self.serve_dashboard()
        elif self.path == '/api/stats':
            self.serve_stats()
        elif self.path == '/api/history':
            self.serve_history()
        elif self.path == '/api/live':
            self.serve_live_data()
        else:
            self.send_error(404)
    
    def serve_dashboard(self):
        """Serve the main dashboard HTML"""
        html_content = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IoT Intrusion Detection System</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            color: #333;
        }
        .header {
            background: rgba(255, 255, 255, 0.95);
            padding: 1rem 2rem;
            box-shadow: 0 2px 20px rgba(0, 0, 0, 0.1);
        }
        .header h1 { color: #2c3e50; }
        .container { max-width: 1400px; margin: 0 auto; padding: 2rem; }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        .stat-card {
            background: rgba(255, 255, 255, 0.95);
            border-radius: 15px;
            padding: 1.5rem;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.1);
        }
        .stat-card h3 {
            color: #666;
            font-size: 0.9rem;
            margin-bottom: 0.5rem;
            text-transform: uppercase;
        }
        .stat-value {
            font-size: 2rem;
            font-weight: bold;
            color: #2c3e50;
        }
        .critical { color: #e74c3c; }
        .high { color: #f39c12; }
        .medium { color: #f1c40f; }
        .low { color: #27ae60; }
        .benign { color: #3498db; }
        .main-content {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
        }
        .attack-feed {
            background: rgba(255, 255, 255, 0.95);
            border-radius: 15px;
            padding: 1.5rem;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.1);
            max-height: 500px;
            overflow-y: auto;
        }
        .attack-item {
            padding: 1rem;
            border-left: 4px solid #ddd;
            margin-bottom: 1rem;
            border-radius: 0 8px 8px 0;
            background: #f8f9fa;
        }
        .attack-item.critical { border-left-color: #e74c3c; }
        .attack-item.high { border-left-color: #f39c12; }
        .attack-item.medium { border-left-color: #f1c40f; }
        .attack-item.low { border-left-color: #27ae60; }
        .attack-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 0.5rem;
        }
        .attack-type { font-weight: bold; font-size: 1.1rem; }
        .attack-time { font-size: 0.8rem; color: #666; }
        .attack-details { font-size: 0.9rem; color: #555; }
        .severity-badge {
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 0.7rem;
            font-weight: bold;
            text-transform: uppercase;
        }
        .severity-critical { background: #e74c3c; color: white; }
        .severity-high { background: #f39c12; color: white; }
        .severity-medium { background: #f1c40f; color: #333; }
        .severity-low { background: #27ae60; color: white; }
        .chart-container {
            background: rgba(255, 255, 255, 0.95);
            border-radius: 15px;
            padding: 1.5rem;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.1);
        }
        .auto-refresh {
            position: fixed;
            top: 20px;
            right: 20px;
            background: #27ae60;
            color: white;
            padding: 10px 20px;
            border-radius: 20px;
            font-size: 0.9rem;
        }
    </style>
</head>
<body>
    <div class="auto-refresh">🔄 Auto-refreshing every 2 seconds</div>
    
    <div class="header">
        <h1>🛡️ IoT Intrusion Detection System - Real-time Dashboard</h1>
    </div>

    <div class="container">
        <div class="stats-grid">
            <div class="stat-card">
                <h3>Total Packets</h3>
                <div class="stat-value" id="total-packets">0</div>
            </div>
            <div class="stat-card">
                <h3>Attacks Detected</h3>
                <div class="stat-value critical" id="attacks-detected">0</div>
            </div>
            <div class="stat-card">
                <h3>Benign Traffic</h3>
                <div class="stat-value benign" id="benign-traffic">0</div>
            </div>
            <div class="stat-card">
                <h3>Detection Rate</h3>
                <div class="stat-value medium" id="detection-rate">0%</div>
            </div>
        </div>

        <div class="main-content">
            <div class="attack-feed">
                <h3 style="margin-bottom: 1rem;">🚨 Real-time Attack Feed</h3>
                <div id="attack-list">
                    <div style="text-align: center; padding: 2rem; color: #666;">
                        Loading attack data...
                    </div>
                </div>
            </div>

            <div class="chart-container">
                <h3 style="margin-bottom: 1rem;">📊 Attack Types Distribution</h3>
                <div id="attack-types-list">
                    <div style="text-align: center; padding: 2rem; color: #666;">
                        Loading statistics...
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        function updateStats() {
            fetch('/api/stats')
                .then(response => response.json())
                .then(stats => {
                    document.getElementById('total-packets').textContent = stats.total_packets;
                    document.getElementById('attacks-detected').textContent = stats.attacks_detected;
                    document.getElementById('benign-traffic').textContent = stats.benign_traffic;
                    
                    const detectionRate = stats.total_packets > 0 ? 
                        ((stats.attacks_detected / stats.total_packets) * 100).toFixed(1) : 0;
                    document.getElementById('detection-rate').textContent = detectionRate + '%';
                    
                    // Update attack types
                    const attackTypesList = document.getElementById('attack-types-list');
                    if (Object.keys(stats.attack_types).length > 0) {
                        let html = '';
                        for (const [type, count] of Object.entries(stats.attack_types)) {
                            const percentage = ((count / stats.attacks_detected) * 100).toFixed(1);
                            html += `
                                <div style="margin-bottom: 10px; padding: 10px; background: #f8f9fa; border-radius: 8px;">
                                    <div style="display: flex; justify-content: space-between;">
                                        <span><strong>${type}</strong></span>
                                        <span>${count} (${percentage}%)</span>
                                    </div>
                                    <div style="background: #ddd; height: 8px; border-radius: 4px; margin-top: 5px;">
                                        <div style="background: #e74c3c; height: 100%; width: ${percentage}%; border-radius: 4px;"></div>
                                    </div>
                                </div>
                            `;
                        }
                        attackTypesList.innerHTML = html;
                    }
                })
                .catch(console.error);
        }
        
        function updateAttackFeed() {
            fetch('/api/history')
                .then(response => response.json())
                .then(history => {
                    const attackList = document.getElementById('attack-list');
                    
                    if (history.length === 0) {
                        attackList.innerHTML = '<div style="text-align: center; padding: 2rem; color: #666;">No attacks detected yet...</div>';
                        return;
                    }
                    
                    let html = '';
                    history.slice(-20).reverse().forEach(attack => {
                        const timestamp = new Date(attack.timestamp).toLocaleTimeString();
                        html += `
                            <div class="attack-item ${attack.severity.toLowerCase()}">
                                <div class="attack-header">
                                    <div class="attack-type">${attack.attack_type}</div>
                                    <div class="attack-time">${timestamp}</div>
                                </div>
                                <div class="attack-details">
                                    <div style="margin-bottom: 5px;">
                                        <span class="severity-badge severity-${attack.severity.toLowerCase()}">${attack.severity}</span>
                                        <span style="margin-left: 10px;">Confidence: ${(attack.confidence * 100).toFixed(1)}%</span>
                                    </div>
                                    <div>
                                        ➡️ ${attack.source_ip} → ${attack.destination_ip} (${attack.protocol})
                                    </div>
                                </div>
                            </div>
                        `;
                    });
                    
                    attackList.innerHTML = html;
                })
                .catch(console.error);
        }
        
        // Update every 2 seconds
        setInterval(() => {
            updateStats();
            updateAttackFeed();
        }, 2000);
        
        // Initial load
        updateStats();
        updateAttackFeed();
    </script>
</body>
</html>
        """
        
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(html_content.encode())
    
    def serve_stats(self):
        """Serve current statistics as JSON"""
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(real_time_stats).encode())
    
    def serve_history(self):
        """Serve attack history as JSON"""
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(attack_history[-50:]).encode())
    
    def serve_live_data(self):
        """Serve live data for real-time updates"""
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        
        live_data = {
            'stats': real_time_stats,
            'recent_attacks': attack_history[-5:] if attack_history else []
        }
        self.wfile.write(json.dumps(live_data).encode())

def main():
    print("🛡️  IoT Intrusion Detection System")
    print("=" * 50)
    print("Starting real-time attack detection simulation...")
    
    # Start network traffic simulation in background
    traffic_thread = threading.Thread(target=simulate_network_traffic, daemon=True)
    traffic_thread.start()
    
    # Start HTTP server
    server_address = ('', 8000)
    httpd = HTTPServer(server_address, IDSHandler)
    
    print(f"🌐 Dashboard running at: http://localhost:8000")
    print("📊 Real-time attack detection active")
    print("🔄 Auto-refreshing dashboard every 2 seconds")
    print("\nPress Ctrl+C to stop...")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n\n🛑 Stopping IoT IDS Dashboard...")
        httpd.shutdown()
        print("✅ Dashboard stopped successfully!")

if __name__ == "__main__":
    main()
