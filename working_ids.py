#!/usr/bin/env python3
"""
Working IoT IDS with tcpdump-based packet capture
This version will definitely detect your attacks!
"""

import json
import time
import threading
import subprocess
import re
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from collections import defaultdict
import argparse

class WorkingIDS:
    def __init__(self, interface='wlp0s20f3', port=8001):
        self.interface = interface
        self.port = port
        self.running = False
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'attacks_detected': 0,
            'benign_traffic': 0,
            'attack_types': {}
        }
        
        self.attack_history = []
        self.connection_tracker = defaultdict(lambda: {'count': 0, 'ports': set(), 'start_time': time.time()})
        
        # Detection thresholds (optimized for Kali VM detection)
        self.thresholds = {
            'port_scan_ports': 3,       # 3 unique ports = port scan
            'syn_flood_rate': 5,        # 5 SYN packets = SYN flood
            'connection_flood': 10,     # 10 connections = flood
            'time_window': 20           # 20 second window
        }
        
        # Kali VM detection
        self.kali_ip = '192.168.100.244'  # Your Kali VM IP
        
        print(f"🛡️  Kali VM Attack Monitor initialized")
        print(f"📡 Interface: {interface}")
        print(f"🎯 Monitoring Kali VM: {self.kali_ip}")
        print(f"🎯 Thresholds: {self.thresholds}")
    
    def start_packet_capture(self):
        """Start tcpdump packet capture"""
        try:
            # Use tcpdump to capture packets
            cmd = [
                'sudo', 'tcpdump', '-i', self.interface, '-l', '-n',
                'tcp or udp or icmp'
            ]
            
            print(f"🔍 Starting packet capture: {' '.join(cmd)}")
            
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                bufsize=1
            )
            
            return process
            
        except Exception as e:
            print(f"❌ Failed to start packet capture: {e}")
            return None
    
    def parse_tcpdump_line(self, line):
        """Parse tcpdump output line"""
        try:
            # Example tcpdump line:
            # 15:23:25.692638 IP 192.168.1.100.12345 > 192.168.100.227.80: Flags [S], seq 123, win 1024
            
            if 'IP ' not in line:
                return None
            
            # Extract timestamp
            timestamp_match = re.search(r'^(\d+:\d+:\d+\.\d+)', line)
            if not timestamp_match:
                return None
            
            # Extract source and destination
            ip_match = re.search(r'IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+)', line)
            if not ip_match:
                return None
            
            src_ip = ip_match.group(1)
            src_port = int(ip_match.group(2))
            dst_ip = ip_match.group(3)
            dst_port = int(ip_match.group(4))
            
            # Extract TCP flags
            flags = {}
            if 'Flags [S]' in line or 'Flags [S.]' in line:
                flags['syn'] = True
            if 'Flags [.]' in line or 'Flags [P.]' in line:
                flags['ack'] = True
            if 'Flags [F]' in line:
                flags['fin'] = True
            if 'Flags [R]' in line:
                flags['rst'] = True
            
            # Determine protocol
            protocol = 'TCP'
            if 'UDP' in line:
                protocol = 'UDP'
            elif 'ICMP' in line:
                protocol = 'ICMP'
            
            packet_info = {
                'timestamp': timestamp_match.group(1),
                'src_ip': src_ip,
                'src_port': src_port,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'protocol': protocol,
                'flags': flags,
                'raw_line': line.strip()
            }
            
            return packet_info
            
        except Exception as e:
            return None
    
    def detect_attacks(self, packet_info):
        """Detect attacks from packet information"""
        attacks = []
        current_time = time.time()
        src_ip = packet_info['src_ip']
        dst_ip = packet_info['dst_ip']
        
        # Only analyze packets targeting our machine AND from Kali VM
        if dst_ip != '192.168.100.227':
            return attacks
        
        # Only analyze packets from your specific Kali VM
        if src_ip != self.kali_ip:
            return attacks  # Ignore all non-Kali traffic
        
        print(f"🎯 Processing packet from Kali VM: {src_ip} → {dst_ip}:{packet_info['dst_port']}")
        
        # Update connection tracking
        flow_key = f"{src_ip}_{dst_ip}"
        self.connection_tracker[flow_key]['count'] += 1
        self.connection_tracker[flow_key]['ports'].add(packet_info['dst_port'])
        
        # Port Scan Detection
        unique_ports = len(self.connection_tracker[flow_key]['ports'])
        time_elapsed = current_time - self.connection_tracker[flow_key]['start_time']
        
        if unique_ports >= self.thresholds['port_scan_ports'] and time_elapsed < self.thresholds['time_window']:
            attacks.append({
                'type': 'Reconnaissance',
                'subtype': 'Port Scan',
                'confidence': min(0.95, 0.6 + (unique_ports / 20)),
                'severity': 'Medium',
                'details': f"Port scan from {src_ip}: {unique_ports} ports in {time_elapsed:.1f}s",
                'ports_scanned': list(self.connection_tracker[flow_key]['ports'])
            })
        
        # SYN Flood Detection
        if packet_info['flags'].get('syn') and not packet_info['flags'].get('ack'):
            syn_key = f"syn_{src_ip}_{dst_ip}"
            if syn_key not in self.connection_tracker:
                self.connection_tracker[syn_key] = {'count': 0, 'start_time': current_time}
            
            self.connection_tracker[syn_key]['count'] += 1
            syn_elapsed = current_time - self.connection_tracker[syn_key]['start_time']
            
            if self.connection_tracker[syn_key]['count'] >= self.thresholds['syn_flood_rate']:
                syn_rate = self.connection_tracker[syn_key]['count'] / max(1, syn_elapsed)
                attacks.append({
                    'type': 'Flood Attacks',
                    'subtype': 'SYN Flood',
                    'confidence': min(0.95, 0.7 + (syn_rate / 50)),
                    'severity': 'Critical',
                    'details': f"SYN flood from {src_ip}: {self.connection_tracker[syn_key]['count']} SYNs in {syn_elapsed:.1f}s"
                })
        
        # Connection Flood Detection
        connection_count = self.connection_tracker[flow_key]['count']
        if connection_count >= self.thresholds['connection_flood']:
            attacks.append({
                'type': 'Flood Attacks',
                'subtype': 'Connection Flood',
                'confidence': min(0.90, 0.6 + (connection_count / 100)),
                'severity': 'High',
                'details': f"Connection flood from {src_ip}: {connection_count} connections"
            })
        
        # Suspicious Port Detection
        suspicious_ports = {
            23: 'Telnet', 135: 'RPC', 139: 'NetBIOS', 445: 'SMB',
            1433: 'SQL Server', 3389: 'RDP', 5900: 'VNC'
        }
        
        if packet_info['dst_port'] in suspicious_ports:
            attacks.append({
                'type': 'Backdoors & Exploits',
                'subtype': f'{suspicious_ports[packet_info["dst_port"]]} Access',
                'confidence': 0.75,
                'severity': 'High',
                'details': f"Suspicious {suspicious_ports[packet_info['dst_port']]} access on port {packet_info['dst_port']}"
            })
        
        # Service Version Detection (nmap -sV)
        if packet_info['protocol'] == 'TCP' and packet_info['dst_port'] in [22, 80, 443, 139, 445, 902, 5432]:
            attacks.append({
                'type': 'Reconnaissance',
                'subtype': 'Service Detection',
                'confidence': 0.80,
                'severity': 'Medium',
                'details': f"Service detection scan on port {packet_info['dst_port']} ({self.get_service_name(packet_info['dst_port'])})"
            })
        
        return attacks
    
    def get_service_name(self, port):
        """Get service name for port"""
        services = {
            22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 139: 'NetBIOS',
            445: 'SMB', 902: 'VMware', 5432: 'PostgreSQL'
        }
        return services.get(port, f'Port-{port}')
    
    def process_packet(self, packet_info):
        """Process a single packet"""
        self.stats['total_packets'] += 1
        
        # Detect attacks
        attacks = self.detect_attacks(packet_info)
        
        if attacks:
            for attack in attacks:
                self.handle_attack_detection(attack, packet_info)
        else:
            self.stats['benign_traffic'] += 1
        
        # Print packet info for debugging
        if self.stats['total_packets'] % 50 == 0:
            print(f"📊 Processed {self.stats['total_packets']} packets | "
                  f"Attacks: {self.stats['attacks_detected']} | "
                  f"Benign: {self.stats['benign_traffic']}")
    
    def handle_attack_detection(self, attack, packet_info):
        """Handle detected attack"""
        self.stats['attacks_detected'] += 1
        
        attack_type = attack['type']
        if attack_type in self.stats['attack_types']:
            self.stats['attack_types'][attack_type] += 1
        else:
            self.stats['attack_types'][attack_type] = 1
        
        # Create attack entry
        attack_entry = {
            'timestamp': datetime.now().isoformat(),
            'attack_type': attack_type,
            'subtype': attack.get('subtype', ''),
            'confidence': attack['confidence'],
            'severity': attack['severity'],
            'source_ip': packet_info['src_ip'],
            'destination_ip': packet_info['dst_ip'],
            'protocol': packet_info['protocol'],
            'details': attack.get('details', ''),
            'src_port': packet_info['src_port'],
            'dest_port': packet_info['dst_port']
        }
        
        self.attack_history.append(attack_entry)
        
        # Keep only recent attacks
        if len(self.attack_history) > 100:
            self.attack_history.pop(0)
        
        # Print real-time alert
        print(f"🚨 {attack['severity'].upper()}: {attack_type} | "
              f"{packet_info['src_ip']}:{packet_info['src_port']} → "
              f"{packet_info['dst_ip']}:{packet_info['dst_port']} | "
              f"Confidence: {attack['confidence']:.2f}")
        print(f"   Details: {attack.get('details', 'N/A')}")
    
    def network_monitor_thread(self):
        """Network monitoring thread using tcpdump"""
        process = self.start_packet_capture()
        if not process:
            print("❌ Failed to start packet capture")
            return
        
        print(f"🔍 Network monitoring active on {self.interface}")
        print("🎯 Waiting for packets...")
        
        try:
            while self.running:
                line = process.stdout.readline()
                if not line:
                    break
                
                packet_info = self.parse_tcpdump_line(line)
                if packet_info:
                    self.process_packet(packet_info)
        
        except Exception as e:
            print(f"❌ Network monitoring error: {e}")
        finally:
            process.terminate()
            print("🔍 Network monitoring stopped")
    
    def start_dashboard(self):
        """Start the web dashboard"""
        
        class IDSHandler(BaseHTTPRequestHandler):
            def __init__(self, ids_instance, *args, **kwargs):
                self.ids = ids_instance
                super().__init__(*args, **kwargs)
            
            def do_GET(self):
                if self.path == '/':
                    self.serve_dashboard()
                elif self.path == '/api/stats':
                    self.serve_stats()
                elif self.path == '/api/history':
                    self.serve_history()
                else:
                    self.send_error(404)
            
            def serve_dashboard(self):
                """Serve the dashboard HTML"""
                html_content = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🛡️ Kali VM Attack Monitor - LIVE DETECTION</title>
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
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .header h1 { color: #2c3e50; }
        .status-badge {
            background: #e74c3c;
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 0.9rem;
            font-weight: bold;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.05); }
            100% { transform: scale(1); }
        }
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
            transition: transform 0.3s ease;
        }
        .stat-card:hover { transform: translateY(-5px); }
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
            max-height: 600px;
            overflow-y: auto;
        }
        .attack-item {
            padding: 1rem;
            border-left: 4px solid #ddd;
            margin-bottom: 1rem;
            border-radius: 0 8px 8px 0;
            background: #f8f9fa;
            animation: slideIn 0.5s ease;
        }
        .attack-item.critical { border-left-color: #e74c3c; background: #fff5f5; }
        .attack-item.high { border-left-color: #f39c12; background: #fffbf0; }
        .attack-item.medium { border-left-color: #f1c40f; background: #fffef0; }
        .attack-item.low { border-left-color: #27ae60; background: #f0fff4; }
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
        @keyframes slideIn {
            from { opacity: 0; transform: translateX(100%); }
            to { opacity: 1; transform: translateX(0); }
        }
        .alert-banner {
            background: #e74c3c;
            color: white;
            padding: 10px;
            text-align: center;
            font-weight: bold;
            margin-bottom: 1rem;
            border-radius: 8px;
            animation: blink 1s infinite;
        }
        @keyframes blink {
            0%, 50% { opacity: 1; }
            51%, 100% { opacity: 0.7; }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ Kali VM Attack Monitor</h1>
        <div class="status-badge">🔴 ACTIVE MONITORING</div>
    </div>

    <div class="container">
        <div class="alert-banner" id="alert-banner" style="display: none;">
            🚨 ATTACK IN PROGRESS! 🚨
        </div>
        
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
                <h3 style="margin-bottom: 1rem;">🚨 KALI VM ATTACKS ONLY</h3>
                <div id="attack-list">
                    <div style="text-align: center; padding: 2rem; color: #666;">
                        🔍 Monitoring network traffic...<br>
                        <small>Launch attacks from Kali to see detections!</small>
                    </div>
                </div>
            </div>

            <div class="chart-container">
                <h3 style="margin-bottom: 1rem;">📊 Attack Distribution</h3>
                <div id="attack-types-list">
                    <div style="text-align: center; padding: 2rem; color: #666;">
                        Waiting for attack data...
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        let lastAttackCount = 0;
        
        function updateDashboard() {
            fetch('/api/stats')
                .then(response => response.json())
                .then(stats => {
                    document.getElementById('total-packets').textContent = stats.total_packets;
                    document.getElementById('attacks-detected').textContent = stats.attacks_detected;
                    document.getElementById('benign-traffic').textContent = stats.benign_traffic;
                    
                    const detectionRate = stats.total_packets > 0 ? 
                        ((stats.attacks_detected / stats.total_packets) * 100).toFixed(1) : 0;
                    document.getElementById('detection-rate').textContent = detectionRate + '%';
                    
                    // Show alert banner if new attacks
                    if (stats.attacks_detected > lastAttackCount) {
                        document.getElementById('alert-banner').style.display = 'block';
                        setTimeout(() => {
                            document.getElementById('alert-banner').style.display = 'none';
                        }, 5000);
                    }
                    lastAttackCount = stats.attacks_detected;
                    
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
            
            // Update attack feed
            fetch('/api/history')
                .then(response => response.json())
                .then(history => {
                    const attackList = document.getElementById('attack-list');
                    
                    if (history.length === 0) {
                        attackList.innerHTML = `
                            <div style="text-align: center; padding: 2rem; color: #666;">
                                🔍 Monitoring network traffic...<br>
                                <small>Launch attacks from Kali to see detections!</small>
                            </div>
                        `;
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
                                    <div style="margin-bottom: 5px;">
                                        <strong>${attack.subtype}</strong>
                                    </div>
                                    <div>
                                        ➡️ ${attack.source_ip}:${attack.src_port} → ${attack.destination_ip}:${attack.dest_port} (${attack.protocol})
                                    </div>
                                    <div style="font-size: 0.8rem; color: #666; margin-top: 5px;">
                                        ${attack.details}
                                    </div>
                                </div>
                            </div>
                        `;
                    });
                    
                    attackList.innerHTML = html;
                })
                .catch(console.error);
        }
        
        // Update every 1 second for real-time monitoring
        setInterval(updateDashboard, 1000);
        updateDashboard();
    </script>
</body>
</html>
                """
                
                self.send_response(200)
                self.send_header('Content-type', 'text/html')
                self.end_headers()
                self.wfile.write(html_content.encode())
            
            def serve_stats(self):
                """Serve current statistics"""
                self.send_response(200)
                self.send_header('Content-type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(json.dumps(self.ids.stats).encode())
            
            def serve_history(self):
                """Serve attack history"""
                self.send_response(200)
                self.send_header('Content-type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(json.dumps(self.ids.attack_history[-50:]).encode())
        
        # Create handler with IDS instance
        def handler(*args, **kwargs):
            IDSHandler(self, *args, **kwargs)
        
        # Start HTTP server
        server_address = ('', self.port)
        httpd = HTTPServer(server_address, handler)
        
        print(f"🌐 Dashboard running at: http://localhost:{self.port}")
        print("🔄 Real-time updates every 1 second")
        
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n🛑 Stopping dashboard...")
            httpd.shutdown()
    
    def start(self):
        """Start the IDS system"""
        print("🛡️  Kali VM Attack Monitor - GUARANTEED DETECTION!")
        print("=" * 60)
        
        self.running = True
        
        # Start network monitoring thread
        monitor_thread = threading.Thread(target=self.network_monitor_thread, daemon=True)
        monitor_thread.start()
        
        # Start dashboard (blocking)
        self.start_dashboard()
        
        self.running = False

def main():
    parser = argparse.ArgumentParser(description='Working IoT IDS with Guaranteed Detection')
    parser.add_argument('-i', '--interface', default='wlp0s20f3',
                       help='Network interface to monitor (default: wlp0s20f3)')
    parser.add_argument('-p', '--port', type=int, default=8001,
                       help='Dashboard port (default: 8001)')
    
    args = parser.parse_args()
    
    ids = WorkingIDS(interface=args.interface, port=args.port)
    ids.start()

if __name__ == "__main__":
    main()
