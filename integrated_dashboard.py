#!/usr/bin/env python3
"""
Integrated IoT IDS Dashboard with Real Network Monitoring
Combines the web dashboard with actual network packet analysis
"""

import json
import time
import threading
import socket
import struct
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from collections import defaultdict
import argparse

class IntegratedIDS:
    def __init__(self, interface='eth0', port=8000):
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
        self.flow_stats = defaultdict(lambda: {'packets': 0, 'syn_count': 0, 'ports': set(), 'start_time': time.time()})
        
        # Attack detection thresholds
        self.thresholds = {
            'syn_flood_threshold': 20,      # SYN packets per second
            'port_scan_threshold': 10,      # Unique ports in time window
            'ddos_threshold': 100,          # Packets per second
            'time_window': 10               # Time window in seconds
        }
    
    def create_raw_socket(self):
        """Create raw socket for packet capture"""
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((self.interface, 0))
            sock.settimeout(1.0)  # Non-blocking with timeout
            return sock
        except PermissionError:
            print("❌ Error: Root privileges required")
            print("Run with: sudo python3 integrated_dashboard.py")
            return None
        except Exception as e:
            print(f"❌ Socket error: {e}")
            return None
    
    def parse_packet(self, packet):
        """Parse network packet and extract information"""
        try:
            # Parse Ethernet header
            if len(packet) < 14:
                return None
            
            eth_header = struct.unpack('!6s6sH', packet[:14])
            eth_protocol = socket.ntohs(eth_header[2])
            
            # Only process IPv4 packets
            if eth_protocol != 0x0800:
                return None
            
            # Parse IP header
            ip_packet = packet[14:]
            if len(ip_packet) < 20:
                return None
            
            ip_header = struct.unpack('!BBHHHBBH4s4s', ip_packet[:20])
            
            version_ihl = ip_header[0]
            ihl = version_ihl & 0xF
            protocol = ip_header[6]
            src_ip = socket.inet_ntoa(ip_header[8])
            dest_ip = socket.inet_ntoa(ip_header[9])
            
            packet_info = {
                'src_ip': src_ip,
                'dest_ip': dest_ip,
                'protocol': protocol,
                'size': len(packet),
                'timestamp': time.time()
            }
            
            # Parse TCP header if TCP packet
            if protocol == 6 and len(ip_packet) >= ihl * 4 + 20:
                tcp_packet = ip_packet[ihl * 4:]
                tcp_header = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
                
                src_port = tcp_header[0]
                dest_port = tcp_header[1]
                flags = tcp_header[5]
                
                packet_info.update({
                    'src_port': src_port,
                    'dest_port': dest_port,
                    'tcp_flags': {
                        'syn': bool(flags & 0x02),
                        'ack': bool(flags & 0x10),
                        'fin': bool(flags & 0x01),
                        'rst': bool(flags & 0x04)
                    }
                })
            
            return packet_info
            
        except Exception as e:
            return None
    
    def detect_attacks(self, packet_info):
        """Detect attacks based on packet information"""
        attacks = []
        current_time = time.time()
        src_ip = packet_info['src_ip']
        
        # Update flow statistics
        flow_key = f"{src_ip}_{packet_info.get('src_port', 0)}"
        self.flow_stats[flow_key]['packets'] += 1
        
        # SYN Flood Detection
        if packet_info.get('tcp_flags', {}).get('syn') and not packet_info.get('tcp_flags', {}).get('ack'):
            self.flow_stats[flow_key]['syn_count'] += 1
            
            # Check SYN rate
            time_elapsed = current_time - self.flow_stats[flow_key]['start_time']
            if time_elapsed > 0:
                syn_rate = self.flow_stats[flow_key]['syn_count'] / time_elapsed
                if syn_rate > self.thresholds['syn_flood_threshold']:
                    attacks.append({
                        'type': 'Flood Attacks',
                        'subtype': 'SYN Flood',
                        'confidence': min(0.95, 0.6 + (syn_rate / 100)),
                        'severity': 'Critical',
                        'details': f"SYN flood from {src_ip} ({syn_rate:.1f} SYN/sec)"
                    })
        
        # Port Scan Detection
        if 'dest_port' in packet_info:
            scan_key = f"scan_{src_ip}"
            if scan_key not in self.flow_stats:
                self.flow_stats[scan_key] = {'ports': set(), 'start_time': current_time}
            
            self.flow_stats[scan_key]['ports'].add(packet_info['dest_port'])
            
            # Check for port scanning
            time_elapsed = current_time - self.flow_stats[scan_key]['start_time']
            if time_elapsed < self.thresholds['time_window']:
                unique_ports = len(self.flow_stats[scan_key]['ports'])
                if unique_ports > self.thresholds['port_scan_threshold']:
                    attacks.append({
                        'type': 'Reconnaissance',
                        'subtype': 'Port Scan',
                        'confidence': min(0.90, 0.5 + (unique_ports / 50)),
                        'severity': 'Medium',
                        'details': f"Port scan from {src_ip} ({unique_ports} ports in {time_elapsed:.1f}s)"
                    })
        
        # DDoS Detection (High packet rate)
        packet_rate = self.flow_stats[flow_key]['packets'] / max(1, current_time - self.flow_stats[flow_key]['start_time'])
        if packet_rate > self.thresholds['ddos_threshold']:
            attacks.append({
                'type': 'Flood Attacks',
                'subtype': 'DDoS Attack',
                'confidence': min(0.85, 0.5 + (packet_rate / 1000)),
                'severity': 'Critical',
                'details': f"High packet rate from {src_ip} ({packet_rate:.1f} pkt/sec)"
            })
        
        # Suspicious Port Detection
        suspicious_ports = {
            23: 'Telnet',
            135: 'RPC',
            139: 'NetBIOS',
            445: 'SMB',
            1433: 'SQL Server',
            3389: 'RDP',
            5900: 'VNC'
        }
        
        dest_port = packet_info.get('dest_port')
        if dest_port in suspicious_ports:
            attacks.append({
                'type': 'Backdoors & Exploits',
                'subtype': f'{suspicious_ports[dest_port]} Access',
                'confidence': 0.70,
                'severity': 'High',
                'details': f"Access to {suspicious_ports[dest_port]} port {dest_port}"
            })
        
        # Cleanup old flow stats (every 100 packets)
        if self.stats['total_packets'] % 100 == 0:
            self.cleanup_old_flows(current_time)
        
        return attacks
    
    def cleanup_old_flows(self, current_time):
        """Remove old flow statistics"""
        cutoff_time = current_time - (self.thresholds['time_window'] * 2)
        keys_to_remove = []
        
        for key, flow_data in self.flow_stats.items():
            if flow_data['start_time'] < cutoff_time:
                keys_to_remove.append(key)
        
        for key in keys_to_remove:
            del self.flow_stats[key]
    
    def process_packet(self, packet):
        """Process a single network packet"""
        packet_info = self.parse_packet(packet)
        if not packet_info:
            return
        
        self.stats['total_packets'] += 1
        
        # Detect attacks
        attacks = self.detect_attacks(packet_info)
        
        if attacks:
            for attack in attacks:
                self.handle_attack_detection(attack, packet_info)
        else:
            self.stats['benign_traffic'] += 1
    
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
            'destination_ip': packet_info['dest_ip'],
            'protocol': self.get_protocol_name(packet_info['protocol']),
            'details': attack.get('details', ''),
            'src_port': packet_info.get('src_port', 0),
            'dest_port': packet_info.get('dest_port', 0)
        }
        
        self.attack_history.append(attack_entry)
        
        # Keep only recent attacks
        if len(self.attack_history) > 100:
            self.attack_history.pop(0)
        
        # Print real-time alert
        print(f"🚨 {attack['severity'].upper()}: {attack_type} | "
              f"{packet_info['src_ip']} → {packet_info['dest_ip']} | "
              f"Confidence: {attack['confidence']:.2f}")
    
    def get_protocol_name(self, protocol_num):
        """Convert protocol number to name"""
        protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
        return protocol_map.get(protocol_num, f'Protocol-{protocol_num}')
    
    def network_monitor_thread(self):
        """Network monitoring thread"""
        sock = self.create_raw_socket()
        if not sock:
            print("❌ Failed to create raw socket. Network monitoring disabled.")
            return
        
        print(f"🔍 Network monitoring started on {self.interface}")
        
        while self.running:
            try:
                packet, addr = sock.recvfrom(65536)
                self.process_packet(packet)
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    print(f"Network monitoring error: {e}")
                break
        
        sock.close()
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
    <title>IoT IDS - Real Network Monitoring</title>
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
            background: #27ae60;
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 0.9rem;
            font-weight: bold;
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
        .pulse {
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.05); }
            100% { transform: scale(1); }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ IoT IDS - Real Network Monitoring</h1>
        <div class="status-badge">🔴 LIVE MONITORING</div>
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
                <h3 style="margin-bottom: 1rem;">🚨 Live Attack Feed</h3>
                <div id="attack-list">
                    <div style="text-align: center; padding: 2rem; color: #666;">
                        Monitoring network traffic...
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
        let lastUpdateTime = 0;
        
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
        """Start the integrated IDS system"""
        print("🛡️  IoT Intrusion Detection System - Integrated Mode")
        print("=" * 60)
        
        self.running = True
        
        # Start network monitoring thread
        monitor_thread = threading.Thread(target=self.network_monitor_thread, daemon=True)
        monitor_thread.start()
        
        # Start dashboard (blocking)
        self.start_dashboard()
        
        self.running = False

def main():
    parser = argparse.ArgumentParser(description='Integrated IoT IDS with Real Network Monitoring')
    parser.add_argument('-i', '--interface', default='eth0',
                       help='Network interface to monitor (default: eth0)')
    parser.add_argument('-p', '--port', type=int, default=8000,
                       help='Dashboard port (default: 8000)')
    
    args = parser.parse_args()
    
    ids = IntegratedIDS(interface=args.interface, port=args.port)
    ids.start()

if __name__ == "__main__":
    main()
