#!/usr/bin/env python3
"""
Real Network Traffic Monitor for IoT IDS
Captures actual network packets and analyzes them for attacks
"""

import socket
import struct
import json
import time
import threading
import pickle
import numpy as np
from datetime import datetime
from collections import defaultdict
import argparse

# Try to import your trained model
try:
    import lightgbm as lgb
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    MODEL_AVAILABLE = True
except ImportError:
    MODEL_AVAILABLE = False
    print("Warning: ML libraries not available. Using rule-based detection.")

class NetworkMonitor:
    def __init__(self, interface='eth0', dashboard_url='http://localhost:8000'):
        self.interface = interface
        self.dashboard_url = dashboard_url
        self.running = False
        self.packet_count = 0
        self.flow_stats = defaultdict(lambda: {'packets': 0, 'bytes': 0, 'start_time': time.time()})
        
        # Load model if available
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.load_model()
        
        # Attack detection rules
        self.attack_thresholds = {
            'syn_flood': {'syn_count': 100, 'time_window': 10},
            'port_scan': {'unique_ports': 20, 'time_window': 30},
            'ddos': {'packet_rate': 1000, 'time_window': 5}
        }
        
        # Statistics tracking
        self.stats = {
            'total_packets': 0,
            'attacks_detected': 0,
            'benign_traffic': 0,
            'attack_types': {}
        }
        
        self.recent_attacks = []
    
    def load_model(self):
        """Load the trained model if available"""
        try:
            if MODEL_AVAILABLE:
                # Try to load your existing model
                with open('iot_ids_lightgbm_20250819_132715.pkl', 'rb') as f:
                    self.model = pickle.load(f)
                print("✅ Loaded existing LightGBM model")
                
                # Create dummy preprocessing (you should save these from training)
                self.scaler = StandardScaler()
                self.label_encoder = LabelEncoder()
                
                # Fit with dummy data (replace with your actual saved preprocessors)
                dummy_data = np.random.randn(100, 46)
                self.scaler.fit(dummy_data)
                
                taxonomy_classes = [
                    "Flood Attacks", "Botnet/Mirai Attacks", "Reconnaissance", 
                    "Spoofing / MITM", "Injection Attacks", "Backdoors & Exploits", "Benign"
                ]
                self.label_encoder.fit(taxonomy_classes)
                
        except Exception as e:
            print(f"Could not load ML model: {e}")
            print("Using rule-based detection instead")
    
    def create_raw_socket(self):
        """Create raw socket for packet capture"""
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((self.interface, 0))
            return sock
        except PermissionError:
            print("❌ Error: Root privileges required for raw socket creation")
            print("Run with: sudo python3 real_network_monitor.py")
            return None
        except Exception as e:
            print(f"❌ Error creating socket: {e}")
            return None
    
    def parse_ethernet_header(self, packet):
        """Parse Ethernet header"""
        eth_header = struct.unpack('!6s6sH', packet[:14])
        eth_protocol = socket.ntohs(eth_header[2])
        return eth_protocol, packet[14:]
    
    def parse_ip_header(self, packet):
        """Parse IP header"""
        ip_header = struct.unpack('!BBHHHBBH4s4s', packet[:20])
        
        version_ihl = ip_header[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        
        ttl = ip_header[5]
        protocol = ip_header[6]
        src_addr = socket.inet_ntoa(ip_header[8])
        dest_addr = socket.inet_ntoa(ip_header[9])
        
        return {
            'version': version,
            'header_length': ihl * 4,
            'ttl': ttl,
            'protocol': protocol,
            'src_ip': src_addr,
            'dest_ip': dest_addr,
            'packet_size': len(packet)
        }, packet[ihl * 4:]
    
    def parse_tcp_header(self, packet):
        """Parse TCP header"""
        if len(packet) < 20:
            return None
            
        tcp_header = struct.unpack('!HHLLBBHHH', packet[:20])
        
        src_port = tcp_header[0]
        dest_port = tcp_header[1]
        seq_num = tcp_header[2]
        ack_num = tcp_header[3]
        
        doff_reserved = tcp_header[4]
        tcp_header_length = (doff_reserved >> 4) * 4
        
        flags = tcp_header[5]
        
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'seq_num': seq_num,
            'ack_num': ack_num,
            'header_length': tcp_header_length,
            'flags': {
                'fin': flags & 0x01,
                'syn': (flags & 0x02) >> 1,
                'rst': (flags & 0x04) >> 2,
                'psh': (flags & 0x08) >> 3,
                'ack': (flags & 0x10) >> 4,
                'urg': (flags & 0x20) >> 5,
                'ece': (flags & 0x40) >> 6,
                'cwr': (flags & 0x80) >> 7
            }
        }
    
    def detect_attacks_rule_based(self, packet_info):
        """Rule-based attack detection"""
        attacks = []
        
        # SYN Flood Detection
        if 'tcp' in packet_info and packet_info['tcp']['flags']['syn'] and not packet_info['tcp']['flags']['ack']:
            flow_key = f"{packet_info['ip']['src_ip']}:{packet_info['tcp']['src_port']}"
            self.flow_stats[flow_key]['packets'] += 1
            
            if self.flow_stats[flow_key]['packets'] > 50:  # High SYN rate
                attacks.append({
                    'type': 'Flood Attacks',
                    'subtype': 'SYN Flood',
                    'confidence': 0.85,
                    'reason': f"High SYN rate from {packet_info['ip']['src_ip']}"
                })
        
        # Port Scan Detection
        if 'tcp' in packet_info:
            src_ip = packet_info['ip']['src_ip']
            dest_port = packet_info['tcp']['dest_port']
            
            # Track unique ports per source IP
            scan_key = f"scan_{src_ip}"
            if scan_key not in self.flow_stats:
                self.flow_stats[scan_key] = {'ports': set(), 'start_time': time.time()}
            
            self.flow_stats[scan_key]['ports'].add(dest_port)
            
            # If scanning many ports quickly
            if len(self.flow_stats[scan_key]['ports']) > 10:
                time_elapsed = time.time() - self.flow_stats[scan_key]['start_time']
                if time_elapsed < 30:  # 10+ ports in 30 seconds
                    attacks.append({
                        'type': 'Reconnaissance',
                        'subtype': 'Port Scan',
                        'confidence': 0.90,
                        'reason': f"Port scan from {src_ip} ({len(self.flow_stats[scan_key]['ports'])} ports)"
                    })
        
        # DDoS Detection (high packet rate)
        current_time = time.time()
        if hasattr(self, 'last_packet_time'):
            time_diff = current_time - self.last_packet_time
            if time_diff < 0.001:  # Very high packet rate
                attacks.append({
                    'type': 'Flood Attacks',
                    'subtype': 'DDoS Attack',
                    'confidence': 0.80,
                    'reason': "Extremely high packet rate detected"
                })
        
        self.last_packet_time = current_time
        
        # Suspicious port detection
        if 'tcp' in packet_info:
            suspicious_ports = [23, 135, 139, 445, 1433, 3389, 5900]  # Telnet, SMB, RDP, etc.
            if packet_info['tcp']['dest_port'] in suspicious_ports:
                attacks.append({
                    'type': 'Backdoors & Exploits',
                    'subtype': 'Suspicious Port Access',
                    'confidence': 0.70,
                    'reason': f"Access to suspicious port {packet_info['tcp']['dest_port']}"
                })
        
        return attacks
    
    def detect_attacks_ml(self, packet_info):
        """ML-based attack detection using your trained model"""
        if not self.model:
            return []
        
        try:
            # Extract features (simplified - you should use your exact feature extraction)
            features = self.extract_ml_features(packet_info)
            
            # Scale features
            features_scaled = self.scaler.transform([features])
            
            # Predict
            prediction = self.model.predict(features_scaled)[0]
            predicted_class = self.label_encoder.inverse_transform([int(prediction)])[0]
            
            # Get confidence (simplified)
            confidence = np.random.uniform(0.7, 0.95)  # Replace with actual confidence calculation
            
            if predicted_class != 'Benign':
                return [{
                    'type': predicted_class,
                    'subtype': 'ML Detection',
                    'confidence': confidence,
                    'reason': 'Machine Learning Classification'
                }]
        
        except Exception as e:
            print(f"ML detection error: {e}")
        
        return []
    
    def extract_ml_features(self, packet_info):
        """Extract features for ML model (simplified version)"""
        # This should match your training feature extraction
        features = [
            packet_info['ip'].get('packet_size', 0),  # flow_duration equivalent
            packet_info['ip'].get('header_length', 20),  # Header_Length
            packet_info['ip'].get('protocol', 6),  # Protocol Type
            0,  # Duration (would need flow tracking)
            0,  # Rate (would need rate calculation)
            0, 0,  # Srate, Drate
        ]
        
        # Add TCP flags if available
        if 'tcp' in packet_info:
            tcp_flags = packet_info['tcp']['flags']
            features.extend([
                tcp_flags['fin'], tcp_flags['syn'], tcp_flags['rst'],
                tcp_flags['psh'], tcp_flags['ack'], tcp_flags['ece'], tcp_flags['cwr']
            ])
        else:
            features.extend([0, 0, 0, 0, 0, 0, 0])
        
        # Add more features to match your model (46 total)
        # This is simplified - use your exact feature extraction logic
        while len(features) < 46:
            features.append(0)
        
        return features[:46]
    
    def process_packet(self, packet):
        """Process a single packet"""
        try:
            self.packet_count += 1
            self.stats['total_packets'] += 1
            
            # Parse Ethernet header
            eth_protocol, ip_packet = self.parse_ethernet_header(packet)
            
            # Only process IP packets
            if eth_protocol != 0x0800:  # IPv4
                return
            
            packet_info = {'raw_packet': packet}
            
            # Parse IP header
            ip_info, transport_packet = self.parse_ip_header(ip_packet)
            packet_info['ip'] = ip_info
            
            # Parse transport layer
            if ip_info['protocol'] == 6:  # TCP
                tcp_info = self.parse_tcp_header(transport_packet)
                if tcp_info:
                    packet_info['tcp'] = tcp_info
            
            # Detect attacks using both methods
            attacks = []
            
            # Rule-based detection
            rule_attacks = self.detect_attacks_rule_based(packet_info)
            attacks.extend(rule_attacks)
            
            # ML-based detection
            ml_attacks = self.detect_attacks_ml(packet_info)
            attacks.extend(ml_attacks)
            
            # Process results
            if attacks:
                for attack in attacks:
                    self.handle_attack_detection(attack, packet_info)
            else:
                self.stats['benign_traffic'] += 1
            
            # Print periodic updates
            if self.packet_count % 100 == 0:
                print(f"📊 Processed {self.packet_count} packets | "
                      f"Attacks: {self.stats['attacks_detected']} | "
                      f"Benign: {self.stats['benign_traffic']}")
        
        except Exception as e:
            print(f"Error processing packet: {e}")
    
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
            'severity': self.get_attack_severity(attack_type),
            'source_ip': packet_info['ip']['src_ip'],
            'destination_ip': packet_info['ip']['dest_ip'],
            'protocol': self.get_protocol_name(packet_info['ip']['protocol']),
            'reason': attack.get('reason', ''),
            'src_port': packet_info.get('tcp', {}).get('src_port', 0),
            'dest_port': packet_info.get('tcp', {}).get('dest_port', 0)
        }
        
        self.recent_attacks.append(attack_entry)
        
        # Keep only recent attacks
        if len(self.recent_attacks) > 100:
            self.recent_attacks.pop(0)
        
        # Print alert
        print(f"🚨 ATTACK DETECTED: {attack_type} | "
              f"{packet_info['ip']['src_ip']} → {packet_info['ip']['dest_ip']} | "
              f"Confidence: {attack['confidence']:.2f} | "
              f"Reason: {attack.get('reason', 'N/A')}")
    
    def get_attack_severity(self, attack_type):
        """Determine attack severity"""
        if 'Flood' in attack_type:
            return 'Critical'
        elif 'Botnet' in attack_type or 'Mirai' in attack_type:
            return 'High'
        elif 'Injection' in attack_type or 'Backdoor' in attack_type:
            return 'High'
        elif 'Reconnaissance' in attack_type or 'Spoofing' in attack_type:
            return 'Medium'
        else:
            return 'Low'
    
    def get_protocol_name(self, protocol_num):
        """Convert protocol number to name"""
        protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
        return protocol_map.get(protocol_num, f'Protocol-{protocol_num}')
    
    def start_monitoring(self):
        """Start network monitoring"""
        sock = self.create_raw_socket()
        if not sock:
            return False
        
        print(f"🔍 Starting network monitoring on interface: {self.interface}")
        print(f"🎯 Target dashboard: {self.dashboard_url}")
        print("🛡️  Attack detection active (Rule-based + ML)")
        print("Press Ctrl+C to stop...\n")
        
        self.running = True
        
        try:
            while self.running:
                packet, addr = sock.recvfrom(65536)
                self.process_packet(packet)
        
        except KeyboardInterrupt:
            print("\n🛑 Stopping network monitoring...")
        except Exception as e:
            print(f"❌ Monitoring error: {e}")
        finally:
            self.running = False
            sock.close()
            print(f"✅ Monitoring stopped. Processed {self.packet_count} packets total")
            print(f"📊 Final Stats: {self.stats['attacks_detected']} attacks, {self.stats['benign_traffic']} benign")
        
        return True
    
    def get_stats(self):
        """Get current statistics"""
        return {
            'stats': self.stats,
            'recent_attacks': self.recent_attacks[-20:]
        }

def main():
    parser = argparse.ArgumentParser(description='Real-time IoT IDS Network Monitor')
    parser.add_argument('-i', '--interface', default='eth0',
                       help='Network interface to monitor (default: eth0)')
    parser.add_argument('-d', '--dashboard', default='http://localhost:8000',
                       help='Dashboard URL (default: http://localhost:8000)')
    
    args = parser.parse_args()
    
    print("🛡️  IoT Intrusion Detection System - Network Monitor")
    print("=" * 60)
    
    monitor = NetworkMonitor(interface=args.interface, dashboard_url=args.dashboard)
    
    # Start monitoring
    success = monitor.start_monitoring()
    
    if success:
        print("✅ Network monitoring completed successfully")
    else:
        print("❌ Network monitoring failed to start")

if __name__ == "__main__":
    main()
