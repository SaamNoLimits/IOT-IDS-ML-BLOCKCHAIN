#!/usr/bin/env python3
"""
Network Traffic Capture Script for IoT IDS
Captures network packets and sends them to the Flask application for analysis
"""

import socket
import struct
import json
import requests
import time
from datetime import datetime
import threading
import argparse

class NetworkCapture:
    def __init__(self, interface='eth0', server_url='http://localhost:5000'):
        self.interface = interface
        self.server_url = server_url
        self.running = False
        
    def create_raw_socket(self):
        """Create raw socket for packet capture"""
        try:
            # Create raw socket (requires root privileges)
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((self.interface, 0))
            return sock
        except PermissionError:
            print("Error: Root privileges required for raw socket creation")
            print("Run with: sudo python3 network_capture.py")
            return None
        except Exception as e:
            print(f"Error creating socket: {e}")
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
            'dest_ip': dest_addr
        }, packet[ihl * 4:]
    
    def parse_tcp_header(self, packet):
        """Parse TCP header"""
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
    
    def parse_udp_header(self, packet):
        """Parse UDP header"""
        udp_header = struct.unpack('!HHHH', packet[:8])
        
        return {
            'src_port': udp_header[0],
            'dest_port': udp_header[1],
            'length': udp_header[2],
            'checksum': udp_header[3]
        }
    
    def extract_features(self, packet_info):
        """Extract features for ML model"""
        features = {
            # Basic packet info
            'flow_duration': 0,  # Would need flow tracking
            'Header_Length': packet_info.get('ip', {}).get('header_length', 20),
            'Protocol Type': packet_info.get('ip', {}).get('protocol', 6),
            'Duration': 0,  # Would need timing info
            'Rate': 0,  # Would need rate calculation
            'Srate': 0,
            'Drate': 0,
            
            # TCP flags (if TCP packet)
            'fin_flag_number': 0,
            'syn_flag_number': 0,
            'rst_flag_number': 0,
            'psh_flag_number': 0,
            'ack_flag_number': 0,
            'ece_flag_number': 0,
            'cwr_flag_number': 0,
            
            # Counts (would need flow tracking)
            'ack_count': 0,
            'syn_count': 0,
            'fin_count': 0,
            'urg_count': 0,
            'rst_count': 0,
            
            # Protocol indicators
            'HTTP': 1 if packet_info.get('tcp', {}).get('dest_port') in [80, 8080] else 0,
            'HTTPS': 1 if packet_info.get('tcp', {}).get('dest_port') == 443 else 0,
            'DNS': 1 if packet_info.get('udp', {}).get('dest_port') == 53 else 0,
            'Telnet': 1 if packet_info.get('tcp', {}).get('dest_port') == 23 else 0,
            'SMTP': 1 if packet_info.get('tcp', {}).get('dest_port') == 25 else 0,
            'SSH': 1 if packet_info.get('tcp', {}).get('dest_port') == 22 else 0,
            'IRC': 1 if packet_info.get('tcp', {}).get('dest_port') in [6667, 6668, 6669] else 0,
            'TCP': 1 if packet_info.get('ip', {}).get('protocol') == 6 else 0,
            'UDP': 1 if packet_info.get('ip', {}).get('protocol') == 17 else 0,
            'DHCP': 1 if packet_info.get('udp', {}).get('dest_port') in [67, 68] else 0,
            'ARP': 0,  # Would need ARP parsing
            'ICMP': 1 if packet_info.get('ip', {}).get('protocol') == 1 else 0,
            'IPv': packet_info.get('ip', {}).get('version', 4),
            'LLC': 0,
            
            # Statistical features (simplified)
            'Tot sum': len(packet_info.get('raw_packet', b'')),
            'Min': 0,
            'Max': len(packet_info.get('raw_packet', b'')),
            'AVG': len(packet_info.get('raw_packet', b'')) / 2,
            'Std': 0,
            'Tot size': len(packet_info.get('raw_packet', b'')),
            'IAT': 0,  # Inter-arrival time
            'Number': 1,
            'Magnitue': len(packet_info.get('raw_packet', b'')),
            'Radius': 0,
            'Covariance': 0,
            'Variance': 0,
            'Weight': 1.0
        }
        
        # Update TCP flags if TCP packet
        if 'tcp' in packet_info:
            tcp_flags = packet_info['tcp']['flags']
            features.update({
                'fin_flag_number': tcp_flags['fin'],
                'syn_flag_number': tcp_flags['syn'],
                'rst_flag_number': tcp_flags['rst'],
                'psh_flag_number': tcp_flags['psh'],
                'ack_flag_number': tcp_flags['ack'],
                'ece_flag_number': tcp_flags['ece'],
                'cwr_flag_number': tcp_flags['cwr']
            })
        
        return features
    
    def send_to_server(self, packet_data):
        """Send packet data to Flask server"""
        try:
            response = requests.post(
                f"{self.server_url}/api/analyze",
                json=packet_data,
                timeout=1
            )
            if response.status_code == 200:
                print(f"Packet sent successfully: {response.json()}")
            else:
                print(f"Server error: {response.status_code}")
        except requests.exceptions.RequestException as e:
            print(f"Failed to send packet to server: {e}")
    
    def capture_packets(self):
        """Main packet capture loop"""
        sock = self.create_raw_socket()
        if not sock:
            return
        
        print(f"Starting packet capture on interface {self.interface}")
        print(f"Sending data to server: {self.server_url}")
        print("Press Ctrl+C to stop...")
        
        self.running = True
        packet_count = 0
        
        try:
            while self.running:
                packet, addr = sock.recvfrom(65536)
                packet_count += 1
                
                try:
                    # Parse Ethernet header
                    eth_protocol, ip_packet = self.parse_ethernet_header(packet)
                    
                    # Only process IP packets
                    if eth_protocol == 0x0800:  # IPv4
                        packet_info = {'raw_packet': packet}
                        
                        # Parse IP header
                        ip_info, transport_packet = self.parse_ip_header(ip_packet)
                        packet_info['ip'] = ip_info
                        
                        # Parse transport layer
                        if ip_info['protocol'] == 6:  # TCP
                            tcp_info = self.parse_tcp_header(transport_packet)
                            packet_info['tcp'] = tcp_info
                        elif ip_info['protocol'] == 17:  # UDP
                            udp_info = self.parse_udp_header(transport_packet)
                            packet_info['udp'] = udp_info
                        
                        # Extract features and send to server
                        features = self.extract_features(packet_info)
                        
                        # Add metadata
                        packet_data = {
                            'timestamp': datetime.now().isoformat(),
                            'packet_id': packet_count,
                            'src_ip': ip_info['src_ip'],
                            'dest_ip': ip_info['dest_ip'],
                            'protocol': ip_info['protocol'],
                            'features': features
                        }
                        
                        # Send to server (in separate thread to avoid blocking)
                        threading.Thread(
                            target=self.send_to_server,
                            args=(packet_data,),
                            daemon=True
                        ).start()
                        
                        if packet_count % 100 == 0:
                            print(f"Processed {packet_count} packets...")
                
                except Exception as e:
                    print(f"Error processing packet {packet_count}: {e}")
                    continue
                    
        except KeyboardInterrupt:
            print("\nStopping packet capture...")
        finally:
            self.running = False
            sock.close()
            print(f"Captured {packet_count} packets total")

def main():
    parser = argparse.ArgumentParser(description='IoT IDS Network Capture')
    parser.add_argument('-i', '--interface', default='eth0', 
                       help='Network interface to capture from (default: eth0)')
    parser.add_argument('-s', '--server', default='http://localhost:5000',
                       help='Flask server URL (default: http://localhost:5000)')
    
    args = parser.parse_args()
    
    capture = NetworkCapture(interface=args.interface, server_url=args.server)
    capture.capture_packets()

if __name__ == "__main__":
    main()
