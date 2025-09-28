# Kali VM Attack Testing Guide

Your IoT IDS is now running and monitoring network traffic on interface `vmnet8`. Here are some attacks you can launch from your Kali VM to test the detection system:

## 🚨 Current Status
- **IDS Dashboard**: http://localhost:8001
- **Monitoring Interface**: vmnet8 (VM network)
- **Detection Methods**: Rule-based + ML (if model available)

## 🔥 Attack Commands for Kali VM

### 1. Port Scanning (Reconnaissance)
```bash
# Nmap port scan - will trigger "Port Scan" detection
nmap -sS -p 1-1000 <target_ip>

# Fast scan
nmap -F <target_ip>

# Stealth scan
nmap -sS -T2 <target_ip>
```

### 2. SYN Flood Attack (DDoS)
```bash
# Using hping3 for SYN flood
sudo hping3 -S -p 80 --flood <target_ip>

# SYN flood with specific rate
sudo hping3 -S -p 80 -i u100 <target_ip>

# Multiple port SYN flood
for port in 80 443 22 23; do
    sudo hping3 -S -p $port --flood <target_ip> &
done
```

### 3. UDP Flood Attack
```bash
# UDP flood attack
sudo hping3 --udp -p 53 --flood <target_ip>

# UDP flood on multiple ports
sudo hping3 --udp --rand-dest --flood <target_ip>
```

### 4. ICMP Flood (Ping Flood)
```bash
# ICMP flood
sudo hping3 --icmp --flood <target_ip>

# Ping of death
ping -s 65507 <target_ip>
```

### 5. TCP Connection Flood
```bash
# TCP connection flood
sudo hping3 -S -p 80 -i u1 <target_ip>

# Multiple TCP connections
for i in {1..100}; do
    nc <target_ip> 80 &
done
```

### 6. Suspicious Port Access
```bash
# Access suspicious services
telnet <target_ip> 23    # Telnet
nc <target_ip> 135       # RPC
nc <target_ip> 445       # SMB
nc <target_ip> 3389      # RDP
```

### 7. Network Scanning Tools
```bash
# Masscan for fast scanning
sudo masscan -p1-1000 <target_network>/24 --rate=1000

# Zmap scanning
sudo zmap -p 80 <target_network>/24

# Unicornscan
sudo unicornscan <target_ip>:1-1000
```

## 🎯 Target IPs for Testing

Use these target IPs (replace with actual IPs in your network):
- **Host machine**: `192.168.x.x` (your main system)
- **Other VMs**: Any other VMs in your network
- **Router**: Your router's IP
- **Test targets**: Set up vulnerable VMs like Metasploitable

## 📊 What to Watch For

The IDS will detect and display:

1. **SYN Flood Detection**
   - Triggers when >20 SYN packets/second from same source
   - Severity: Critical
   - Shows in red on dashboard

2. **Port Scan Detection**
   - Triggers when >10 unique ports accessed in 30 seconds
   - Severity: Medium
   - Shows source IP and port count

3. **DDoS Detection**
   - Triggers on high packet rates (>100 packets/second)
   - Severity: Critical
   - Shows packet rate information

4. **Suspicious Port Access**
   - Detects access to common attack ports
   - Severity: High
   - Shows specific service being accessed

## 🔧 Advanced Testing

### Multi-vector Attack
```bash
# Launch multiple attacks simultaneously
sudo hping3 -S -p 80 --flood <target_ip> &
nmap -sS -p 1-1000 <target_ip> &
sudo hping3 --udp --flood <target_ip> &
```

### Slow Attacks (Stealth)
```bash
# Slow port scan to evade detection
nmap -sS -T1 -p 1-1000 <target_ip>

# Slow SYN flood
sudo hping3 -S -p 80 -i s1 <target_ip>
```

## 📈 Monitoring Tips

1. **Real-time Dashboard**: Watch http://localhost:8001 for live updates
2. **Terminal Output**: Check the terminal running the IDS for detailed logs
3. **Statistics**: Monitor the detection rate and attack type distribution
4. **Attack Feed**: See individual attacks with timestamps and details

## 🛡️ Detection Thresholds

Current detection settings:
- **SYN Flood**: >20 SYN packets/second
- **Port Scan**: >10 unique ports in 30 seconds  
- **DDoS**: >100 packets/second
- **Time Window**: 10 seconds for rate calculations

## 🚀 Getting Started

1. **Start your Kali VM**
2. **Find target IP**: `ip route` or `ifconfig`
3. **Launch attacks**: Use commands above
4. **Watch dashboard**: Monitor detections in real-time
5. **Analyze results**: Check attack patterns and detection accuracy

## ⚠️ Important Notes

- Only test on your own network or with permission
- Some attacks may cause network disruption
- Use isolated test environment when possible
- Monitor system resources during testing
- Stop attacks with `Ctrl+C` or `sudo pkill -f hping3`

## 🔄 Restarting IDS

If you need to restart the IDS:
```bash
# Stop current IDS
sudo pkill -f integrated_dashboard.py

# Start with different interface if needed
sudo python3 integrated_dashboard.py -i wlp0s20f3 -p 8001
```

Happy testing! 🎯 Launch your attacks and watch them get detected in real-time!
