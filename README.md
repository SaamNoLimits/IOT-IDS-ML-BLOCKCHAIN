# IoT Intrusion Detection System - Real-time Dashboard

A real-time web-based dashboard for detecting and visualizing IoT network attacks using your trained LightGBM model.

## Features

- **Real-time Attack Detection**: Live monitoring of network traffic with ML-based classification
- **Interactive Dashboard**: Modern web interface with real-time updates
- **Attack Taxonomy**: Categorizes attacks into 7 main types:
  - Flood Attacks (DDoS, DoS)
  - Botnet/Mirai Attacks
  - Reconnaissance
  - Spoofing / MITM
  - Injection Attacks
  - Backdoors & Exploits
  - Benign Traffic

- **Live Statistics**: Real-time packet counts, attack rates, and detection metrics
- **Attack Feed**: Live stream of detected attacks with severity levels
- **Visual Analytics**: Charts showing attack distribution and timeline

## Installation

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Prepare Your Model**:
   ```bash
   # Option 1: Use your real trained model
   python save_model.py
   # Choose option 1 and update the dataset path in the script
   
   # Option 2: Create a demo model for testing
   python save_model.py
   # Choose option 2 for synthetic data demo
   ```

3. **Run the Dashboard**:
   ```bash
   python app.py
   ```

4. **Access the Interface**:
   Open your browser and go to: `http://localhost:5000`

## Network Traffic Capture (Optional)

For real network monitoring from your Kali VM:

1. **Install on Kali VM**:
   ```bash
   # Copy network_capture.py to your Kali VM
   scp network_capture.py user@kali-vm:/path/to/script/
   ```

2. **Run Network Capture** (requires root):
   ```bash
   sudo python3 network_capture.py -i eth0 -s http://your-dashboard-ip:5000
   ```

   Parameters:
   - `-i`: Network interface to monitor (default: eth0)
   - `-s`: Dashboard server URL

## File Structure

```
iot-ids-dashboard/
├── app.py                 # Main Flask application
├── templates/
│   └── index.html        # Dashboard HTML template
├── network_capture.py    # Network packet capture script
├── save_model.py        # Model preparation script
├── requirements.txt     # Python dependencies
└── README.md           # This file

# Generated files after running save_model.py:
├── iot_ids_lightgbm_model.pkl  # Trained model
├── scaler.pkl                  # Feature scaler
├── label_encoder.pkl           # Label encoder
├── feature_columns.pkl         # Feature names
└── taxonomy_map.pkl           # Attack taxonomy mapping
```

## Dashboard Components

### 1. Statistics Cards
- **Total Packets**: Number of packets processed
- **Attacks Detected**: Number of malicious packets identified
- **Benign Traffic**: Number of legitimate packets
- **Detection Rate**: Percentage of packets classified as attacks

### 2. Attack Types Chart
- Doughnut chart showing distribution of different attack types
- Updates in real-time as new attacks are detected

### 3. Real-time Attack Feed
- Live stream of detected attacks
- Shows attack type, severity, confidence, source/destination IPs
- Color-coded by severity level (Critical, High, Medium, Low)

### 4. Traffic Timeline
- Line chart showing attack and benign traffic over time
- Helps identify attack patterns and traffic spikes

## Severity Levels

- **Critical**: Flood attacks (DDoS, DoS)
- **High**: Botnet/Mirai attacks, Injection attacks, Backdoors
- **Medium**: Reconnaissance, Spoofing/MITM
- **Low**: Other attack types

## Configuration

### Model Configuration
Edit `app.py` to customize:
- Model loading path
- Feature preprocessing
- Attack taxonomy mapping
- Prediction thresholds

### Network Capture Configuration
Edit `network_capture.py` to customize:
- Network interfaces
- Packet filtering
- Feature extraction
- Server communication

## Troubleshooting

### Common Issues

1. **Model Loading Error**:
   - Ensure you've run `save_model.py` first
   - Check that all `.pkl` files are in the same directory as `app.py`

2. **Network Capture Permission Error**:
   - Run with `sudo` for raw socket access
   - Ensure network interface name is correct

3. **Dashboard Not Loading**:
   - Check that Flask is running on port 5000
   - Verify firewall settings
   - Check browser console for JavaScript errors

4. **No Real-time Updates**:
   - Ensure WebSocket connection is established
   - Check network connectivity between capture script and dashboard

### Performance Tips

1. **For High Traffic Networks**:
   - Adjust packet sampling rate in `network_capture.py`
   - Increase server resources
   - Use packet filtering to focus on specific traffic

2. **For Better Accuracy**:
   - Train model with more recent data
   - Adjust confidence thresholds
   - Implement flow-based feature extraction

## Security Considerations

- Run the dashboard on a secure network
- Use HTTPS in production environments
- Implement authentication for sensitive deployments
- Monitor dashboard access logs

## Future Enhancements

- Database integration for historical analysis
- Email/SMS alerts for critical attacks
- Machine learning model retraining interface
- Integration with SIEM systems
- Mobile-responsive design improvements

## Support

For issues or questions:
1. Check the troubleshooting section
2. Review Flask and SocketIO documentation
3. Verify model training and preprocessing steps

## License

This project is for educational and research purposes. Ensure compliance with local network monitoring regulations.
