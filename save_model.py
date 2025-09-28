#!/usr/bin/env python3
"""
Script to save your trained LightGBM model and preprocessing objects
Run this after training your model to prepare it for the real-time interface
"""

import pandas as pd
import numpy as np
import pickle
import lightgbm as lgb
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import warnings
warnings.filterwarnings('ignore')

def prepare_and_save_model():
    """
    Load your dataset, train the model, and save all necessary components
    """
    print("Loading dataset...")
    
    # Load your dataset (update path as needed)
    try:
        df = pd.read_csv('/kaggle/input/iotintrusion/IoT_Intrusion.csv')
        print(f"Dataset loaded successfully. Shape: {df.shape}")
    except FileNotFoundError:
        print("Dataset not found. Please update the path in the script.")
        return False
    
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
    
    print("Preparing data...")
    
    # Create reverse mapping from label → taxonomy category
    label_to_taxonomy = {}
    for category, labels in taxonomy_map.items():
        for label in labels:
            label_to_taxonomy[label] = category
    
    # Create taxonomy labels
    df['taxonomy_label'] = df['label'].map(label_to_taxonomy)
    
    # Drop rows where taxonomy mapping failed
    df_clean = df.dropna(subset=['taxonomy_label']).copy()
    print(f"Clean dataset shape: {df_clean.shape}")
    
    # Prepare features and labels
    X = df_clean.drop(columns=['label', 'taxonomy_label'])
    y = df_clean['taxonomy_label']
    
    # Scale features
    print("Scaling features...")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    # Encode labels
    print("Encoding labels...")
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    
    # Train-test split
    print("Splitting data...")
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y_encoded, test_size=0.2, stratify=y_encoded, random_state=42
    )
    
    # Train LightGBM model
    print("Training LightGBM model...")
    lgb_model = lgb.LGBMClassifier(
        objective='multiclass',
        num_class=len(label_encoder.classes_),
        is_unbalance=True,
        n_estimators=100,
        random_state=42,
        verbose=-1
    )
    
    lgb_model.fit(X_train, y_train)
    
    # Evaluate model
    from sklearn.metrics import classification_report, accuracy_score
    y_pred = lgb_model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Model accuracy: {accuracy:.4f}")
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=label_encoder.classes_))
    
    # Save model and preprocessing objects
    print("Saving model and preprocessing objects...")
    
    # Save LightGBM model
    with open('iot_ids_lightgbm_model.pkl', 'wb') as f:
        pickle.dump(lgb_model, f)
    
    # Save scaler
    with open('scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)
    
    # Save label encoder
    with open('label_encoder.pkl', 'wb') as f:
        pickle.dump(label_encoder, f)
    
    # Save feature columns
    with open('feature_columns.pkl', 'wb') as f:
        pickle.dump(list(X.columns), f)
    
    # Save taxonomy mapping
    with open('taxonomy_map.pkl', 'wb') as f:
        pickle.dump(taxonomy_map, f)
    
    print("All files saved successfully!")
    print("\nSaved files:")
    print("- iot_ids_lightgbm_model.pkl")
    print("- scaler.pkl")
    print("- label_encoder.pkl")
    print("- feature_columns.pkl")
    print("- taxonomy_map.pkl")
    
    return True

def create_demo_model():
    """
    Create a demo model with synthetic data for testing
    """
    print("Creating demo model with synthetic data...")
    
    # Create synthetic dataset
    np.random.seed(42)
    n_samples = 10000
    n_features = 46
    
    # Generate synthetic features
    X = np.random.randn(n_samples, n_features)
    
    # Create feature names
    feature_names = [
        'flow_duration', 'Header_Length', 'Protocol Type', 'Duration', 'Rate',
        'Srate', 'Drate', 'fin_flag_number', 'syn_flag_number', 'rst_flag_number',
        'psh_flag_number', 'ack_flag_number', 'ece_flag_number', 'cwr_flag_number',
        'ack_count', 'syn_count', 'fin_count', 'urg_count', 'rst_count',
        'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC', 'TCP', 'UDP',
        'DHCP', 'ARP', 'ICMP', 'IPv', 'LLC', 'Tot sum', 'Min', 'Max', 'AVG',
        'Std', 'Tot size', 'IAT', 'Number', 'Magnitue', 'Radius', 'Covariance',
        'Variance', 'Weight'
    ]
    
    # Generate synthetic labels
    taxonomy_classes = [
        "Flood Attacks", "Botnet/Mirai Attacks", "Reconnaissance", 
        "Spoofing / MITM", "Injection Attacks", "Backdoors & Exploits", "Benign"
    ]
    
    # Create labels with realistic distribution (mostly benign)
    label_probs = [0.1, 0.05, 0.1, 0.05, 0.02, 0.03, 0.65]
    y = np.random.choice(taxonomy_classes, size=n_samples, p=label_probs)
    
    # Create DataFrame
    df = pd.DataFrame(X, columns=feature_names)
    df['taxonomy_label'] = y
    
    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    # Encode labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    
    # Train model
    lgb_model = lgb.LGBMClassifier(
        objective='multiclass',
        num_class=len(taxonomy_classes),
        n_estimators=50,
        random_state=42,
        verbose=-1
    )
    
    lgb_model.fit(X_scaled, y_encoded)
    
    # Save everything
    with open('iot_ids_lightgbm_model.pkl', 'wb') as f:
        pickle.dump(lgb_model, f)
    
    with open('scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)
    
    with open('label_encoder.pkl', 'wb') as f:
        pickle.dump(label_encoder, f)
    
    with open('feature_columns.pkl', 'wb') as f:
        pickle.dump(feature_names, f)
    
    print("Demo model created and saved successfully!")
    return True

if __name__ == "__main__":
    print("IoT IDS Model Preparation Script")
    print("=" * 40)
    
    choice = input("Choose option:\n1. Use real dataset\n2. Create demo model\nEnter choice (1 or 2): ")
    
    if choice == "1":
        success = prepare_and_save_model()
    elif choice == "2":
        success = create_demo_model()
    else:
        print("Invalid choice. Exiting.")
        success = False
    
    if success:
        print("\n✅ Model preparation completed successfully!")
        print("You can now run the Flask application with: python app.py")
    else:
        print("\n❌ Model preparation failed!")
