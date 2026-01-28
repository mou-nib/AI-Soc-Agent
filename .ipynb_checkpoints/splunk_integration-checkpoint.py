# splunk_integration.py - Version complète
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
import json

# Charger le modèle et le seuil
print("Chargement du modèle...")
model = joblib.load('model_final_xgboost.pkl')
threshold = joblib.load('best_threshold.pkl')

# Charger TOUTES les données
X_test = np.load('data/ready/X_test_final.npy')
y_test = np.load('data/ready/y_test_final.npy')

# Charger les données originales + feature engineering
test_original = pd.read_csv('data/cleaned/test_cleaned.csv')
test_featured = pd.read_csv('data/feature_engineered/test_featured.csv')

# Charger les noms des features
with open('data/ready/feature_names.txt', 'r') as f:
    feature_names = [line.strip() for line in f]

# Faire des prédictions
print("Génération des prédictions...")
probabilities = model.predict_proba(X_test)[:, 1]
predictions = (probabilities >= threshold).astype(int)

# Liste de TOUTES les features que vous avez créées
all_features = [
    # Features originales
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 
    'logged_in', 'num_compromised', 'root_shell', 'su_attempted', 
    'num_root', 'num_file_creations', 'num_shells', 'num_access_files',
    'num_outbound_cmds', 'is_host_login', 'is_guest_login', 'count',
    'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate',
    'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate',
    'dst_host_count', 'dst_host_srv_count', 'dst_host_same_srv_rate',
    'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
    'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
    'dst_host_srv_rerror_rate', 'attack_type',
    
    # Vos NOUVELLES features de feature engineering
    'is_critical_service', 'udp_risk_service', 'is_web_service',
    'success_failure_ratio', 'bytes_in_out_ratio', 'total_error_rate',
    'bytes_per_second', 'diff_service_ratio',
    'heavily_targeted_host', 'high_error_host', 'scanning_detected',
    'unusual_service_for_host', 'external_connection', 'failed_login_attempt',
    'combined_risk_score', 'multi_stage_pattern', 'suspicious_tcp_flag',
    'complex_network_attack', 'protocol_risk', 'is_icmp', 'udp_dns_amplification'
]

# Préparer les données pour Splunk avec TOUTES les features
splunk_data = []

for i in range(min(10000, len(predictions))):
    event = {
        # Métadonnées de base
        "timestamp": datetime.now().isoformat(),
        "event_id": f"SEC_{i:06d}",
        "model_version": "xgboost_v1.0",
        "prediction": int(predictions[i]),
        "probability": float(probabilities[i]),
        "risk_score": float(probabilities[i]) * 100,
        "confidence_level": "HIGH" if probabilities[i] > 0.8 else "MEDIUM" if probabilities[i] > 0.6 else "LOW"
    }
    
    # IPs dynamiques
    event.update({
        "src_ip": f"192.168.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
        "dst_ip": f"10.0.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
        "src_port": np.random.randint(1024, 65535),
        "dst_port": np.random.choice([80, 443, 22, 21, 53, 25])
    })
    
    # Ajouter TOUTES les features originales disponibles
    if i < len(test_original):
        for feature in ['protocol_type', 'service', 'flag', 'attack_type']:
            if feature in test_original.columns:
                event[feature] = str(test_original.iloc[i][feature])
        
        # Features numériques originales
        numeric_features = ['src_bytes', 'dst_bytes', 'duration', 'count', 'srv_count',
                           'serror_rate', 'rerror_rate', 'same_srv_rate', 'diff_srv_rate']
        for feature in numeric_features:
            if feature in test_original.columns:
                event[f"orig_{feature}"] = float(test_original.iloc[i][feature])
    
    # Ajouter TOUTES vos nouvelles features de feature engineering
    if i < len(test_featured):
        for feature in [
            'is_critical_service', 'udp_risk_service', 'is_web_service',
            'success_failure_ratio', 'bytes_in_out_ratio', 'total_error_rate',
            'bytes_per_second', 'diff_service_ratio',
            'heavily_targeted_host', 'high_error_host', 'scanning_detected',
            'unusual_service_for_host', 'external_connection', 'failed_login_attempt',
            'combined_risk_score', 'multi_stage_pattern', 'suspicious_tcp_flag',
            'complex_network_attack', 'protocol_risk', 'is_icmp', 'udp_dns_amplification'
        ]:
            if feature in test_featured.columns:
                value = test_featured.iloc[i][feature]
                # Convertir les types appropriés
                if pd.api.types.is_numeric_dtype(test_featured[feature]):
                    event[feature] = float(value)
                else:
                    event[feature] = str(value)
    
    # Labels pour évaluation
    if i < len(y_test):
        event.update({
            "actual_label": int(y_test[i]),
            "is_correct": int(predictions[i] == y_test[i]),
            "prediction_status": "CORRECT" if predictions[i] == y_test[i] else "INCORRECT"
        })
    
    # Catégoriser le niveau de risque
    risk_level = probabilities[i] * 100
    if risk_level > 90:
        event["risk_category"] = "CRITICAL"
    elif risk_level > 70:
        event["risk_category"] = "HIGH"
    elif risk_level > 50:
        event["risk_category"] = "MEDIUM"
    else:
        event["risk_category"] = "LOW"
    
    splunk_data.append(event)

# Sauvegarder en JSON
print(f"Génération de {len(splunk_data)} événements avec TOUTES les features...")

with open('splunk_events_complete.json', 'w') as f:
    for event in splunk_data:
        f.write(json.dumps(event) + '\n')

# Créer un fichier de mapping des features
feature_mapping = {}
for event in splunk_data[:1]:  # Prendre le premier événement comme exemple
    for key in event.keys():
        feature_mapping[key] = type(event[key]).__name__

with open('feature_mapping.json', 'w') as f:
    json.dump(feature_mapping, f, indent=2)

print(f"\n✅ Fichiers générés :")
print(f"1. splunk_events_complete.json - {len(splunk_data)} événements")
print(f"2. feature_mapping.json - Mapping des {len(feature_mapping)} features")
print(f"\n📊 Exemple de features envoyées :")
for i, (key, val) in enumerate(list(splunk_data[0].items())[:15]):
    print(f"   {key:30}: {val}")
print("   ... (et beaucoup d'autres)")