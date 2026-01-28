# splunk_integration.py
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
import json

# Charger le modèle et le seuil
print("Chargement du modèle...")
model = joblib.load('model_final_xgboost.pkl')
threshold = joblib.load('best_threshold.pkl')

# Charger les données encodées
X_test = np.load('data/ready/X_test_final.npy')
y_test = np.load('data/ready/y_test_final.npy')

# Charger les noms des features
with open('data/ready/feature_names.txt', 'r') as f:
    feature_names = [line.strip() for line in f]

# Charger les données originales pour avoir les informations non-encodées
test_df = pd.read_csv('data/cleaned/test_cleaned.csv')
feature_df = pd.read_csv('data/feature_engineered/test_featured.csv')

# Faire des prédictions
print("Génération des prédictions...")
probabilities = model.predict_proba(X_test)[:, 1]
predictions = (probabilities >= threshold).astype(int)

# Préparer les données pour Splunk
splunk_data = []

for i in range(min(10000, len(predictions))):  # Limiter pour démo
    # Créer un événement Splunk
    event = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
        "src_ip": f"192.168.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}",
        "dst_ip": f"10.0.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}",
        "protocol": test_df.iloc[i]['protocol_type'] if i < len(test_df) else "tcp",
        "service": test_df.iloc[i]['service'] if i < len(test_df) else "http",
        "prediction": int(predictions[i]),
        "probability": float(probabilities[i]),
        "actual_label": int(y_test[i]) if i < len(y_test) else 0,
        "is_correct": int(predictions[i] == y_test[i]) if i < len(y_test) else 1,
        "attack_type": test_df.iloc[i]['attack_type'] if i < len(test_df) else "normal",
        "src_bytes": int(test_df.iloc[i]['src_bytes']) if i < len(test_df) else 0,
        "dst_bytes": int(test_df.iloc[i]['dst_bytes']) if i < len(test_df) else 0,
        "duration": int(test_df.iloc[i]['duration']) if i < len(test_df) else 0,
        "flag": test_df.iloc[i]['flag'] if i < len(test_df) else "SF",
        "risk_score": float(probabilities[i]) * 100
    }
    
    # Ajouter quelques features importantes
    if i < len(feature_df):
        event.update({
            "is_critical_service": int(feature_df.iloc[i]['is_critical_service']),
            "scanning_detected": int(feature_df.iloc[i]['scanning_detected']),
            "total_error_rate": float(feature_df.iloc[i]['total_error_rate']),
            "failed_login_attempt": int(feature_df.iloc[i]['failed_login_attempt'])
        })
    
    splunk_data.append(event)

# Sauvegarder en différents formats
print(f"Génération de {len(splunk_data)} événements...")

# 1. Format JSON pour Splunk HTTP Event Collector (HEC)
with open('splunk_events.json', 'w') as f:
    for event in splunk_data:
        json_line = json.dumps(event)
        f.write(json_line + '\n')

# 2. Format CSV pour import manuel
df_splunk = pd.DataFrame(splunk_data)
df_splunk.to_csv('splunk_events.csv', index=False)

# 3. Format pour recherche Splunk
with open('splunk_search_commands.txt', 'w') as f:
    f.write("# Commandes Splunk pour analyser les données\n")
    f.write("source=\"ai_security_events\"\n")
    f.write("| stats count by prediction\n")
    f.write("| timechart span=1h count by prediction\n")
    f.write("| table timestamp src_ip dst_ip protocol prediction probability\n")

print("\nFichiers générés :")
print("1. splunk_events.json - Pour HEC (HTTP Event Collector)")
print("2. splunk_events.csv - Pour import CSV")
print("3. splunk_search_commands.txt - Commandes de recherche Splunk")
print(f"\nStatistiques des prédictions :")
print(f"  Attaques détectées : {sum(predictions[:len(splunk_data)])}")
print(f"  Faux positifs : {len(splunk_data) - sum(predictions[:len(splunk_data)])}")
print(f"  Précision estimée : {sum(predictions[:len(splunk_data)] == y_test[:len(splunk_data)])/len(splunk_data):.2%}")