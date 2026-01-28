# splunk_api.py
import requests
import json
import time
from datetime import datetime

class SplunkAIIntegration:
    def __init__(self, host="localhost", port=8088, token=""):
        self.host = host
        self.port = port
        self.token = token
        self.url = f"http://{host}:{port}/services/collector"
        self.headers = {
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/json"
        }
    
    def send_event(self, event_data, index="ai_security", source="ai_model"):
        """Envoie un événement à Splunk"""
        payload = {
            "time": datetime.now().timestamp(),
            "host": "ai-security-monitor",
            "source": source,
            "index": index,
            "event": event_data
        }
        
        try:
            response = requests.post(
                self.url,
                headers=self.headers,
                data=json.dumps(payload),
                verify=False  # Désactiver pour dev, activer SSL pour prod
            )
            
            if response.status_code == 200:
                print(f"✓ Événement envoyé: {event_data.get('prediction', 'N/A')}")
                return True
            else:
                print(f"✗ Erreur {response.status_code}: {response.text}")
                return False
                
        except Exception as e:
            print(f"✗ Erreur de connexion: {e}")
            return False
    
    def send_batch_events(self, events_file="splunk_events.json"):
        """Envoie un lot d'événements"""
        with open(events_file, 'r') as f:
            events = [json.loads(line) for line in f]
        
        success_count = 0
        for i, event in enumerate(events):
            if self.send_event(event):
                success_count += 1
            
            # Pause pour éviter surcharge
            if i % 100 == 0:
                time.sleep(0.1)
        
        print(f"\n✅ {success_count}/{len(events)} événements envoyés avec succès")
        return success_count
    
    def test_connection(self):
        """Teste la connexion à Splunk"""
        test_event = {
            "message": "Test de connexion AI Security Model",
            "timestamp": datetime.now().isoformat(),
            "status": "connection_test"
        }
        
        return self.send_event(test_event, index="main")

# Utilisation
if __name__ == "__main__":
    # Configuration - REMPLACEZ AVEC VOTRE TOKEN
    SPLUNK_TOKEN = "a19b53f7-aa50-405c-80b8-db331a22f362"
    SPLUNK_HOST = "localhost"
    SPLUNK_PORT = 8088
    
    # Initialiser
    splunk = SplunkAIIntegration(
        host=SPLUNK_HOST,
        port=SPLUNK_PORT,
        token=SPLUNK_TOKEN
    )
    
    # Tester la connexion
    print("Test de connexion à Splunk...")
    if splunk.test_connection():
        print("✅ Connexion réussie!")
        
        # Envoyer les données
        print("\nEnvoi des événements de sécurité...")
        splunk.send_batch_events()
    else:
        print("❌ Échec de connexion. Vérifiez:")
        print("  1. Splunk est-il démarré?")
        print("  2. Le token HEC est-il activé?")
        print("  3. Le port 8088 est-il accessible?")