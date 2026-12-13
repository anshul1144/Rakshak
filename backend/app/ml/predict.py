import os
import pickle
import json

try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False

# Class mapper
CLASSES = {
    0: "Normal",
    1: "DoS Attack",
    2: "Port Scan",
    3: "Brute Force",
    4: "Malware/Botnet"
}

SEVERITIES = {
    "Normal": "Safe",
    "DoS Attack": "Critical",
    "Port Scan": "High",
    "Brute Force": "High",
    "Malware/Botnet": "Critical"
}

VALID_SCHEMAS = ["cic-ids2017-aggregate-v1", "rakshak-network-v2"]

class ThreatPredictor:
    def __init__(self):
        self.model_dir = os.path.dirname(__file__)
        self.rf_model = None
        self.scaler = None
        self.anom_model = None
        self.scaler_anom = None
        self.loaded = False
        if NUMPY_AVAILABLE:
            self.load_models()
        else:
            print("Numpy is not available. Running in Rule-Based Heuristic mode.")

    def load_models(self):
        # Check models/ directory first, fallback to base ml/
        models_sub = os.path.join(self.model_dir, "models")
        rf_path = os.path.join(models_sub, "network_model.pkl") if os.path.exists(os.path.join(models_sub, "network_model.pkl")) else os.path.join(self.model_dir, "model.pkl")
        scaler_path = os.path.join(models_sub, "network_scaler.pkl") if os.path.exists(os.path.join(models_sub, "network_scaler.pkl")) else os.path.join(self.model_dir, "scaler.pkl")
        anom_path = os.path.join(self.model_dir, "anomaly_model.pkl")
        scaler_anom_path = os.path.join(self.model_dir, "scaler_anom.pkl")
        
        try:
            import joblib
            load_fn = joblib.load
        except ImportError:
            load_fn = pickle.load

        try:
            schema_path = os.path.join(models_sub, "network_model_schema.json")
            if not os.path.exists(schema_path):
                schema_path = os.path.join(self.model_dir, "model_schema.json")
                
            schema_ok = False
            if os.path.exists(schema_path):
                with open(schema_path, "r") as f:
                    schema_data = json.load(f)
                    schema_name = schema_data.get("schema", "")
                    schema_ok = schema_name in VALID_SCHEMAS or "rakshak" in schema_name or "cic" in schema_name

            if os.path.exists(rf_path) and os.path.exists(scaler_path):
                self.rf_model = load_fn(rf_path)
                self.scaler = load_fn(scaler_path)
                
                if os.path.exists(anom_path) and os.path.exists(scaler_anom_path):
                    try:
                        self.anom_model = load_fn(anom_path)
                        self.scaler_anom = load_fn(scaler_anom_path)
                    except Exception:
                        pass
                self.loaded = True
                print("[+] Network Threat Engine models (CIC-2017/2018/UNSW) loaded successfully.")
            else:
                print("ML models files not found. Using Rule-Based Fallback Predictor.")
        except Exception as e:
            print(f"Error loading ML models: {e}. Falling back to Rule-Based system.")
            self.loaded = False

    def fallback_predict(self, features):
        # CIC feature order: destination port, duration, packet counts, byte counts,
        # byte/packet rates, mean packet length, and packet length spread.
        port, duration, fwd_packets, back_packets, fwd_bytes, back_bytes, byte_rate, packet_rate, packet_mean, packet_std = features
        
        # Heavy heuristic engine to determine attack vectors
        if packet_rate > 1500 or byte_rate > 100000000:
            return "DoS Attack", 0.90, "Critical"
        elif fwd_packets > 100 or (port == 0 and packet_rate > 400):
            return "Port Scan", 0.82, "High"
        elif packet_rate < 20 and fwd_packets + back_packets > 10:
            return "Brute Force", 0.75, "High"
        elif byte_rate > 5000000 and fwd_bytes > back_bytes * 3:
            return "Malware/Botnet", 0.75, "Critical"
        else:
            return "Normal", 0.95, "Safe"

    def predict(self, features_list):
        """
        Takes a list of features:
        [cpu_usage, ram_usage, active_processes, packets_per_sec, 
         incoming_traffic_mbps, outgoing_traffic_mbps, failed_login_count, 
         unknown_process_count, open_ports, connection_rate]
        Returns: Dict containing prediction details
        """
        if not self.loaded or not NUMPY_AVAILABLE:
            attack_type, confidence, severity = self.fallback_predict(features_list)
            score = self.calculate_risk_score(features_list, attack_type, confidence)
            return {
                "prediction": attack_type,
                "confidence": round(confidence * 100, 1),
                "severity": severity,
                "risk_score": score,
                "method": "Rule-Based Heuristics (Fallback)"
            }
            
        try:
            features = np.array(features_list).reshape(1, -1)
            # Scaled predict
            features_scaled = self.scaler.transform(features)
            probs = self.rf_model.predict_proba(features_scaled)[0]
            max_idx = np.argmax(probs)
            confidence = probs[max_idx]
            pred_class_idx = int(self.rf_model.classes_[max_idx])
            prediction = CLASSES.get(pred_class_idx, "Unknown Anomaly")
            severity = SEVERITIES.get(prediction, "Medium")
            
            # Anomaly check
            is_anomaly = False
            if self.anom_model and self.scaler_anom:
                features_anom = self.scaler_anom.transform(features)
                anom_score = self.anom_model.predict(features_anom)[0]
                if anom_score == -1:  # Anomaly detected
                    is_anomaly = True
            
            # If the model predicts Normal but Isolation Forest detects anomaly, escalate!
            if prediction == "Normal" and is_anomaly:
                prediction = "Unknown Anomaly"
                severity = "Medium"
                confidence = 0.70
            
            risk_score = self.calculate_risk_score(features_list, prediction, confidence)
            
            return {
                "prediction": prediction,
                "confidence": round(float(confidence) * 100, 1),
                "severity": severity,
                "risk_score": risk_score,
                "method": "Random Forest + Isolation Forest"
            }
            
        except Exception as e:
            # Fallback on any error during prediction
            attack_type, confidence, severity = self.fallback_predict(features_list)
            score = self.calculate_risk_score(features_list, attack_type, confidence)
            return {
                "prediction": attack_type,
                "confidence": round(confidence * 100, 1),
                "severity": severity,
                "risk_score": score,
                "method": f"Rule-Based Heuristics (Error: {str(e)[:25]})"
            }

    def calculate_risk_score(self, features_list, attack_type, confidence):
        # CIC feature order: destination port, duration, packet counts, byte counts,
        # byte/packet rates, mean packet length, and packet length spread.
        port, duration, fwd_packets, back_packets, fwd_bytes, back_bytes, byte_rate, packet_rate, packet_mean, packet_std = features_list
        
        # Base score based on classification
        if attack_type == "Normal":
            base = 10
        elif attack_type == "Unknown Anomaly":
            base = 45
        elif attack_type == "Port Scan":
            base = 65
        elif attack_type == "Brute Force":
            base = 75
        elif attack_type == "DoS Attack":
            base = 85
        elif attack_type == "Malware/Botnet":
            base = 90
        else:
            base = 10
            
        rate_contrib = min((packet_rate / 2000.0) * 10.0, 10.0)
        byte_contrib = min((byte_rate / 100000000.0) * 10.0, 10.0)
        total_score = base + rate_contrib + byte_contrib
        
        # Cap at 100 and floor at 0
        return int(min(100, max(0, total_score)))
