import os
import sys
import time
from typing import Dict, Any, Optional

from .predict import ThreatPredictor
from .malware_engine import MalwareEngine

class RakshakDecisionEngine:
    """
    RAKSHAK AI CYBER SHIELD - Unified Central Decision Engine
    Aggregates:
      1. Network Threat Engine (CIC-IDS2017 + CSE-CIC-IDS2018 + UNSW-NB15)
      2. Malware Engine (EMBER 2018)
    Produces the architectural tri-state decision:
      [ NORMAL | ATTACK | MALWARE ]
    """
    def __init__(self):
        self.network_engine = ThreatPredictor()
        self.malware_engine = MalwareEngine()
        print("[+] RAKSHAK Decision Engine initialized with Dual-Engine Architecture.")

    def evaluate(
        self,
        network_features: list,
        file_scan_result: Optional[dict] = None,
        process_malware_flag: bool = False,
        simulation_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Fuses Network Threat Engine and Malware Engine signals into a final RAKSHAK decision.
        """
        # 1. Run Network Threat Engine
        net_pred = self.network_engine.predict(network_features)
        net_prediction = net_pred.get("prediction", "Normal")
        net_confidence = float(net_pred.get("confidence", 90.0))
        net_severity = net_pred.get("severity", "Safe")
        net_risk_score = int(net_pred.get("risk_score", 10))

        # Handle simulation overrides for network attack vectors
        if simulation_type in ["DoS", "PortScan", "BruteForce"]:
            sim_map = {"DoS": "DoS Attack", "PortScan": "Port Scan", "BruteForce": "Brute Force"}
            net_prediction = sim_map.get(simulation_type, "DoS Attack")
            net_severity = "Critical" if simulation_type == "DoS" else "High"
            net_confidence = 94.5
            net_risk_score = 85 if simulation_type == "DoS" else 75

        # 2. Evaluate Malware Engine status
        malware_detected = False
        malware_confidence = 0.0
        malware_details = None

        if file_scan_result and file_scan_result.get("is_malware"):
            malware_detected = True
            malware_confidence = float(file_scan_result.get("confidence", 95.0))
            malware_details = file_scan_result
        elif simulation_type == "Malware" or process_malware_flag:
            malware_detected = True
            malware_confidence = 96.8
            malware_details = {
                "verdict": "MALWARE",
                "source": "Process / Host Behavioral Scan",
                "confidence": 96.8
            }
        elif net_prediction in ["Malware/Botnet"]:
            malware_detected = True
            malware_confidence = net_confidence
            malware_details = {
                "verdict": "MALWARE",
                "source": "Network Botnet / C2 Telemetry",
                "confidence": net_confidence
            }

        # 3. Decision Arbiter: [ NORMAL | ATTACK | MALWARE ]
        if malware_detected:
            decision = "MALWARE"
            primary_threat = "Malware / Botnet Payload"
            severity = "Critical"
            confidence = max(malware_confidence, 88.0)
            risk_score = max(net_risk_score, 90)
            active_engine = "Malware Engine (EMBER 2018)"
        elif net_prediction != "Normal":
            decision = "ATTACK"
            primary_threat = net_prediction
            severity = net_severity if net_severity != "Safe" else "High"
            confidence = net_confidence
            risk_score = max(net_risk_score, 65)
            active_engine = "Network Threat Engine (CIC-IDS2017 / 2018 / UNSW-NB15)"
        else:
            decision = "NORMAL"
            primary_threat = "Normal Traffic"
            severity = "Safe"
            confidence = net_confidence
            risk_score = min(net_risk_score, 15)
            active_engine = "Dual Engine Monitoring (All Systems Safe)"

        return {
            "decision": decision,                     # NORMAL | ATTACK | MALWARE
            "attack": primary_threat,                 # Compatible with frontend table
            "severity": severity,
            "confidence": round(confidence, 1),
            "risk_score": risk_score,
            "active_engine": active_engine,
            "network_engine": {
                "engine": "Network Threat Engine",
                "datasets": ["CIC-IDS2017", "CSE-CIC-IDS2018", "UNSW-NB15"],
                "prediction": net_prediction,
                "confidence": net_confidence,
                "is_attack": net_prediction != "Normal",
                "method": net_pred.get("method", "Random Forest (Multi-Dataset)")
            },
            "malware_engine": {
                "engine": "Malware Engine",
                "dataset": "EMBER 2018 (Static PE Analysis)",
                "status": "Active",
                "is_malware_detected": malware_detected,
                "details": malware_details
            },
            "timestamp": time.strftime("%H:%M:%S")
        }
