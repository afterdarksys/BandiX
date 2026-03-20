#!/usr/bin/env python3
"""
BandiX Threat Intelligence Mock API Server

This is a mock API server for testing the BandiX threat intelligence features.
In production, this would be replaced with a real ML-backed service using:
- Snort signatures
- Known malware databases
- Behavioral analysis models
- Federated learning from BandiX deployments
"""

from flask import Flask, request, jsonify
from datetime import datetime
import hashlib
import random

app = Flask(__name__)

# Mock threat database (in production, this would be a real DB + ML model)
KNOWN_THREATS = {
    'nc': {'classification': 'Network Tool - Potential Backdoor', 'score': 0.75},
    'netcat': {'classification': 'Network Tool - Potential Backdoor', 'score': 0.80},
    'socat': {'classification': 'Network Relay Tool', 'score': 0.70},
    'backdoor': {'classification': 'Confirmed Backdoor', 'score': 0.95},
    'shell': {'classification': 'Remote Shell Access', 'score': 0.85},
    'reverse': {'classification': 'Reverse Connection Tool', 'score': 0.90},
}

SUSPICIOUS_BEHAVIORS = {
    'hidden_process': 0.6,
    'suspicious_naming': 0.5,
    'backdoor_indicator': 0.9,
    'privileged_port': 0.3,
    'ephemeral_port_binding': 0.4,
    'high_connection_count': 0.5,
}

SUSPICIOUS_PORTS = {
    22: {'name': 'SSH', 'score': 0.3},
    23: {'name': 'Telnet', 'score': 0.7},
    3389: {'name': 'RDP', 'score': 0.5},
    4444: {'name': 'Metasploit Default', 'score': 0.9},
    5555: {'name': 'Android Debug/Malware', 'score': 0.8},
    6666: {'name': 'IRC Bot/Backdoor', 'score': 0.85},
    31337: {'name': 'Elite/Backdoor', 'score': 0.95},
}

@app.route('/v1/analyze', methods=['POST'])
def analyze_threat():
    """
    Analyze a threat based on process hash, network patterns, and behaviors.

    Request format:
    {
        "processHash": "sha256...",
        "processName": "nc",
        "networkPattern": "port:4444|proto:tcp",
        "behaviors": ["hidden_process", "backdoor_indicator"],
        "openPorts": [4444],
        "remoteConnections": ["192.168.1.100:22"],
        "timestamp": "2024-01-24T12:00:00Z",
        "systemInfo": {...}
    }
    """
    data = request.json

    process_name = data.get('processName', '').lower()
    behaviors = data.get('behaviors', [])
    open_ports = data.get('openPorts', [])
    process_hash = data.get('processHash')

    # Calculate threat score
    threat_score = calculate_threat_score(
        process_name=process_name,
        behaviors=behaviors,
        ports=open_ports,
        process_hash=process_hash
    )

    # Determine classification
    classification = classify_threat(process_name, behaviors, open_ports)

    # Determine confidence
    confidence = determine_confidence(threat_score, process_hash, behaviors)

    # Find similar threats
    similar_threats = find_similar_threats(process_name, behaviors)

    # Generate indicators
    indicators = generate_indicators(process_name, behaviors, open_ports)

    # Generate recommendation
    recommendation = generate_recommendation(threat_score, classification)

    response = {
        'threatScore': round(threat_score, 2),
        'classification': classification,
        'confidence': confidence,
        'similarThreats': similar_threats,
        'indicators': indicators,
        'recommendation': recommendation,
        'cached': False
    }

    # Log the analysis
    print(f"[{datetime.now().isoformat()}] Analyzed: {process_name} -> Score: {threat_score:.2f}")

    return jsonify(response)

def calculate_threat_score(process_name, behaviors, ports, process_hash):
    """Calculate a threat score from 0.0 to 1.0"""
    score = 0.0

    # Check process name against known threats
    for threat, data in KNOWN_THREATS.items():
        if threat in process_name:
            score = max(score, data['score'])

    # Add behavior scores
    for behavior in behaviors:
        if behavior in SUSPICIOUS_BEHAVIORS:
            score += SUSPICIOUS_BEHAVIORS[behavior] * 0.3  # Weight behaviors

    # Check ports
    for port in ports:
        if port in SUSPICIOUS_PORTS:
            score += SUSPICIOUS_PORTS[port]['score'] * 0.2

    # If we have a hash, simulate checking against malware DB
    if process_hash:
        # In real implementation, check against known malware hashes
        # For mock, add small random factor
        hash_check = int(hashlib.sha256(process_hash.encode()).hexdigest(), 16) % 100
        if hash_check > 95:
            score += 0.3  # "Found" in malware DB

    # Cap at 1.0
    return min(score, 1.0)

def classify_threat(process_name, behaviors, ports):
    """Classify the type of threat"""
    # Check for specific threat types
    if 'backdoor_indicator' in behaviors or 'backdoor' in process_name:
        return 'Suspected Backdoor'

    if any(p in SUSPICIOUS_PORTS and SUSPICIOUS_PORTS[p]['score'] > 0.8 for p in ports):
        return 'High-Risk Port Activity'

    if 'hidden_process' in behaviors:
        return 'Hidden Process Activity'

    if any(threat in process_name for threat in ['nc', 'netcat', 'socat']):
        return 'Network Tool - Dual Use'

    if any(port in SUSPICIOUS_PORTS for port in ports):
        port_info = SUSPICIOUS_PORTS[ports[0]]
        return f"Suspicious Port - {port_info['name']}"

    return 'Anomalous System Activity'

def determine_confidence(threat_score, process_hash, behaviors):
    """Determine confidence level in the assessment"""
    if process_hash and threat_score > 0.8:
        return 'critical'
    elif threat_score > 0.7 and len(behaviors) >= 2:
        return 'high'
    elif threat_score > 0.5:
        return 'medium'
    else:
        return 'low'

def find_similar_threats(process_name, behaviors):
    """Find similar known threats"""
    similar = []

    if 'backdoor' in process_name or 'backdoor_indicator' in behaviors:
        similar.extend(['Backdoor.Generic', 'Trojan.RemoteAccess'])

    if any(t in process_name for t in ['nc', 'netcat']):
        similar.extend(['NetCat Backdoor', 'Reverse Shell Tool'])

    if 'hidden_process' in behaviors:
        similar.extend(['Rootkit.Hidden', 'Stealth Malware'])

    return similar[:3]  # Return top 3

def generate_indicators(process_name, behaviors, ports):
    """Generate specific threat indicators"""
    indicators = []

    if 'backdoor_indicator' in behaviors:
        indicators.append({
            'type': 'behavioral',
            'description': 'Process name contains backdoor-related keywords',
            'severity': 'high'
        })

    if 'hidden_process' in behaviors:
        indicators.append({
            'type': 'behavioral',
            'description': 'Process is hidden or using obfuscation',
            'severity': 'medium'
        })

    for port in ports:
        if port in SUSPICIOUS_PORTS and SUSPICIOUS_PORTS[port]['score'] > 0.7:
            indicators.append({
                'type': 'network',
                'description': f"Using suspicious port {port} ({SUSPICIOUS_PORTS[port]['name']})",
                'severity': 'high'
            })

    return indicators

def generate_recommendation(threat_score, classification):
    """Generate actionable recommendation"""
    if threat_score > 0.8:
        return "CRITICAL: Immediately investigate this process. Consider terminating and performing a full system scan. This shows strong indicators of malicious activity."
    elif threat_score > 0.6:
        return "HIGH PRIORITY: Monitor this process closely. Review process details and network connections. Consider blocking network access until verified."
    elif threat_score > 0.4:
        return "MEDIUM PRIORITY: This process warrants investigation. Review if this is expected system behavior. Monitor for unusual network activity."
    else:
        return "LOW PRIORITY: This appears to be normal system activity, but remains flagged due to specific characteristics. Routine monitoring recommended."

@app.route('/v1/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'operational',
        'version': '1.0.0',
        'timestamp': datetime.now().isoformat(),
        'threatDbVersion': '2024.01.24',
        'totalSignatures': len(KNOWN_THREATS) * 1000  # Mock number
    })

@app.route('/v1/stats', methods=['GET'])
def stats():
    """Return mock statistics about the threat intelligence system"""
    return jsonify({
        'totalAnalyses': random.randint(100000, 500000),
        'uniqueThreats': random.randint(5000, 15000),
        'lastUpdate': datetime.now().isoformat(),
        'signatureSources': ['Snort', 'Custom ML Model', 'VirusTotal', 'BandiX Community'],
        'modelAccuracy': 0.94,
        'avgResponseTime': '45ms'
    })

if __name__ == '__main__':
    print("=" * 60)
    print("BandiX Threat Intelligence Mock API Server")
    print("=" * 60)
    print("\nEndpoints:")
    print("  POST /v1/analyze  - Analyze threat")
    print("  GET  /v1/health   - Health check")
    print("  GET  /v1/stats    - System statistics")
    print("\nRunning on http://localhost:5000")
    print("=" * 60)
    print()

    app.run(debug=True, host='0.0.0.0', port=5000)
