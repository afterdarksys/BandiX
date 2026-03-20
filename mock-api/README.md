# BandiX Mock Threat Intelligence API

This is a mock API server for testing BandiX's threat intelligence features during development.

## Setup

```bash
cd mock-api
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running

```bash
python server.py
```

The server will run on `http://localhost:5000`

## Testing

```bash
# Health check
curl http://localhost:5000/v1/health

# Test analysis
curl -X POST http://localhost:5000/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "processName": "nc",
    "networkPattern": "port:4444|proto:tcp",
    "behaviors": ["backdoor_indicator", "suspicious_naming"],
    "openPorts": [4444],
    "remoteConnections": [],
    "timestamp": "2024-01-24T12:00:00Z"
  }'
```

## Configuring BandiX to Use Mock API

In BandiX, update the API endpoint:
1. The app defaults to `https://api.bandix.security/v1/analyze`
2. Change it to `http://localhost:5000/v1/analyze` for testing
3. You can make this configurable in the UI or via environment variable

## Production Implementation

For a real production API, you would:

1. **Database**: PostgreSQL with threat signatures, malware hashes, behavioral patterns
2. **ML Model**: Train on:
   - Snort signatures
   - Known malware datasets (VirusTotal, MalwareBazaar)
   - Behavioral patterns from BandiX deployments
   - APT group TTPs (MITRE ATT&CK)
3. **Caching**: Redis for fast lookups
4. **API**: FastAPI or Flask with proper auth (API keys, rate limiting)
5. **Scaling**: Kubernetes for horizontal scaling
6. **Privacy**: Hash sensitive data, aggregate learnings without exposing user data
