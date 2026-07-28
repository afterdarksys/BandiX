# BandiX Quick Start Guide

Get BandiX up and running in 5 minutes!

## Step 1: Start the Mock API Server

First, let's start the mock threat intelligence API for testing:

```bash
# Navigate to mock API directory
cd mock-api

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the server
python server.py
```

You should see:
```
============================================================
BandiX Threat Intelligence Mock API Server
============================================================

Endpoints:
  POST /v1/analyze  - Analyze threat
  GET  /v1/health   - Health check
  GET  /v1/stats    - System statistics

Running on http://localhost:5000
============================================================
```

Leave this terminal window open!

## Step 2: Build BandiX

Open a new terminal window:

```bash
# Navigate to BandiX directory
cd /Users/ryan/development/experiments-no-claude/BandiX

# Build the app
swift build
```

Or open in Xcode:
```bash
open Package.swift
```

## Step 3: Configure Threat Intelligence

When you first run BandiX:

1. Go to **Settings** (⌘,)
2. Make sure "Enable Threat Intelligence" is **ON**
3. Click "Use Local Mock" button
4. Click "Save"
5. Click "Test Connection" to verify it works

The API endpoint should now be: `http://localhost:5000/v1/analyze`

## Step 4: Run Your First Scan

1. Click the big **"Scan System"** button
2. Wait for the scan to complete (5-15 seconds)
3. You'll see numbered findings appear in the sidebar

Example findings:
```
#1  Port 5000 listening
    Python (PID: 12345)

#2  Active TCP connection
    Chrome → 142.250.80.46:443

#3  Service: com.example.daemon.plist
    Found in /Library/LaunchDaemons
```

## Step 5: Investigate a Finding

Click on any finding to see details, then try the investigation tools:

### Option 1: Investigate Process
- Samples process memory and thread state in real time
- Uses Darwin libproc directly
- Does not invoke a command or request a sudo password

### Option 2: Watch Traffic
- Watches TCP connection state changes for the selected process
- Shows local/remote endpoints and kernel TCP state
- Reads libproc metadata; it does not capture packet payloads

### Option 3: View Process Info
- Detailed native process information
- Open files and connections from libproc
- Resource usage

### Option 4: Kill Process
- Safely terminate suspicious processes
- Requires confirmation
- Use with caution!

## Understanding Threat Intelligence

When you see a finding with threat intel:

```
╔══════════════════════════════════════════════════════╗
║ Threat Intelligence                                  ║
╠══════════════════════════════════════════════════════╣
║ Threat Score: 87.5%                       [CRITICAL] ║
║ Classification: Suspected Backdoor                   ║
║ Similar Threats: [NetCat Backdoor] [Trojan.Remote]  ║
║                                                      ║
║ Recommendation:                                      ║
║ CRITICAL: Immediately investigate this process...   ║
╚══════════════════════════════════════════════════════╝
```

This means:
- **Threat Score**: How dangerous (0-100%)
- **Classification**: Type of threat detected
- **Similar Threats**: Known malware with similar patterns
- **Recommendation**: What you should do

## Testing the Mock API

Try this to see the API in action:

```bash
curl -X POST http://localhost:5000/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "processName": "nc",
    "networkPattern": "port:4444|proto:tcp",
    "behaviors": ["backdoor_indicator"],
    "openPorts": [4444],
    "remoteConnections": [],
    "timestamp": "2024-01-24T12:00:00Z"
  }'
```

Response:
```json
{
  "threatScore": 0.95,
  "classification": "Suspected Backdoor",
  "confidence": "critical",
  "similarThreats": ["Backdoor.Generic", "NetCat Backdoor"],
  "recommendation": "CRITICAL: Immediately investigate..."
}
```

## Common Issues

### Some process details are unavailable
macOS can withhold metadata for protected processes. BandiX does not fall back to command
output, so inaccessible fields remain unavailable. No scanner feature requires `sudo`.

### "API connection failed"
Make sure:
1. Mock API server is running (`python server.py`)
2. Endpoint is set to `http://localhost:5000/v1/analyze`
3. No firewall blocking port 5000

### No findings appear
This is actually good! It means your system is clean. To test:
1. Open a terminal
2. Run `nc -l 9999` to create a listener
3. Scan again - you should see it

## Next Steps

- **Explore Settings**: Customize scanning and API settings
- **Read the Docs**: Check README.md for full documentation
- **Production API**: Deploy your own threat intel API (see mock-api/README.md)
- **Export Reports**: Save findings for later analysis

## Pro Tips

1. **Scan Regularly**: Run weekly scans to catch new threats
2. **Investigate Unknowns**: If you don't recognize a process, investigate it
3. **Baseline Your System**: Learn what's normal for your system
4. **Check Threat Intel**: High threat scores deserve immediate attention
5. **Use Traffic Monitoring**: See exactly what processes are sending/receiving

## Getting Help

Found a bug or have a suggestion?
- Check the README.md
- Review the code comments
- Open an issue on GitHub

---

**Happy hunting! 🔍**

*"If you can't see it, BandiX can."*
