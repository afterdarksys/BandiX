# BandiX - Security Auditing Tool for macOS

**"See what's running through BandiX's Eyes"**

BandiX is a powerful macOS security auditing tool that helps you discover hidden software, suspicious services, questionable configurations, and potential backdoors on your system.

## Features

### 🔍 System Scanning
- **Open Ports**: Detect all listening ports and identify unusual bindings
- **TCP Connections**: Monitor active network connections
- **WebSockets**: Identify WebSocket connections
- **Suspicious Processes**: Flag processes with suspicious characteristics
- **Hidden Services**: Discover LaunchDaemons and LaunchAgents
- **Configuration Issues**: Identify questionable system settings

### 🛡️ Threat Intelligence
- Cloud-based threat analysis powered by ML models
- Process binary hashing and signature generation
- Behavioral pattern analysis
- Network pattern fingerprinting
- Offline caching for privacy and performance
- Real-time threat scoring (0-100%)
- Classification and confidence ratings
- Similar threat identification
- Actionable recommendations

### 🔬 Investigation Tools
Interactive investigation features for each finding:

1. **Investigate Process** - Trace system calls using dtrace
2. **Watch Traffic** - Monitor network activity with dual-mode filtering:
   - Visual filter builder (user-friendly)
   - BPF/tcpdump syntax (power users)
3. **View Process Info** - Detailed process information
4. **Kill Process** - Safely terminate suspicious processes

## Architecture

```
BandiX/
├── BandiX.swift                 # App entry point
├── ContentView.swift             # Main UI
├── Models/
│   ├── Finding.swift            # Data model for security findings
│   └── SystemScanner.swift      # Core scanning engine
├── Views/
│   ├── FindingDetailView.swift  # Detailed finding view
│   └── InvestigationSheet.swift # Investigation tools UI
├── ThreatIntel/
│   └── ThreatIntelligence.swift # Cloud threat intelligence
└── mock-api/
    └── server.py                # Mock API for testing
```

## Threat Intelligence

BandiX uses a cloud-based threat intelligence system that:

### What Gets Sent to the API
- **Process Hash**: SHA256 hash of the binary (optional)
- **Process Name**: Name of the process
- **Network Pattern**: Signature of network behavior
- **Behaviors**: Array of behavioral indicators
- **Port Information**: Open ports and connections
- **System Info**: OS version, architecture (for compatibility)

### Privacy
- All data can be hashed before transmission
- Offline mode available with local caching
- No personally identifiable information sent
- API endpoint is configurable

### API Response
```json
{
  "threatScore": 0.87,
  "classification": "Suspected Backdoor",
  "confidence": "high",
  "similarThreats": ["APT29_variant", "NetCat_backdoor"],
  "indicators": [
    {
      "type": "behavioral",
      "description": "Process uses backdoor-related keywords",
      "severity": "high"
    }
  ],
  "recommendation": "CRITICAL: Immediately investigate..."
}
```

## Building & Running

### Prerequisites
- macOS 13.0 or later
- Xcode 15.0 or later
- Swift 5.9+

### Build
```bash
swift build
```

### Run
```bash
swift run
```

Or open in Xcode and build as a macOS app.

### Testing with Mock API

1. Start the mock API server:
```bash
cd mock-api
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python server.py
```

2. Configure BandiX to use local API:
   - Update `apiEndpoint` in `ThreatIntelClient` to `http://localhost:5000/v1/analyze`

## Permissions Required

BandiX requires certain permissions to function:

- **Network monitoring**: For packet capture (requires root via sudo)
- **Process inspection**: For listing processes and connections
- **File system access**: For reading LaunchDaemons/LaunchAgents

Some features like `dtruss` and `tcpdump` require `sudo` privileges.

## Production Deployment

For production threat intelligence:

1. **Database**: PostgreSQL with:
   - Snort signatures
   - Known malware hashes
   - Behavioral patterns
   - APT group TTPs (MITRE ATT&CK)

2. **ML Model**: Train on:
   - Historical malware samples
   - BandiX deployment data (federated learning)
   - Known-good software signatures
   - Network behavior patterns

3. **API Service**:
   - FastAPI or Flask backend
   - Redis caching layer
   - Authentication and rate limiting
   - Kubernetes for scaling

4. **Privacy**:
   - Aggregate learning without exposing user data
   - On-device processing for sensitive operations
   - Configurable data sharing policies

## UI Screenshots

### Main Scanner View
- Clean numbered list of findings
- Summary statistics
- Severity badges
- One-click scanning

### Finding Details
- Comprehensive information
- Threat intelligence scores
- Visual threat indicators
- Investigation action buttons

### Investigation Tools
- Real-time process tracing
- Network traffic monitoring
- Dual-mode filtering (visual + BPF)
- Process termination controls

## Future Enhancements

- [ ] Scheduled scanning
- [ ] Export reports (PDF, JSON)
- [ ] Custom detection rules
- [ ] Integration with SIEM systems
- [ ] Browser extension detection
- [ ] Kernel extension monitoring
- [ ] File integrity monitoring
- [ ] Historical trending
- [ ] Multi-system dashboard

## Contributing

This is a proof-of-concept security tool. Contributions welcome!

## License

MIT License - See LICENSE file for details

## Disclaimer

BandiX is a security auditing tool designed for authorized use on systems you own or have permission to audit. Always ensure you have proper authorization before scanning systems.

The threat intelligence features are for informational purposes. Always verify findings through additional security tools and manual inspection.

## Author

Built with Claude Code - Your AI pair programmer

---

**"If you can't see it, BandiX can."**
