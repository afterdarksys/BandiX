# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

BandiX — a macOS security auditing app (SwiftUI, Swift Package Manager executable, macOS 13+). It scans the local system for open ports, TCP/WebSocket connections, suspicious processes, hidden LaunchDaemons/LaunchAgents, and questionable configuration, then optionally scores findings against a cloud threat-intelligence API. Proof-of-concept; MIT licensed.

## Commands

```bash
swift build    # requires Xcode 15+ / Swift 5.9+
swift run      # or open in Xcode as a macOS app

# Mock threat-intel API for local testing
cd mock-api
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python server.py    # then point apiEndpoint in ThreatIntelClient at http://localhost:5000/v1/analyze
```

No test target exists. `QUICKSTART.md` has additional getting-started notes.

## Architecture

Flat SwiftUI app — all sources are enumerated explicitly in `Package.swift` (add new files there too):

- `BandiX.swift` (entry point) → `ContentView.swift` (main scanner UI listing findings with severity badges).
- `Models/NativeSystemProbe.swift` — the native evidence boundary; reads process, file-descriptor, and TCP socket state directly through Darwin/libproc.
- `Models/SystemScanner.swift` — the core scanner; consumes native snapshots and discovers LaunchDaemon/LaunchAgent files without spawning CLI tools. Produces `Models/Finding.swift` values.
- `Views/FindingDetailView.swift` — per-finding detail with threat scores; `Views/InvestigationSheet.swift` — native process telemetry, TCP state monitoring, process info, and direct syscall termination; `Views/SettingsView.swift`.
- `ThreatIntel/ThreatIntelligence.swift` — `ThreatIntelClient` sends hashed process/network signatures to a configurable API and receives threat score (0–1), classification, confidence, indicators, and recommendations. Supports offline caching; no PII is sent.
- `mock-api/server.py` — Flask-style mock of that API for development.

No scanner or investigation feature spawns a command-line tool or invokes sudo. This is an auditing tool for systems you are authorized to scan.
