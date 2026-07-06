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
- `Models/SystemScanner.swift` — the core scanning engine; shells out to macOS tools (lsof-style port/connection enumeration, LaunchDaemon/LaunchAgent discovery, process inspection). Produces `Models/Finding.swift` values.
- `Views/FindingDetailView.swift` — per-finding detail with threat scores; `Views/InvestigationSheet.swift` — interactive investigation tools (dtrace process tracing, traffic watching with visual or BPF/tcpdump filters, process info, kill); `Views/SettingsView.swift`.
- `ThreatIntel/ThreatIntelligence.swift` — `ThreatIntelClient` sends hashed process/network signatures to a configurable API and receives threat score (0–1), classification, confidence, indicators, and recommendations. Supports offline caching; no PII is sent.
- `mock-api/server.py` — Flask-style mock of that API for development.

Some features (dtruss, tcpdump packet capture) require sudo. This is an auditing tool for systems you are authorized to scan.
