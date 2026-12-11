# Changelog

All notable changes to CyberBeacon are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-11

First public release.

### Added
- Alerts for **CISA KEV** additions (RED) and **NVD** CVEs with CVSS v3 >= 9.0 (ORANGE) on the ESP32-2432S028R
  "Cheap Yellow Display", with ILI9341 and ST7789 panel builds.
- Streaming HTTPS parser for the ~2 MB KEV catalog (one entry in RAM at a time, validated against the catalog
  count), conditional GET with `If-Modified-Since`.
- NVD rolling 24 h window, vendor/product from the `affected` block, batched CVSS lookup for KEV entries,
  muted bulk CNAs unless watchlisted.
- Badges: KEV EXPLOITED, CVSS, RANSOMWARE, TRIAGE (CISA forensic triage), WATCH; CISA due date highlighting.
- Configurable vendor watchlist (enterprise edge plus ICS/OT vendors), intervals, time zone and LED behaviour
  in `include/config.h`.
- Touch UI (tap to acknowledge/cycle, HOME button to jump back, long-press to refresh), RGB LED states, and a home screen with feed health.
- WiFiManager captive portal `CyberBeacon-Setup` (one-time on-screen password) for Wi-Fi, NVD API key, time
  zone and OTA password.
- OTA firmware updates over HTTP with Digest auth, image validation and **automatic rollback**; `/status`
  health JSON.
- Reliability: task and software watchdogs, Wi-Fi reconnect backoff, heap-fragmentation and Wi-Fi-outage
  guards, persisted dedupe state and unacknowledged alerts (no re-alerting or lost alerts across reboots),
  silent first sync.
- Serial console for testing (`test red`, `simfail on`, ...), a smoke-test firmware, and a soak-test build.
- PlatformIO and arduino-cli builds, CI, tagged releases with checksums and build provenance, and a browser
  installer (ESP Web Tools) on GitHub Pages.

[Unreleased]: https://github.com/indocanadian416/CyberBeacon/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/indocanadian416/CyberBeacon/releases/tag/v1.0.0
