# Changelog

All notable changes to CyberBeacon are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-19

### Fixed
- **Restart loop after a busy KEV week.** With 37 KEV additions in seven days (22 on 2026-12-16), the
  alert vector grew to 64 slots (~43 KB contiguous) mid-download and the merge step briefly needed ~87 KB,
  while TLS held most of the heap. The allocation failed and the board rebooted, over and over. The lists
  are now capped at `MAX_ALERTS` and reserved before TLS starts, and the merge evicts in place, so they
  never reallocate.
- **KEV "parse #8: IncompleteInput".** The download was cut partway. The reboot loop re-downloaded the 2 MB
  catalog about every 30 s, and the network then started resetting the board's connections (CISA and NVD
  alike). With the loop gone, the normal retry backoff lets it recover; verified on hardware. The error
  now reads "download cut at #N", with heap and RSSI logged on serial.

### Changed
- The alert list keeps the **24 newest** CVEs (`MAX_ALERTS` 30 -> 24), sorted **newest first**
  (unacknowledged alerts still on top; on the same day KEV comes before NVD, then watchlist hits).
  Unacknowledged alerts saved by 1.0.0 are carried over.

### Added
- **Canadian Centre for Cyber Security alerts (BLUE tier).** Every critical alert (AL) and the advisories
  (AV) that name a watchlist vendor, from the Cyber Centre's public Atom feed, polled every 30 min. They
  are shown for 24 hours only and then removed automatically, even if unacknowledged. Steady blue LED,
  blue alert card with a HOME button and the advisory link, an `ADV` line on the home screen,
  `advisories` in `/status`, serial `test adv`. The first sync is silent, like the other feeds.
- USERTrust RSA and Sectigo R46 roots in the CA bundle (for cyber.gc.ca).

### Notes
- A chip-temperature display was tried and dropped: reading the ESP32's internal temperature sensor
  disturbed Wi-Fi so that every larger HTTPS download was cut about 15 KB in (verified on hardware).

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

[Unreleased]: https://github.com/indocanadian416/CyberBeacon/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/indocanadian416/CyberBeacon/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/indocanadian416/CyberBeacon/releases/tag/v1.0.0
