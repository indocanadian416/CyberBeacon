# CyberBeacon: project guide

CyberBeacon is ESP32 firmware that turns a "Cheap Yellow Display" into a desk-side alert beacon for
**actively exploited vulnerabilities** (CISA KEV) and **new critical CVEs** (NVD, CVSS >= 9.0). It is a
public, MIT-licensed open-source project. Keep everything in this repo free of personal data; per-machine
notes belong in `*.local.md` (git-ignored).

## Hardware

- Board: **ESP32-2432S028R** ("CYD"). ESP32-D0WD-V3, 4 MB flash, no PSRAM, CH340 USB-serial.
- Display: 2.8" 320x240. The reference unit is the **ILI9341** variant (`ILI9341_2_DRIVER`, confirmed on
  hardware). Many "2-USB" units use **ST7789**; use the `*_st7789` envs for those.
- Display SPI (HSPI): MISO 12, MOSI 13, SCLK 14, CS 15, DC 2, RST -1, backlight **GPIO21** (active HIGH).
- Touch XPT2046 on its own SPI (VSPI): CLK 25, MISO 39, MOSI 32, CS 33, IRQ 36.
- RGB LED, **active LOW**: R 4, G 16, B 17 (driven with LEDC PWM).

## Toolchain

- PlatformIO Core 6.2.x, platform `espressif32@6.9.0` = **Arduino-ESP32 2.0.17** (ESP-IDF 4.4).
  Deliberately not core 3.x: TFT_eSPI is more reliable on 2.x.
- Libraries pinned in `platformio.ini`: TFT_eSPI 2.5.43, XPT2046_Touchscreen v1.4 (git tag, not in the
  registry under that name), ArduinoJson 7.4.3, StreamUtils 1.9.2, WiFiManager 2.0.17.
- arduino-cli path: `tools/arduino-cli-build.sh` assembles a temporary sketch from `src/app` + `include` and
  compiles it with esp32:esp32@2.0.17 and the same TFT flags.
- TFT_eSPI is configured **only via build flags** (`USER_SETUP_LOADED`); never edit library files.

## Commands

```bash
pio run -e cyd                          # build (ILI9341); -e cyd_st7789 for ST7789
pio run -e cyd -t upload                # flash over USB (Linux port is usually /dev/ttyUSB0)
pio device monitor                      # serial 115200
pio run -e hello -t upload              # display/touch/LED smoke test
pio run -e cyd_ota -t upload            # flash over Wi-Fi (needs CYBERBEACON_OTA_PASSWORD [+ CYBERBEACON_HOST])
pio run -e cyd_soak -t upload           # stress build: full KEV download every 2 min
python3 tools/serial_log.py /dev/ttyUSB0 30 [--no-reset] [--send "status"]   # scripted serial capture
tools/gen_certs.sh                      # regenerate include/certs.h from /etc/ssl/certs
```

Serial console commands: `status`, `refresh`, `ack`, `test red`, `test orange`, `test adv`, `simfail on|off`,
`tz <POSIX TZ>`, `otapass <pw>|-`, `version`.

## Data sources and parsing

- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (about 2 MB, about 1,800+ entries, newest first, but the code does not rely on the order).
  - Fetched with `HTTPClient` in **HTTP/1.0 mode** (no chunked encoding), wrapped in a `StreamUtils`
    `ReadBufferingStream`.
  - Header fields `catalogVersion`/`count` are read with `findUntil`, then each array element is
    deserialised on its own with an ArduinoJson **filter**, so only about 1 KB is in RAM at a time.
  - The parsed count must equal the header `count`, otherwise the feed is reported as failed.
  - Fields used: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription,
    requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage` (the last one is new in 2026).
  - Conditional GET uses **If-Modified-Since**. CISA's CDN ignores `If-None-Match`/ETag (verified Dec
    2026). A full refetch is forced every 6 h.
- **NVD CVE API 2.0**: `cves/2.0?cvssV3Severity=CRITICAL&noRejected&pubStartDate=..&pubEndDate=..`, a
  rolling 24 h window in UTC.
  - Vendor/product come from the newer `cve.affected[].affectedData[]` block; the CVE description is
    used for watchlist matching when that block is missing.
  - CVSS: v3.1 Primary, then any v3.1, then v3.0.
  - KEV entries get CVSS from one batched `cveIds=` request about 6.5 s after the main call. `cveId`
    is deprecated upstream.
  - Rate limits: 5 requests / 30 s without a key, 50 with one. Polling is 30 min without a key, 10 min
    minimum with one.
- **Canadian Centre for Cyber Security**: Atom feed
  `https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en` (~140 KB, ~50 newest
  entries, no Last-Modified, so it is fetched in full every `ADV_POLL_MINUTES`). Parsed as a stream with
  `findEither`/`readUntil` (entry: link href, title in CDATA, `<updated>` UTC). The ID (`AL26-031`,
  `AV26-1279`) comes from the title. AL = critical, always shown; AV only on a watchlist hit. Only
  entries updated in the last 24 h; `Alert.expires` = updated + 24 h, and `store::expireAdvisories()`
  removes them even if unacknowledged. Chain: Entrust -> Sectigo R46 -> USERTrust RSA (both roots in
  the bundle).
- Text is converted from UTF-8 to ASCII (`sanitizeAscii`), because the TFT fonts can't draw smart quotes.

## Alert model

- **RED** = listed in KEV (added within `KEV_RECENT_DAYS`). **ORANGE** = NVD CVSS v3 >= `NVD_MIN_CVSS`.
  **BLUE** (`TIER_ADVISORY`) = Cyber Centre alert/advisory, 24 h only. Nothing else is shown.
- `NVD_MUTED_SOURCES` (default `cna@vuldb.com`) hides bulk-scored CNAs unless the entry hits the watchlist.
- The list holds `MAX_ALERTS` (24) entries, ordered unacknowledged first, then newest `date` first, then
  RED before ORANGE, then watchlist hits.
- Dedupe: a ring of 160 x 20-byte keys (`K`/`N` + CVE ID, `A` + advisory ID) plus a KEV `dateAdded` high-water mark, stored
  in NVS namespace `beacon`. The first sync per feed is silent (no alert storm). If the history is empty
  but the device is marked seeded, it re-seeds silently. Unacknowledged IDs are persisted (`pend`), so
  reboots never lose an alert. An existing ORANGE entry that is later added to KEV re-alerts as RED.
- Feed failure or staleness (older than 3 intervals) shows **UNAVAILABLE / FAIL / STALE**, never 0 or
  all clear.

## Code layout

```
src/app/main.cpp      tasks (poll on core 0, UI on core 1), touch, LED, serial console, health guards
src/app/feeds.cpp     KEV + NVD streaming HTTPS clients
src/app/store.cpp     alert list, dedupe ring, pending alerts, NVS, ASCII sanitising, watchlist matching
src/app/net.cpp       Wi-Fi, WiFiManager portal (CyberBeacon-Setup), reconnect backoff, mDNS, NTP
src/app/ota.cpp       HTTP Digest-auth firmware upload, rollback verification, /status JSON
src/app/settings.cpp  NVS settings: NVD key, time zone, OTA password, boot counter
src/app/ui.cpp        screens (boot, portal, home, alert, OTA progress)
src/hello/hello.cpp   smoke test
include/config.h      all tunables (watchlist, intervals, TZ default, LED, guards)
include/certs.h       root CA bundle (generated)
include/secrets.example.h   template; include/secrets.h is git-ignored
tools/                version stamp, OTA upload, cert generator, serial logger, arduino-cli build
docs/                 GitHub Pages site with the ESP Web Tools installer (firmware is added by CI)
```

## Known quirks and their fixes

- **Serial permission on Linux**: add the user to `dialout`. If the current session can't re-login, wrap
  commands in `sg dialout -c "..."`.
- **USB passthrough in VMs (UTM/QEMU)**: attach the "QinHeng CH340" device to the VM; `lsusb` should
  show `1a86:7523`. On Ubuntu, `brltty` can grab CH340 adapters.
- **XPT2046_Touchscreen** isn't in the PlatformIO registry as `paulstoffregen/...@^1.4`; it is pinned to
  the GitHub tag.
- **Display**: ILI9341 needs `ILI9341_2_DRIVER` (not `ILI9341_DRIVER`) on CYD. A white screen usually
  means the wrong driver (try ST7789); black means the backlight is off (GPIO21).
- **TLS**: CISA uses DigiCert Global Root G3 (ECC). NVD uses Let's Encrypt's new chain (Root YE ->
  ISRG Root X2 -> ISRG Root X1). The bundle holds ISRG X1/X2 + DigiCert G2/G3. `setInsecure()` is never
  used. Time must be synced before TLS.
- **Memory**: the heap is about 280 KB at boot, with a low of about 95-100 KB during TLS. Never hold two
  TLS sessions at once. `Alert` is ~680 B: feed result vectors are `reserve(MAX_ALERTS)`d *before* the
  TLS connection and filled with `keepBest()` (bounded, never reallocates); the store reserves
  `MAX_ALERTS + 1` at boot and `mergeResults` evicts in place (`makeRoomFor`). In Dec 2026, 37 KEV
  additions in 7 days grew the vectors to 64/128 slots mid-TLS -> failed allocation -> reboot loop.
  Never `push_back` an unbounded number of Alerts. A fragmentation guard reboots if the largest free
  block stays below 24 KB for 3 minutes.
- **Never call `temperatureRead()`** (ESP32 internal temperature sensor). With it sampled once a minute,
  every HTTPS download over ~15 KB was cut (KEV at entry #8, Cyber Centre at #7) and connections were
  refused; with it disabled, 4/4 downloads succeeded (A/B tested on hardware, Dec 2026).
- ArduinoJson `IncompleteInput` while streaming = the connection stalled or was reset (now reported as
  "download cut at #N"). In Dec 2026 the reboot loop re-downloaded KEV every ~30 s and the network
  then reset the board's TLS connections for a while; later cuts were the temperature sensor (above). Turning off
  Wi-Fi modem sleep was tried and made no difference, so the default is kept.
- **NVS is only 20 KB** and is shared with Wi-Fi. A 4.8 KB blob plus a leftover namespace caused
  `NOT_ENOUGH_SPACE`. Keep blobs small; NVS needs room for a second copy while rewriting.
- **Cross-core timestamps**: compare `millis()` values written by the other task with a fresh read and
  a signed difference. Unsigned wrap once caused false watchdog reboots.
- **WebServer raw POSTs (Arduino-ESP32 2.x)**: the upload callback is also invoked for non-multipart
  bodies, where `server.upload()` is a null reference. This gave an unauthenticated remote crash until
  the callback checked `Content-Type`.
- **OTA through NAT**: espota/ArduinoOTA needs the device to connect back to the host, which fails
  behind VM NAT. Hence HTTP upload with Digest auth (`tools/ota_upload.sh`).
- **Rollback**: the bootloader has `CONFIG_APP_ROLLBACK_ENABLE`. `verifyRollbackLater()` returns true,
  and `ota::markHealthy()` runs after the first successful feed poll. Tested: a crash-on-boot image rolls
  back automatically.

## Next ideas

- Telegram (or ntfy/Signal) push of new RED/ORANGE alerts.
- Optional relay (home server or Cloudflare Worker) that pre-filters KEV/NVD into a small JSON for weaker
  boards.
- EPSS score badge (FIRST API) and CISA Vulnrichment/SSVC `exploitation` signal.
- Night-time backlight dimming / quiet hours; LDR (GPIO34) auto-brightness.
- Web UI for watchlist editing (stored in NVS) instead of rebuilding.
- Support ESP32-S3 boards (e.g. JC3248W535) with LovyanGFX.

## Rules for changes

- Never commit `include/secrets.h`, `*.local.md`, logs, or anything with real SSIDs, IPs or keys.
  Run `gitleaks git` and `gitleaks dir .` before pushing.
- Never display "0" or "all clear" when a feed failed. Keep the count check on KEV.
- Test on hardware: build -> flash -> read serial. Use `test red`/`simfail on` to exercise the UI paths.
