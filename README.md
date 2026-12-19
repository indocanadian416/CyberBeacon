<div align="center">

# 🚨 CyberBeacon

**A desk-side physical alert beacon for actively exploited zero-days and critical CVEs.**

CyberBeacon turns a ~US$15 ESP32 "Cheap Yellow Display" into a glanceable panel that lights up the moment CISA
adds a vulnerability to the Known Exploited Vulnerabilities catalog, or NVD publishes a new CVSS 9+ CVE.

[![Build](https://github.com/indocanadian416/CyberBeacon/actions/workflows/build.yml/badge.svg)](https://github.com/indocanadian416/CyberBeacon/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/indocanadian416/CyberBeacon)](https://github.com/indocanadian416/CyberBeacon/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-ESP32-blue)

[**⚡ Install from your browser**](https://indocanadian416.github.io/CyberBeacon/) ·
[Releases](https://github.com/indocanadian416/CyberBeacon/releases) ·
[Quick start](#-quick-start) ·
[Troubleshooting](#-troubleshooting)

</div>

---

## 📸 Photos

> Photos and GIFs live in [`docs/images/`](docs/images/). Contributions welcome!

| Home screen | RED alert (KEV) | ORANGE alert (NVD) |
|:---:|:---:|:---:|
| ![home](docs/images/home.svg) | ![red](docs/images/alert-red.svg) | ![orange](docs/images/alert-orange.svg) |

## ✨ Features

- **Three signal tiers, nothing else:**
  - 🔴 **RED**: added to the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
    i.e. confirmed exploited in the wild.
  - 🟠 **ORANGE**: a new CVE in the [NVD](https://nvd.nist.gov/) with CVSS v3 >= 9.0, from a rolling 24 h
    window.
  - 🔵 **BLUE**: a critical Canadian Cyber Centre alert or a watchlist advisory, for 24 hours (see below).
- **Physical alerting.** The RGB LED flashes red and a banner flashes until you tap to acknowledge. ORANGE
  gets a steady amber LED, BLUE a steady blue one.
- **Rich alert card.** It shows:
  - CVE ID, vendor/product and description.
  - CVSS score (looked up from NVD even for KEV entries).
  - Badges: `KEV EXPLOITED`, `RANSOMWARE` (known ransomware use), `TRIAGE` (CISA forensic triage
    required), `WATCH` (your vendor watchlist).
  - CISA due date (red when 3 days or less away) and required action.
- **Vendor watchlist.** Flags and prioritises the vendors you care about (Microsoft, Fortinet, Ivanti,
  Cisco, Palo Alto, Citrix, VMware, ICS/OT vendors, ...).
- **Noise control.** Bulk-scored CNA entries (e.g. VulDB's 9.8s for end-of-life consumer routers) only
  show when they hit your watchlist.
- **Honest status.** A feed that fails to load shows **UNAVAILABLE** plus a blue LED blink. It is
  **never** shown as "0" or "all clear".
- **Zero code editing.** First-boot Wi-Fi setup is a captive portal on your phone (`CyberBeacon-Setup`).
- **Tiny footprint.** The ~2 MB KEV catalog is *streamed* and parsed one entry at a time; it never has to
  fit in RAM. The alert list keeps the **24 newest** CVEs, **newest first**, in memory reserved at boot, so
  a busy KEV week can't exhaust the heap.
- **Canadian Cyber Centre advisories (BLUE).** Every critical alert (`AL26-xxx`) from the
  [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/alerts-advisories), plus advisories
  (`AV26-xxx`) that name a watchlist vendor. Shown for **24 hours only**, then removed automatically, even if
  not acknowledged. Steady blue LED; the card has the link to the full advisory.
- **Secure by default:**
  - HTTPS with real root CA validation (no `setInsecure()`).
  - No secrets in the repo.
  - Digest-auth OTA updates, off until you set a password.
- **Built to run for months:**
  - Task + software watchdogs and Wi-Fi reconnect with backoff.
  - Heap fragmentation guard.
  - OTA **automatic rollback** if a new firmware crashes.
  - Unacknowledged alerts survive reboots.
- **Remembers what it has seen.** Dedupe state lives in flash (NVS), so reboots never re-alert. The first
  sync is silent, so there's no alert storm.

## 🧰 What you need

| | |
|---|---|
| **Board** | **ESP32-2432S028R** "Cheap Yellow Display" (2.8" 320x240 TFT, XPT2046 touch, CH340 USB, RGB LED). Both the ILI9341 version and the ST7789 "2-USB" version are supported. |
| **Cable** | A USB *data* cable (micro-USB, or USB-C on 2-USB boards). Many cables are charge-only! |
| **Network** | **2.4 GHz** Wi-Fi with internet access (the ESP32 does not support 5 GHz). |
| **Computer** | Only for the first flash: Chrome/Edge (browser installer), or Linux/macOS/Windows with PlatformIO or arduino-cli. |

No soldering or wiring.

## 🚀 Quick start

Pick **one** of the three paths.

### A) Browser install (easiest, nothing to install)

1. Open **https://indocanadian416.github.io/CyberBeacon/** in Chrome or Edge on a desktop.
2. Plug in the CYD, click **Install** for your panel type, choose the serial port, and wait about a minute.
3. Continue with [First boot](#-first-boot-wi-fi-setup).

Prefer the command line? Download `cyberbeacon-<version>-cyd-ili9341-full.bin` (or `-st7789-`) from the
[latest release](https://github.com/indocanadian416/CyberBeacon/releases/latest) and flash it at offset 0:

```bash
pip install esptool
esptool.py --chip esp32 --baud 921600 write_flash 0x0 cyberbeacon-v1.1.0-cyd-ili9341-full.bin
```

### B) PlatformIO (recommended for development)

```bash
# one-time: PlatformIO Core (user install, no sudo)
curl -fsSL -o get-platformio.py https://raw.githubusercontent.com/platformio/platformio-core-installer/master/get-platformio.py
python3 get-platformio.py && export PATH="$HOME/.platformio/penv/bin:$PATH"

git clone https://github.com/indocanadian416/CyberBeacon.git && cd CyberBeacon
pio run -e hello -t upload       # optional smoke test: colour bars, LED cycle, touch coordinates
pio run -e cyd -t upload         # ILI9341 panel (most boards); use -e cyd_st7789 for ST7789
pio device monitor               # serial log, 115200 baud
```

### C) arduino-cli

```bash
arduino-cli config add board_manager.additional_urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
arduino-cli core update-index && arduino-cli core install esp32:esp32@2.0.17
arduino-cli lib install "TFT_eSPI@2.5.43" "ArduinoJson@7.4.3" "StreamUtils@1.9.2" "WiFiManager@2.0.17" "XPT2046_Touchscreen@1.4"

git clone https://github.com/indocanadian416/CyberBeacon.git && cd CyberBeacon
tools/arduino-cli-build.sh ili9341 /dev/ttyUSB0     # or: st7789 <port>; omit the port to only compile
```

The script assembles a temporary sketch from `src/app` + `include` and passes the TFT configuration as build
flags, so you never edit library files. (Using the Arduino IDE instead? Copy the files from `src/app` and
`include` into a sketch folder and copy the `-D` flags from `platformio.ini` into the TFT_eSPI `User_Setup.h`.)

## 📶 First boot: Wi-Fi setup

1. The screen shows **Wi-Fi setup** with the network **`CyberBeacon-Setup`** and a one-time password.
2. Join that network from your phone. The setup page opens automatically (or browse to `http://192.168.4.1`).
3. Tap **Configure WiFi**, choose your 2.4 GHz network, enter its password, and optionally fill in:
   - **NVD API key**: faster polling, see [Data sources](#-data-sources).
   - **Time zone**: a POSIX TZ string, e.g. `EST5EDT,M3.2.0,M11.1.0`, `CET-1CEST,M3.5.0,M10.5.0/3`
     or `UTC0`.
   - **Network update password**: enables [OTA updates](#-network-updates-ota).
4. Save. The beacon connects, syncs the time and does its first (silent) sync of both feeds.

**To change Wi-Fi later:** hold your finger on the screen while plugging the board in, until "Opening Wi-Fi
setup..." appears. The portal also opens by itself if the saved network can't be reached. It closes after 5
minutes and the board retries.

## 🖐️ Using it

| Screen | What you see |
|---|---|
| **Home** | Clock, Wi-Fi signal, tiles with *KEV added in 24 h* and *critical CVEs in 24 h*, and each feed's status (KEV, NVD, ADV = Cyber Centre) with the time of its last success. |
| **Alert** | Header coloured by tier (red KEV, amber NVD, blue Cyber Centre), **HOME** button, badges, vendor / product, description, date added, CISA due date and required action. |

| Action | Result |
|---|---|
| **Tap** | Acknowledge new alerts (LED and banner stop), then cycle through the 24 most recent alerts (newest first), then back to home |
| **Tap HOME** (top-right of an alert) | Jump straight back to the home screen (also acknowledges new alerts) |
| **Long-press (~1 s)** | Refresh all feeds now |
| **Hold during power-on** | Open the Wi-Fi / settings portal |

| LED | Meaning |
|---|---|
| Flashing red | Unacknowledged **RED** (actively exploited) alert |
| Steady amber | Unacknowledged **ORANGE** (critical CVE) alert |
| Steady blue | Unacknowledged **Cyber Centre** alert or watchlist advisory |
| Short blue blink every 3 s | A feed or Wi-Fi is failing. Look at the screen. |
| Off | All feeds healthy, nothing new |

## ⚙️ Configuration (`include/config.h`)

Everything tunable lives in one commented file. Rebuild and flash after changes.

| Setting | Default | Notes |
|---|---|---|
| `WATCHLIST` | Microsoft, Fortinet, Ivanti, Cisco, Palo Alto, Citrix, VMware, Broadcom, CrowdStrike, Apple, Chrome/Chromium, Linux Kernel, Siemens, Schneider, Rockwell, ABB, Honeywell, Emerson, AVEVA, Mitsubishi Electric, Hitachi Energy, GE Vernova, Moxa | Case-insensitive substring match on vendor / product / name. Hits get a `WATCH` badge, sort first and bypass muting. |
| `KEV_POLL_MINUTES` | 15 | Uses `If-Modified-Since`, so an unchanged catalog costs a ~200-byte `304` reply |
| `NVD_POLL_MINUTES` | 30 | Raised to at least 30 without an NVD API key (10 with one) |
| `NVD_MIN_CVSS` | 9.0 | ORANGE threshold |
| `NVD_MUTED_SOURCES` | `cna@vuldb.com` | CNAs shown only when they hit the watchlist; `{}` shows everything |
| `KEV_RECENT_DAYS` | 7 | How long KEV additions stay in the alert list |
| `MAX_ALERTS` | 24 | Alerts kept in the carousel: the newest ones, newest first (unacknowledged always on top). About 680 bytes of RAM each. |
| `ADV_ENABLED`, `ADV_POLL_MINUTES` | on, 30 | Canadian Cyber Centre alerts and watchlist advisories, shown for 24 h |
| `TZ_INFO` | `UTC0` | Default time zone (each device can override it in the portal or with the serial `tz` command) |
| `LED_ENABLED`, `LED_BRIGHTNESS`, `LED_FLASH_MS`, `LED_FEED_PROBLEM_BLINK` | on, 255, 400 ms, on | LED behaviour |
| `DEVICE_HOSTNAME`, `PORTAL_SSID` | `cyberbeacon`, `CyberBeacon-Setup` | Network identity |

Secrets never go in `config.h`. Optionally, copy `include/secrets.example.h` to `include/secrets.h`
(git-ignored) to pre-set Wi-Fi, the NVD key or the OTA password at build time.

## 📡 Data sources

| Source | What | Notes |
|---|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | RED alerts | Public JSON feed, no key. Streamed and validated against the catalog's own `count`. |
| [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/alerts-advisories) | BLUE alerts (24 h) | Public Atom feed (~140 KB), no key. Critical alerts (AL) always; advisories (AV) only for watchlist vendors. Polled every 30 min. |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | ORANGE alerts, CVSS for KEV entries | No key needed. Public rate limit is 5 requests / 30 s (50 with a free [API key](https://nvd.nist.gov/developers/request-an-api-key)). CyberBeacon polls every 30 min and spaces its requests by more than 6 s. |

*This product uses data from the NVD API but is not endorsed or certified by the NVD.* KEV data is
courtesy of the U.S. Cybersecurity and Infrastructure Security Agency (CISA). Advisory data is courtesy
of the Canadian Centre for Cyber Security; this project is not affiliated with or endorsed by it. Thank you to both teams for
publishing these feeds openly.

KEV publishes a date, not a time, so the "KEV added 24 h" tile counts entries dated today or yesterday
(local time).

## 🔄 Network updates (OTA)

OTA is **off until you set a password**, either in the setup portal or over USB serial with
`otapass <at-least-8-chars>`. Then, from your computer:

```bash
export CYBERBEACON_OTA_PASSWORD='your-password'
export CYBERBEACON_HOST=192.168.1.50          # or leave unset to use cyberbeacon.local
pio run -e cyd_ota -t upload                  # or: tools/ota_upload.sh path/to/firmware.bin
```

- **Upload:** HTTP Digest authentication (Basic auth is refused), so the password never crosses the network
  in clear text. Images are validated before they are activated.
- **Rollback:** a new image boots in *pending-verify* mode and is only marked good after its first
  successful feed poll. If it crashes before then, the bootloader **rolls back** to the previous firmware
  automatically.
- **Status:** `curl --digest -u admin:<password> http://<ip>/status` returns health JSON (version, uptime,
  heap, feed status including advisories), handy for Uptime Kuma or Home Assistant.
- **Through NAT:** this works across NAT (e.g. from a VM), unlike espota/ArduinoOTA.

Use the `cyberbeacon-<version>-cyd-*-app.bin` file from a release for OTA. The `-full.bin` is for USB
flashing at offset 0.

## 🧯 Troubleshooting

<details><summary><b>Blank or white screen</b></summary>

- **White** = backlight on, but the panel isn't initialising. Your board probably has an **ST7789** panel
  (common on "2-USB" CYDs). Flash `-e hello_st7789`; if the colour bars appear, use `-e cyd_st7789` (or the
  ST7789 browser install).
- **Black** = backlight off. The backlight is GPIO21; the hello test drives it high. Check the USB cable
  and power.
</details>

<details><summary><b>Inverted or wrong colours</b></summary>

In `platformio.ini`, for your panel's flags: swap `TFT_INVERSION_OFF` <-> `TFT_INVERSION_ON` (inverted colours),
or `TFT_RGB_ORDER=TFT_RGB` <-> `TFT_BGR` (red and blue swapped). The hello test shows bars in the order
red, orange, yellow, green, cyan, blue, magenta, white.
</details>

<details><summary><b>Serial port not found / permission denied</b></summary>

- Check that the cable carries data: swap cables, as many are charge-only.
- **Linux:** `ls -l /dev/ttyUSB*`.
  - If it says *Permission denied*: `sudo usermod -aG dialout $USER`, then log out and back in.
  - If the port appears and disappears: `sudo apt remove brltty` (it grabs CH340 adapters on Ubuntu).
- **macOS:** recent macOS includes a CH340 driver; the port is `/dev/cu.usbserial-*` or
  `/dev/cu.wchusbserial-*`. On older versions install the [WCH CH34x driver](https://www.wch-ic.com/downloads/CH34XSER_MAC_ZIP.html).
- **Windows:** if no COM port appears in Device Manager, install the
  [WCH CH341SER driver](https://www.wch-ic.com/downloads/CH341SER_EXE.html).
- **Upload stuck at `Connecting...`:** hold the **BOOT** button while the upload starts.
</details>

<details><summary><b>Running in a VM (UTM / Parallels / VirtualBox / VMware)</b></summary>

Attach the USB device **"QinHeng CH340" (1a86:7523)** to the VM (in UTM: the USB icon in the toolbar). In
the guest, `lsusb` should list it and `/dev/ttyUSB0` should appear. Browser flashing must run on the host,
because WebSerial doesn't see passthrough devices from inside most VMs.
</details>

<details><summary><b>Feed shows FAIL / UNAVAILABLE, or TLS errors in the log</b></summary>

The serial monitor prints the exact error (including mbedTLS details).

- `X509 - Certificate verification failed` or `connection refused`: usually **wrong time** (NTP blocked on
  your network?) or the site **changed CA**. Check the chain with
  `openssl s_client -connect www.cisa.gov:443 -showcerts </dev/null | grep i:`, add the new root to
  `tools/gen_certs.sh`, regenerate `include/certs.h` and reflash. Please open an issue too!
- `HTTP 403` / `HTTP 503` from NVD: rate limit or maintenance. The beacon backs off and retries; an API
  key helps.
- `incomplete: N of M` / `connection lost`: a weak Wi-Fi signal dropped the 2 MB KEV download. Move closer
  to the access point.
</details>

<details><summary><b>KEV shows FAIL: "download cut at #N" (was "parse #N: IncompleteInput")</b></summary>

The KEV download stopped partway: the connection stalled or dropped, so the catalog is rejected rather
than shown incomplete. It retries after 1, 2, 4 and 8 minutes, then every 15 minutes, and usually recovers
on its own. If it keeps happening, check the Wi-Fi signal in the status bar (better than about -75 dBm is
best) and move the beacon closer to the router. With firmware before 1.1.0, a restart loop could download
the catalog every 30 seconds until the network started resetting the board's connections.
</details>

<details><summary><b>The beacon restarts by itself</b></summary>

Check `reset_reason` in `/status` or the boot line on the serial console. Firmware before 1.1.0 could run
out of memory and restart in a loop when CISA added many entries in one week (30+ in December 2026).
Update to 1.1.0 or later. `brownout` means the USB supply or cable is too weak: use a 5 V / 1 A adapter and
a short cable.
</details>

<details><summary><b>Why is there no temperature display?</b></summary>

The CYD has no air-temperature sensor. The ESP32 has an internal *chip* sensor, but reading it on the
original ESP32 disturbs the Wi-Fi radio: in testing, every larger HTTPS download was cut about 15 KB in
while it was in use. It is therefore not used. An outdoor temperature from a weather service may come later.
</details>

<details><summary><b>Can't reach the setup portal</b></summary>

Stay connected to `CyberBeacon-Setup` (your phone may complain there's "no internet") and browse to
`http://192.168.4.1`.
</details>

**Serial console** (115200 baud, `pio device monitor`): `status`, `refresh`, `ack`, `test red`,
`test orange`, `test adv` (synthetic Cyber Centre alert that expires after 2 minutes), `simfail on|off` (simulate feed failure), `tz <POSIX TZ>`, `otapass <pw>|-`, `version`.
A `[health]` line is logged every minute.

## 🔌 Other boards

CyberBeacon is plain Arduino-ESP32 code. To port it to another ESP32 + SPI TFT board:

1. Copy the `[env:cyd]` block in `platformio.ini` and change the `TFT_*` pins and the driver flag
   (`ILI9341_2_DRIVER`, `ST7789_DRIVER`, `ILI9488_DRIVER`, ... see TFT_eSPI).
2. Set the touch (`XPT_*`) and LED (`PIN_LED_*`) pins in `include/config.h`. With no XPT2046, the UI still
   works; you just can't tap.
3. The layout assumes 320x240 landscape. Other resolutions need tweaks in `src/app/ui.cpp`.

Got it running on something new? Please open a
[board support issue](https://github.com/indocanadian416/CyberBeacon/issues/new?template=board_support.yml)
or a PR.

## 🔐 Security notes

- **Real TLS.** Every HTTPS connection is verified against a small bundle of public root CAs
  (`include/certs.h`, generated from the Mozilla-derived system store by `tools/gen_certs.sh`):
  - ISRG Root X1 and X2 (Let's Encrypt, used by NVD).
  - DigiCert Global Root G2 and G3 (used by CISA).

  Bundling roots instead of pinning leaves survives normal certificate rotation.
- **No secrets in the repo.** Wi-Fi credentials, the NVD key and the OTA password live in the ESP32's NVS
  or in the git-ignored `include/secrets.h`. The setup portal uses a fresh random WPA2 password each time
  it opens.
- **Fail loud, not quiet.** A failed or stale feed is shown as unavailable. A truncated KEV download is
  rejected. CyberBeacon never displays "all clear" when it doesn't know.
- **OTA hardening:** off by default, Digest auth only, image validation, automatic rollback.
- **Scope:** CyberBeacon is an **awareness tool**, a nudge to go look. It is **not** a replacement for
  asset inventory, vulnerability scanning or a proper vulnerability-management programme. Always confirm
  details at the source (CISA, NVD, vendor advisories) before acting.

Found a security issue? See [SECURITY.md](SECURITY.md).

## 🧠 How it works

```
            core 0: poll task                                core 1: UI loop
   ┌──────────────────────────────────┐            ┌───────────────────────────────┐
   │ Wi-Fi upkeep (backoff)           │            │ touch: tap / long-press       │
   │ KEV: HTTPS stream -> ArduinoJson │  mutex     │ screens: home / alert / OTA   │
   │      filter, 1 entry at a time   │ ─────────▶ │ RGB LED (PWM)                 │
   │ NVD: 24 h CRITICAL window        │   store    │ serial console, /status, OTA  │
   │ NVD: batched CVSS for KEV        │ (dedupe in │ health guards                 │
   └──────────────────────────────────┘    NVS)    └───────────────────────────────┘
        task watchdog 60 s · software watchdog · fragmentation guard · OTA rollback
```

More detail for contributors is in [docs/PROJECT_GUIDE.md](docs/PROJECT_GUIDE.md) (project guide) and the source comments.

## 🗺️ Roadmap

- [ ] Push notifications (Telegram / ntfy) for new RED/ORANGE alerts
- [ ] Optional relay (home server or Cloudflare Worker) serving a pre-filtered JSON for smaller boards
- [ ] EPSS score badge and CISA Vulnrichment / SSVC exploitation signal
- [ ] Quiet hours and auto-brightness (the CYD has an LDR on GPIO34)
- [ ] Edit the watchlist from the web UI instead of rebuilding
- [ ] ESP32-S3 boards and larger displays

Ideas and votes are welcome in [Issues](https://github.com/indocanadian416/CyberBeacon/issues).

## 🤝 Contributing

Bug reports, board ports, photos and PRs are all welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md).
Changes are tracked in [CHANGELOG.md](CHANGELOG.md).

## 🛡️ Part of the Cyber family

CyberBeacon is one of a small family of free, open-source projects for defenders:

- **[CyberDetect](https://github.com/indocanadian416/CyberDetect)**: threat-hunting and detection queries.
- **[CyberGator](https://github.com/indocanadian416/CyberGator)**: a threat-intelligence news aggregator page.
- **CyberBeacon**: this project, the physical alert beacon on your desk.

## 📄 License

[MIT](LICENSE). Feed data belongs to its publishers (CISA, NIST NVD); see [Data sources](#-data-sources).

---

<div align="center">

**Created by Pratik.**

</div>
