// CyberBeacon user-tunable settings. Safe to commit: no secrets here (those go in secrets.h).
// After editing: pio run -e cyd -t upload   (or OTA, see README)
#pragma once
#include <stdint.h>

#if __has_include("version.h")
#include "version.h"  // written by tools/arduino-cli-build.sh
#endif
#ifndef FIRMWARE_VERSION
#define FIRMWARE_VERSION "dev"  // PlatformIO sets it from `git describe` (tools/version.py)
#endif

// ---------------------------------------------------------------- identity
#define DEVICE_HOSTNAME "cyberbeacon"       // DHCP hostname and mDNS name (cyberbeacon.local)
#define PORTAL_SSID "CyberBeacon-Setup"     // Wi-Fi network shown while in setup mode

// ---------------------------------------------------------------- time
// Default POSIX TZ string. Each device can override it in the setup portal or with the
// serial command `tz <string>`. Examples:
//   "UTC0"                          UTC
//   "EST5EDT,M3.2.0,M11.1.0"        US/Canada Eastern
//   "CST6CDT,M3.2.0,M11.1.0"        US/Canada Central
//   "PST8PDT,M3.2.0,M11.1.0"        US/Canada Pacific
//   "GMT0BST,M3.5.0/1,M10.5.0"      UK
//   "CET-1CEST,M3.5.0,M10.5.0/3"    Central Europe
//   "IST-5:30"                      India
//   "AEST-10AEDT,M10.1.0,M4.1.0/3"  Sydney
// Full list: https://github.com/nayarsystems/posix_tz_db/blob/master/zones.csv
#define TZ_INFO "UTC0"
#define NTP_SERVER_1 "pool.ntp.org"
#define NTP_SERVER_2 "time.nist.gov"

// ---------------------------------------------------------------- polling
// KEV uses HTTP conditional GET (If-Modified-Since), so an unchanged catalog costs one tiny 304 reply.
#define KEV_POLL_MINUTES 15
// NVD asks unauthenticated clients to stay well below 5 requests / 30 s. Values below
// 30 min are raised to 30 unless an NVD API key is configured (then minimum is 10).
#define NVD_POLL_MINUTES 30
// Retry delay after a failed poll starts here and doubles up to the normal interval.
#define RETRY_MIN_SECONDS 60

// ---------------------------------------------------------------- alert rules
// NVD: only CVEs with a CVSS v3.x base score at or above this become ORANGE alerts.
#define NVD_MIN_CVSS 9.0f
// KEV entries added within this many days are kept in the alert list.
#define KEV_RECENT_DAYS 7
// How many alerts are kept for the touch carousel: the newest ones, newest first. Each takes
// about 680 bytes of RAM, reserved once at boot; keep it modest (no PSRAM on the CYD).
#define MAX_ALERTS 24
// Seconds on an alert screen with no touch before returning home (when nothing is unacknowledged).
#define ALERT_SCREEN_TIMEOUT_S 90

// CVE Numbering Authorities whose bulk-generated critical scores are shown only when they hit
// the watchlist (e.g. VulDB publishes many CVSS 9.8/10 entries for end-of-life consumer gear).
// Set to {} to show every critical CVE.
static const char *const NVD_MUTED_SOURCES[] = {
    "cna@vuldb.com",
};

// ---------------------------------------------------------------- watchlist
// Case-insensitive substring match against "vendor product name". Matching alerts get a
// WATCH badge, sort first, and bypass NVD_MUTED_SOURCES.
static const char *const WATCHLIST[] = {
    // Enterprise / identity / edge
    "Microsoft", "Fortinet", "Ivanti", "Cisco", "Palo Alto", "Citrix", "VMware", "Broadcom",
    "CrowdStrike", "Apple", "Chrom",  // Chrome + Chromium
    "Linux Kernel",
    // ICS / OT vendors (critical infrastructure)
    "Siemens", "Schneider", "Rockwell", "ABB", "Honeywell", "Emerson", "AVEVA",
    "Mitsubishi Electric", "Hitachi Energy", "GE Vernova", "Moxa",
    // Suggested additions (uncomment if useful):
    // "SonicWall", "Juniper", "F5", "Check Point", "Atlassian", "SAP", "Oracle",
};

// ---------------------------------------------------------------- RGB LED behaviour
#define LED_ENABLED 1              // 0 = LED always off
#define LED_BRIGHTNESS 255         // 0..255 (the CYD LED is bright; 60 is plenty at night)
#define LED_FLASH_MS 400           // RED alert flash half-period
#define LED_FEED_PROBLEM_BLINK 1   // short blue blink every 3 s while a feed or Wi-Fi is failing

// ---------------------------------------------------------------- chip temperature
// The ESP32's internal sensor reads the die, typically 15-25 C above room temperature.
// Shown in the status bar ("chip 48C"); it turns yellow / red at these thresholds.
#define TEMP_SHOW 1                // 0 = hide it
#define TEMP_WARN_C 75
#define TEMP_HOT_C 85

// ---------------------------------------------------------------- hardware (CYD ESP32-2432S028R)
// Display pins/driver live in platformio.ini (TFT_eSPI build flags) so the library is never edited.
#define PIN_LED_R 4
#define PIN_LED_G 16
#define PIN_LED_B 17  // RGB LED is active LOW
#define XPT_IRQ 36
#define XPT_MOSI 32
#define XPT_MISO 39
#define XPT_CLK 25
#define XPT_CS 33

// ---------------------------------------------------------------- robustness
// Task watchdog: reboot if the poll or UI task stops checking in for this long.
#define WDT_TIMEOUT_S 60
// Hard limits for one feed download.
#define HTTP_CONNECT_TIMEOUT_MS 10000
#define HTTP_IO_TIMEOUT_MS 15000
#define FEED_MAX_SECONDS 120
// Long-term stability guards (reboots are safe: unacknowledged alerts are persisted in NVS).
#define HEAP_MIN_LARGEST_BLOCK 24000   // reboot if the largest free block stays below this (fragmentation)
#define WIFI_DOWN_REBOOT_MINUTES 30    // reboot if Wi-Fi cannot be restored for this long
