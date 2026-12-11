// Copy this file to include/secrets.h (which is git-ignored) and fill in what you need.
// EVERYTHING HERE IS OPTIONAL:
//  - Leave WIFI_SSID empty to set Wi-Fi from your phone via the captive portal.
//  - The NVD API key can also be entered in the portal (stored in NVS, not in code).
#pragma once

#define WIFI_SSID ""
#define WIFI_PASSWORD ""

// Optional: https://nvd.nist.gov/developers/request-an-api-key
#define NVD_API_KEY ""

// Optional: enables network firmware updates (min 8 chars). Can also be set in the portal.
#define OTA_PASSWORD ""
