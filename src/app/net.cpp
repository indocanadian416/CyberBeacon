#include "net.h"

#include <ESPmDNS.h>
#include <WiFi.h>
#include <WiFiManager.h>
#include <esp_task_wdt.h>

#include "config.h"
#include "settings.h"

#if __has_include("secrets.h")
#include "secrets.h"
#else
#include "secrets.example.h"
#endif

namespace net {

String nvdApiKey() { return settings::nvdKey(); }

int rssi() { return WiFi.status() == WL_CONNECTED ? WiFi.RSSI() : 0; }

bool timeValid() { return time(nullptr) > 1700000000; }

static bool waitConnected(uint32_t ms) {
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < ms) delay(200);
  return WiFi.status() == WL_CONNECTED;
}

void begin(bool forcePortal, PortalScreen showPortal) {
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(DEVICE_HOSTNAME);
  WiFi.setAutoReconnect(true);

  bool ok = false;
  if (!forcePortal && strlen(WIFI_SSID)) {
    Serial.printf("[wifi] connecting to SSID from secrets.h\n");
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    ok = waitConnected(20000);
  }

  if (!ok) {
    // Fresh random WPA2 password every time the portal opens; it is only shown on the screen.
    static char pw[11];
    const char *alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
    for (int i = 0; i < 10; i++) pw[i] = alphabet[esp_random() % 31];
    pw[10] = 0;

    static WiFiManager wm;  // static: must outlive the portal callbacks
    static WiFiManagerParameter keyParam("nvdkey", "NVD API key (optional; blank = keep, '-' = clear)", "", 64,
                                         "type='password' autocomplete='off'");
    static char tzBuf[64];
    strlcpy(tzBuf, settings::timezone().c_str(), sizeof tzBuf);
    static WiFiManagerParameter tzParam("tz", "Time zone, POSIX TZ string (e.g. EST5EDT,M3.2.0,M11.1.0 or UTC0)",
                                        tzBuf, 63);
    static WiFiManagerParameter otaParam("otapass",
                                         "Network update password (optional, min 8 chars; blank = keep, '-' = disable)",
                                         "", 64, "type='password' autocomplete='new-password'");
    static PortalScreen cb;
    cb = showPortal;
    wm.setDebugOutput(false);
    wm.setTitle("CyberBeacon");
    wm.setHostname(DEVICE_HOSTNAME);
    wm.addParameter(&keyParam);
    wm.addParameter(&tzParam);
    wm.addParameter(&otaParam);
    wm.setConfigPortalTimeout(300);
    wm.setConnectTimeout(20);
    wm.setAPCallback([](WiFiManager *) {
      Serial.printf("[wifi] portal open: SSID %s (password shown on screen)\n", PORTAL_SSID);
      if (cb) cb(PORTAL_SSID, pw);
    });
    wm.setSaveParamsCallback([]() {
      auto apply = [](WiFiManagerParameter &p, void (*setter)(const String &), const char *name, size_t minLen) {
        String v = p.getValue();
        v.trim();
        if (!v.length()) return;
        if (v == "-") v = "";
        else if (v.length() < minLen) {
          Serial.printf("[wifi] %s too short, ignored\n", name);
          return;
        }
        setter(v);
        Serial.printf("[wifi] %s updated from portal\n", name);
      };
      apply(keyParam, settings::setNvdKey, "NVD API key", 1);
      apply(otaParam, settings::setOtaPassword, "OTA password", 8);
      String tz = tzParam.getValue();
      tz.trim();
      if (tz != settings::timezone()) settings::setTimezone(tz);
    });
    ok = forcePortal ? wm.startConfigPortal(PORTAL_SSID, pw) : wm.autoConnect(PORTAL_SSID, pw);
    if (!ok) {
      Serial.println("[wifi] portal timed out / not configured -> rebooting");
      delay(500);
      ESP.restart();
    }
  }

  Serial.printf("[wifi] connected, IP %s, RSSI %d dBm\n", WiFi.localIP().toString().c_str(), WiFi.RSSI());
  if (MDNS.begin(DEVICE_HOSTNAME)) Serial.printf("[wifi] mDNS: http://%s.local\n", DEVICE_HOSTNAME);
  configTzTime(settings::timezone().c_str(), NTP_SERVER_1, NTP_SERVER_2);
}

bool ensureConnected() {
  static uint32_t nextTry = 0, backoffMs = 5000;
  if (WiFi.status() == WL_CONNECTED) {
    backoffMs = 5000;
    return true;
  }
  if ((int32_t)(millis() - nextTry) < 0) return false;
  Serial.printf("[wifi] down (status %d), reconnecting; next backoff %lus\n", WiFi.status(), backoffMs / 1000);
  WiFi.disconnect();
  WiFi.reconnect();
  for (int i = 0; i < 75 && WiFi.status() != WL_CONNECTED; i++) {  // up to 15 s
    esp_task_wdt_reset();
    delay(200);
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("[wifi] reconnected, IP %s\n", WiFi.localIP().toString().c_str());
    backoffMs = 5000;
    return true;
  }
  nextTry = millis() + backoffMs;
  backoffMs = min<uint32_t>(backoffMs * 2, 300000);
  return false;
}

}  // namespace net
