// CyberBeacon - desk-side alert beacon for actively exploited and critical CVEs.
//  core 0: poll task (Wi-Fi upkeep, KEV + NVD over HTTPS, merge into store)
//  core 1: Arduino loop (touch, screens, RGB LED)
#include <Arduino.h>
#include <SPI.h>
#include <WiFi.h>
#include <XPT2046_Touchscreen.h>
#include <esp_task_wdt.h>

#include "config.h"
#include "feeds.h"
#include "model.h"
#include "net.h"
#include "ota.h"
#include "settings.h"
#include "ui.h"

#ifdef SOAK_TEST
// Stress build: full KEV download every 2 minutes to expose leaks/fragmentation quickly.
#undef KEV_POLL_MINUTES
#define KEV_POLL_MINUTES 2
#endif

static SPIClass touchSpi(VSPI);
static XPT2046_Touchscreen ts(XPT_CS, XPT_IRQ);
static TaskHandle_t pollTask;
static volatile const char *pollingWhat = nullptr;
static volatile uint32_t pollHeartbeat = 0;

// ================================================================ LED (active LOW, PWM)

static void ledInit() {
  const int pins[] = {PIN_LED_R, PIN_LED_G, PIN_LED_B};
  for (int ch = 0; ch < 3; ch++) {
    ledcSetup(ch, 5000, 8);
    ledcAttachPin(pins[ch], ch);
    ledcWrite(ch, 255);
  }
}
static void led(uint8_t r, uint8_t g, uint8_t b) {
  auto scale = [](uint8_t v) -> uint32_t { return LED_ENABLED ? v * LED_BRIGHTNESS / 255 : 0; };
  ledcWrite(0, 255 - scale(r));
  ledcWrite(1, 255 - scale(g));
  ledcWrite(2, 255 - scale(b));
}

// ================================================================ poll task

static int nvdIntervalMin() { return max(NVD_POLL_MINUTES, net::nvdApiKey().length() ? 10 : 30); }

static void setStatus(FeedStatus &f, bool ok, time_t now, int count, const char *detail) {
  store::lock();
  f.lastAttempt = now;
  if (ok) {
    f.lastOk = f.everOk = true;
    f.lastSuccess = now;
    if (count >= 0) f.count24h = count;
  } else {
    f.lastOk = false;
  }
  strlcpy(f.detail, detail, sizeof f.detail);
  store::bump();
  store::unlock();
}

static void pollLoop(void *) {
  esp_task_wdt_add(nullptr);
  time_t nextKev = 0, nextNvd = 0, nextAdv = 0, lastFullKev = 0, lastNvdAttempt = 0, lastAdvAttempt = 0;
  uint32_t kevRetry = RETRY_MIN_SECONDS, nvdRetry = RETRY_MIN_SECONDS, advRetry = RETRY_MIN_SECONDS;
  std::vector<Alert> results;
  char err[48];

  for (;;) {
    esp_task_wdt_reset();
    pollHeartbeat = millis();
    bool forced = ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000)) > 0;
    esp_task_wdt_reset();

    if (net::timeValid()) store::expireAdvisories(time(nullptr));  // 24 h limit, even while offline
    if (ota::active() || !net::ensureConnected() || !net::timeValid()) continue;
    time_t now = time(nullptr);

    // ---------------- KEV
    if (forced || now >= nextKev) {
#ifdef SOAK_TEST
      feeds::forgetEtag();
#endif
      if (now - lastFullKev > 6 * 3600) feeds::forgetEtag();  // full refresh every 6 h keeps the 24h count honest
      pollingWhat = "CISA KEV";
      int c24 = -1;
      bool notMod = false;
      bool ok = feeds::pollKev(results, c24, notMod, err, sizeof err);
      pollingWhat = nullptr;
      if (ok) {
        int fresh = 0;
        if (!notMod) {
          lastFullKev = now;
          fresh = store::mergeResults(results, FEED_KEV);
        }
        setStatus(store::kev, true, now, notMod ? -1 : c24, notMod ? "unchanged" : "OK");
        ota::markHealthy();
        Serial.printf("[poll] KEV ok (%s), %d new alert(s)\n", notMod ? "304" : "full", fresh);
        kevRetry = RETRY_MIN_SECONDS;
        nextKev = now + KEV_POLL_MINUTES * 60;
      } else {
        setStatus(store::kev, false, now, -1, err);
        Serial.printf("[poll] KEV FAILED: %s, retry in %lus\n", err, kevRetry);
        nextKev = now + kevRetry;
        kevRetry = min<uint32_t>(kevRetry * 2, KEV_POLL_MINUTES * 60);
      }
      results.clear();
      results.shrink_to_fit();
    }

    // ---------------- NVD (+ CVSS for KEV entries)
    if ((forced && now - lastNvdAttempt > 60) || now >= nextNvd) {
      lastNvdAttempt = now;
      pollingWhat = "NVD";
      int total = -1;
      String key = net::nvdApiKey();
      bool ok = feeds::pollNvd(key, results, total, err, sizeof err);
      pollingWhat = nullptr;
      if (ok) {
        int fresh = store::mergeResults(results, FEED_NVD);
        setStatus(store::nvd, true, now, total, "OK");
        ota::markHealthy();
        Serial.printf("[poll] NVD ok, %d critical in 24h, %d new alert(s)\n", total, fresh);
        nvdRetry = RETRY_MIN_SECONDS;
        nextNvd = now + nvdIntervalMin() * 60;

        std::vector<String> ids = store::kevIdsNeedingCvss(20);
        if (!ids.empty()) {
          for (int i = 0; i < 13; i++) {  // ~6.5 s gap, as NVD recommends between requests
            esp_task_wdt_reset();
            delay(500);
          }
          pollingWhat = "NVD (CVSS)";
          std::vector<Alert> scored;
          if (feeds::lookupCves(key, ids, scored, err, sizeof err)) {
            store::applyCvss(scored, ids);
            Serial.printf("[poll] CVSS lookup for %u KEV entries: %u found\n", ids.size(), scored.size());
          } else {
            Serial.printf("[poll] CVSS lookup failed: %s\n", err);
          }
          pollingWhat = nullptr;
        }
      } else {
        setStatus(store::nvd, false, now, -1, err);
        Serial.printf("[poll] NVD FAILED: %s, retry in %lus\n", err, nvdRetry);
        nextNvd = now + nvdRetry;
        nvdRetry = min<uint32_t>(nvdRetry * 2, (uint32_t)nvdIntervalMin() * 60);
      }
      results.clear();
      results.shrink_to_fit();
    }

    // ---------------- Cyber Centre advisories (last 24 h)
    if (ADV_ENABLED && ((forced && now - lastAdvAttempt > 60) || now >= nextAdv)) {
      lastAdvAttempt = now;
      pollingWhat = "Cyber Centre";
      int shown = -1;
      bool ok = feeds::pollAdvisories(results, shown, err, sizeof err);
      pollingWhat = nullptr;
      if (ok) {
        int fresh = store::mergeResults(results, FEED_ADV);
        setStatus(store::adv, true, now, shown, "OK");
        Serial.printf("[poll] advisories ok, %d shown, %d new alert(s)\n", shown, fresh);
        advRetry = RETRY_MIN_SECONDS;
        nextAdv = now + ADV_POLL_MINUTES * 60;
      } else {
        setStatus(store::adv, false, now, -1, err);
        Serial.printf("[poll] advisories FAILED: %s, retry in %lus\n", err, advRetry);
        nextAdv = now + advRetry;
        advRetry = min<uint32_t>(advRetry * 2, ADV_POLL_MINUTES * 60);
      }
      results.clear();
      results.shrink_to_fit();
    }
  }
}

// ================================================================ UI loop

enum Screen { HOME, ALERT };
static Screen screen = HOME;
static int idx = 0;
static uint32_t lastTouchMs = 0;

static void showCurrent(bool bannerOn) {
  Alert a;
  int total = store::count();
  if (screen == ALERT && store::get(idx, a)) {
    ui::alert(a, idx, total, bannerOn);
  } else {
    screen = HOME;
    ui::home(true, (const char *)pollingWhat);
  }
}

static int tapX = -1, tapY = -1;  // screen coords of the current touch

static void onTap() {
  // HOME button on the alert screen: acknowledge anything new and go straight back.
  if (screen == ALERT && tapX >= 230 && tapY >= 0 && tapY < 45) {
    store::ackAll();
    screen = HOME;
    showCurrent(true);
    return;
  }
  int unacked = store::unackedCount(TIER_RED) + store::unackedCount(TIER_ORANGE) + store::unackedCount(TIER_ADVISORY);
  if (unacked) {
    store::ackAll();
    Serial.printf("[ui] %d alert(s) acknowledged\n", unacked);
    screen = ALERT;
    idx = 0;
  } else if (screen == HOME) {
    if (store::count()) {
      screen = ALERT;
      idx = 0;
    }
  } else if (++idx >= store::count()) {
    screen = HOME;
  }
  showCurrent(true);
}

static void onLongPress() {
  Serial.println("[ui] long press -> refresh");
  ui::toast("Refreshing...");
  xTaskNotifyGive(pollTask);
  delay(600);
  showCurrent(true);
}

static void handleTouch() {
  static bool down = false, longFired = false;
  static uint32_t downAt = 0;
  bool now = ts.tirqTouched() && ts.touched();
  uint32_t ms = millis();
  if (now && !down) {
    down = true;
    longFired = false;
    downAt = ms;
    TS_Point p = ts.getPoint();  // CYD raw range ~200..3700 (x) / 240..3800 (y) in rotation 1
    tapX = constrain(map(p.x, 200, 3700, 0, 319), 0, 319);
    tapY = constrain(map(p.y, 240, 3800, 0, 239), 0, 239);
  } else if (now && down && !longFired && ms - downAt > 1200) {
    longFired = true;
    lastTouchMs = ms;
    onLongPress();
  } else if (!now && down) {
    down = false;
    if (!longFired && ms - downAt > 30) {
      lastTouchMs = ms;
      onTap();
    }
  }
}

static void updateLed(bool phase) {
  bool feedProblem = WiFi.status() != WL_CONNECTED;
  store::lock();
  feedProblem |= (store::kev.lastAttempt && !store::kev.lastOk) || (store::nvd.lastAttempt && !store::nvd.lastOk) ||
                 (store::adv.lastAttempt && !store::adv.lastOk);
  store::unlock();
  if (store::unackedCount(TIER_RED)) led(phase ? 255 : 0, 0, 0);  // flashing red
  else if (store::unackedCount(TIER_ORANGE)) led(255, 60, 0);     // steady amber
  else if (store::unackedCount(TIER_ADVISORY)) led(0, 90, 255);   // steady blue: Cyber Centre alert
  else if (feedProblem && LED_FEED_PROBLEM_BLINK) led(0, 0, (millis() % 3000) < 150 ? 120 : 0);  // blue blip
  else led(0, 0, 0);
}

static const char *resetReasonStr(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_SW: return "software";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT: return "interrupt-wdt";
    case ESP_RST_TASK_WDT: return "task-wdt";
    case ESP_RST_WDT: return "other-wdt";
    case ESP_RST_BROWNOUT: return "brownout";
    case ESP_RST_EXT: return "external";
    default: return "other";
  }
}

static String statusJson() {
  char buf[900];
  store::lock();
  snprintf(buf, sizeof buf,
           "{\"name\":\"CyberBeacon\",\"version\":\"%s\",\"image\":\"%s\",\"uptime_s\":%lu,\"boots\":%u,"
           "\"reset_reason\":\"%s\",\"heap\":%u,\"heap_min\":%u,\"heap_largest\":%u,\"rssi\":%d,"
           "\"kev\":{\"ok\":%s,\"detail\":\"%s\",\"last_success\":%ld,\"count_24h\":%d,\"catalog\":\"%s\"},"
           "\"nvd\":{\"ok\":%s,\"detail\":\"%s\",\"last_success\":%ld,\"count_24h\":%d},"
           "\"advisories\":{\"ok\":%s,\"detail\":\"%s\",\"last_success\":%ld,\"shown_24h\":%d},"
           "\"alerts\":%d,\"unacked_red\":%d,\"unacked_orange\":%d,\"unacked_advisory\":%d}\n",
           FIRMWARE_VERSION, ota::imageState(), millis() / 1000, settings::boots(), resetReasonStr(esp_reset_reason()),
           ESP.getFreeHeap(), ESP.getMinFreeHeap(), heap_caps_get_largest_free_block(MALLOC_CAP_8BIT), net::rssi(),
           store::kev.lastOk ? "true" : "false", store::kev.detail, (long)store::kev.lastSuccess, store::kev.count24h,
           store::kevCatalogVersion, store::nvd.lastOk ? "true" : "false", store::nvd.detail,
           (long)store::nvd.lastSuccess, store::nvd.count24h, store::adv.lastOk ? "true" : "false", store::adv.detail,
           (long)store::adv.lastSuccess, store::adv.count24h, store::count(), store::unackedCount(TIER_RED),
           store::unackedCount(TIER_ORANGE), store::unackedCount(TIER_ADVISORY));
  store::unlock();
  return String(buf);
}

// Serial console: test red | test orange | test adv | ack | refresh | status | simfail on|off | tz <posix> |
//                 otapass <password>|- | version   (serial access implies physical access) | simfail on|off
static void handleSerial() {
  static String line;
  while (Serial.available()) {
    char c = Serial.read();
    if (c != '\n' && c != '\r') {
      if (line.length() < 96) line += c;
      continue;
    }
    line.trim();
    if (line == "test red" || line == "test orange" || line == "test adv") {
      store::injectTest(line == "test red" ? TIER_RED : line == "test orange" ? TIER_ORANGE : TIER_ADVISORY);
      Serial.printf("[cmd] injected %s\n", line.c_str());
    } else if (line == "simfail on" || line == "simfail off") {
      feeds::simulateFailure = line == "simfail on";
      xTaskNotifyGive(pollTask);
      Serial.printf("[cmd] simulated feed failure %s\n", feeds::simulateFailure ? "ON" : "OFF");
    } else if (line == "ack") {
      store::ackAll();
      Serial.println("[cmd] acknowledged");
    } else if (line == "refresh") {
      xTaskNotifyGive(pollTask);
      Serial.println("[cmd] refresh requested");
    } else if (line == "status") {
      store::lock();
      Serial.printf("[cmd] KEV ok=%d '%s' 24h=%d | NVD ok=%d '%s' 24h=%d | ADV ok=%d '%s' shown=%d | KEV high-water %s\n",
                    store::kev.lastOk, store::kev.detail, store::kev.count24h, store::nvd.lastOk, store::nvd.detail,
                    store::nvd.count24h, store::adv.lastOk, store::adv.detail, store::adv.count24h,
                    store::kevHighWater().c_str());
      store::unlock();
      Alert a;
      for (int i = 0; store::get(i, a); i++)
        Serial.printf("  %2d %s %-17s cvss %4.1f %s%s%s %s / %s\n", i,
                      a.tier == TIER_RED ? "RED" : a.tier == TIER_ORANGE ? "ORG" : "ADV", a.id,
                      a.cvss, a.acked ? "" : "NEW ", a.watch ? "WATCH " : "", a.date, a.vendor, a.product);
    } else if (line.startsWith("tz ")) {
      String tz = line.substring(3);
      tz.trim();
      settings::setTimezone(tz == "-" ? "" : tz);
      time_t now = time(nullptr);
      Serial.printf("[cmd] time zone '%s', local time now %s", settings::timezone().c_str(), ctime(&now));
      store::bump();
    } else if (line.startsWith("otapass ")) {
      String pw = line.substring(8);
      pw.trim();
      if (pw != "-" && pw.length() < 8) {
        Serial.println("[cmd] OTA password must be at least 8 characters ('-' disables)");
      } else {
        settings::setOtaPassword(pw == "-" ? "" : pw);
        ota::begin(statusJson);
      }
    } else if (line == "version") {
      Serial.printf("[cmd] CyberBeacon %s, image %s, boots %u\n", FIRMWARE_VERSION, ota::imageState(), settings::boots());
    } else if (line.length()) {
      Serial.println("[cmd] commands: status | refresh | ack | test red | test orange | test adv | simfail on|off | tz <posix> | "
                     "otapass <pw>|- | version");
    }
    line = "";
  }
}

void setup() {
  Serial.begin(115200);
  delay(200);
  uint64_t mac = ESP.getEfuseMac();
  settings::begin();
  settings::applyTimezone();
  Serial.printf("\n=== CyberBeacon %s === %s, MAC %02x:%02x:%02x:%02x:%02x:%02x, heap %u\n", FIRMWARE_VERSION, ESP.getChipModel(),
                (uint8_t)mac, (uint8_t)(mac >> 8), (uint8_t)(mac >> 16), (uint8_t)(mac >> 24), (uint8_t)(mac >> 32),
                (uint8_t)(mac >> 40), ESP.getFreeHeap());
  Serial.printf("Boot #%u, reset reason: %s, image: %s\n", settings::boots(), resetReasonStr(esp_reset_reason()),
                ota::imageState());

  ledInit();
  ui::begin();
  store::begin();
  touchSpi.begin(XPT_CLK, XPT_MISO, XPT_MOSI, XPT_CS);
  ts.begin(touchSpi);
  ts.setRotation(1);

  // Hold the screen during boot to (re)configure Wi-Fi / NVD key.
  ui::boot("Starting...", "Hold the screen now for Wi-Fi setup");
  uint32_t held = 0, t0 = millis();
  while (millis() - t0 < 2500) {
    held = ts.touched() ? held + 50 : 0;
    if (held >= 1500) break;
    delay(50);
  }
  bool forcePortal = held >= 1500;
  if (forcePortal) Serial.println("[boot] screen held -> Wi-Fi setup portal");

  ui::boot(forcePortal ? "Opening Wi-Fi setup..." : "Connecting to Wi-Fi...");
  net::begin(forcePortal, ui::portal);
  ota::begin(statusJson);

  ui::boot("Wi-Fi connected", "Syncing time (NTP)...");
  for (int i = 0; i < 40 && !net::timeValid(); i++) delay(250);
  if (net::timeValid()) {
    time_t now = time(nullptr);
    Serial.printf("[time] %s", ctime(&now));
  } else {
    Serial.println("[time] NTP not synced yet; TLS waits until it is");
  }

  esp_task_wdt_init(WDT_TIMEOUT_S, true);  // panic -> reboot if a subscribed task stalls
  esp_task_wdt_add(nullptr);               // this (loop) task
  xTaskCreatePinnedToCore(pollLoop, "poll", 16384, nullptr, 1, &pollTask, 0);
  showCurrent(true);
}

void loop() {
  static uint32_t lastVer = 0, lastBlink = 0, lastHome = 0, lastHealth = 0, lastFull = 0;
  static int lastUnacked = 0;
  static const char *lastPolling = nullptr;
  static bool phase = false;
  esp_task_wdt_reset();
  ota::handle();
  static bool otaWasActive = false;
  if (ota::active()) {  // upload in progress: the OTA screen owns the display
    otaWasActive = true;
    delay(5);
    return;
  }
  if (otaWasActive) {  // failed/aborted update: repaint the normal screen
    otaWasActive = false;
    showCurrent(true);
  }
  handleTouch();
  handleSerial();

  uint32_t ms = millis();
  int unacked = store::unackedCount(TIER_RED) + store::unackedCount(TIER_ORANGE) + store::unackedCount(TIER_ADVISORY);

  // New alerts jump straight to the alert screen.
  if (unacked > lastUnacked) {
    screen = ALERT;
    idx = 0;
    lastVer = 0;
  }
  lastUnacked = unacked;

  if (store::version() != lastVer || (screen == HOME && ms - lastFull > 300000)) {
    lastVer = store::version();
    lastFull = ms;
    if (screen == ALERT && idx >= store::count()) idx = 0;
    showCurrent(phase);
  }

  if (ms - lastBlink > LED_FLASH_MS) {
    lastBlink = ms;
    phase = !phase;
    updateLed(phase);
    if (screen == ALERT && unacked) {
      Alert a;
      if (store::get(idx, a)) ui::banner(a, phase);
    }
  }

  if (screen == HOME && (ms - lastHome > 1000 || (const char *)pollingWhat != lastPolling)) {
    lastHome = ms;
    lastPolling = (const char *)pollingWhat;
    ui::home(false, lastPolling);
  }

  if (screen == ALERT && !unacked && ms - lastTouchMs > ALERT_SCREEN_TIMEOUT_S * 1000UL) {
    screen = HOME;
    showCurrent(false);
  }

  if (ms - lastHealth > 60000) {
    static int lowHeapMinutes = 0;
    static uint32_t wifiDownSince = 0;
    lastHealth = ms;
    uint32_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    Serial.printf("[health] up %lus, heap %u (min %u, largest %u), stack poll %u loop %u, RSSI %d, alerts %d (unacked %d)\n",
                  ms / 1000, ESP.getFreeHeap(), ESP.getMinFreeHeap(), largest, uxTaskGetStackHighWaterMark(pollTask),
                  uxTaskGetStackHighWaterMark(nullptr), net::rssi(), store::count(), unacked);
    // Fragmentation guard: TLS needs ~16 KB contiguous blocks. Persisted state makes a reboot harmless.
    lowHeapMinutes = largest < HEAP_MIN_LARGEST_BLOCK && !pollingWhat ? lowHeapMinutes + 1 : 0;
    if (lowHeapMinutes >= 3) {
      Serial.println("[health] heap fragmented -> restart");
      delay(200);
      ESP.restart();
    }
    // A Wi-Fi stack that cannot reconnect for a long time is usually cured by a clean restart.
    if (WiFi.status() == WL_CONNECTED) wifiDownSince = 0;
    else if (!wifiDownSince) wifiDownSince = ms;
    else if (ms - wifiDownSince > WIFI_DOWN_REBOOT_MINUTES * 60000UL) {
      Serial.println("[health] Wi-Fi down too long -> restart");
      delay(200);
      ESP.restart();
    }
  }

  // Software watchdog: the poll task checks in every second unless it is inside a feed download
  // (bounded by FEED_MAX_SECONDS). If it has been silent far longer, something is wedged.
  // pollHeartbeat is written from the other core and may be newer than `ms`: read the clock
  // afresh and compare signed, or the unsigned difference wraps and triggers a false reboot.
  uint32_t hb = pollHeartbeat;
  if (hb && (int32_t)(millis() - hb) > (int32_t)((FEED_MAX_SECONDS * 3 + 120) * 1000UL)) {
    Serial.println("[wdt] poll task silent too long -> restart");
    delay(200);
    ESP.restart();
  }
  delay(20);
}
