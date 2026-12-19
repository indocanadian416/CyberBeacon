// Dark, high-contrast screens readable from a few metres away. 320x240 landscape.
#include "ui.h"

#include <WiFi.h>

#include "config.h"
#include "net.h"

namespace ui {

TFT_eSPI tft;

// palette (RGB565)
static constexpr uint16_t BG = TFT_BLACK;
static constexpr uint16_t BAR = 0x18E3;      // dark grey
static constexpr uint16_t DIM = 0x8410;      // mid grey
static constexpr uint16_t TXT = 0xEF7D;      // soft white
static constexpr uint16_t RED = 0xD800;
static constexpr uint16_t RED_DK = 0x5000;
static constexpr uint16_t AMBER = 0xFC60;
static constexpr uint16_t AMBER_DK = 0x5180;
static constexpr uint16_t GREEN = 0x07E8;
static constexpr uint16_t GREEN_DK = 0x0180;
static constexpr uint16_t YEL = 0xFFE0;
static constexpr uint16_t CYAN = 0x07FF;
static constexpr uint16_t MAG = 0xC81F;
static constexpr uint16_t PURPLE = 0x781F;
static constexpr uint16_t BLUE = 0x2B7F;     // Cyber Centre advisories
static constexpr uint16_t BLUE_DK = 0x0010;

void begin() {
  tft.init();
  tft.setRotation(1);
  tft.fillScreen(BG);
  tft.setTextDatum(TL_DATUM);
}

static void hhmm(time_t t, char *out, size_t len) {
  if (t <= 0) {
    strlcpy(out, "--:--", len);
    return;
  }
  struct tm tm;
  localtime_r(&t, &tm);
  strftime(out, len, "%H:%M", &tm);
}

void boot(const char *l1, const char *l2) {
  tft.fillScreen(BG);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(RED, BG);
  tft.drawString("CYBERBEACON", 160, 62, 4);
  tft.setTextColor(DIM, BG);
  tft.drawString("Exploited-vuln & critical CVE alerts", 160, 90, 2);
  tft.setTextColor(TXT, BG);
  tft.drawString(l1, 160, 135, 2);
  if (l2) tft.drawString(l2, 160, 160, 2);
  tft.setTextColor(DIM, BG);
  tft.drawString("firmware " FIRMWARE_VERSION, 160, 222, 2);
  tft.setTextDatum(TL_DATUM);
}

void portal(const char *ap, const char *pw) {
  tft.fillScreen(BG);
  tft.fillRect(0, 0, 320, 34, AMBER_DK);
  tft.setTextColor(YEL, AMBER_DK);
  tft.drawString("Wi-Fi setup", 8, 5, 4);
  tft.setTextColor(TXT, BG);
  tft.drawString("1. On your phone, join Wi-Fi:", 8, 46, 2);
  tft.setTextColor(CYAN, BG);
  tft.drawString(ap, 24, 66, 4);
  tft.setTextColor(TXT, BG);
  tft.drawString("   password:", 8, 98, 2);
  tft.setTextColor(CYAN, BG);
  tft.drawString(pw, 24, 118, 4);
  tft.setTextColor(TXT, BG);
  tft.drawString("2. A setup page opens (or browse 192.168.4.1)", 8, 156, 2);
  tft.drawString("3. Pick your network, optional NVD API key, Save", 8, 176, 2);
  tft.setTextColor(DIM, BG);
  tft.drawString("Portal closes after 5 min and the panel reboots.", 8, 210, 2);
}

// ------------------------------------------------------------------ home

static bool feedHealthy(const FeedStatus &f, int intervalMin) {
  return f.lastOk && time(nullptr) - f.lastSuccess < intervalMin * 60L * 3 + 300;
}

static void tile(int x, const char *label, int count, bool healthy, uint16_t hot, uint16_t hotDk) {
  const int y = 84, w = 150, h = 84;
  uint16_t bg = !healthy ? BAR : count > 0 ? hotDk : GREEN_DK;
  uint16_t fg = !healthy ? DIM : count > 0 ? hot : GREEN;
  tft.fillRoundRect(x, y, w, h, 8, bg);
  tft.drawRoundRect(x, y, w, h, 8, fg);
  tft.setTextColor(TXT, bg);
  tft.setTextDatum(TC_DATUM);
  tft.drawString(label, x + w / 2, y + 6, 2);
  tft.setTextColor(fg, bg);
  if (healthy) {
    char n[8];
    snprintf(n, sizeof n, "%d", count);
    tft.drawString(n, x + w / 2, y + 28, 6);
  } else {
    tft.drawString("UNAVAILABLE", x + w / 2, y + 40, 2);  // never a misleading 0
  }
  tft.setTextDatum(TL_DATUM);
}

static void feedLine(int y, const char *name, const FeedStatus &f, int intervalMin, const char *extra) {
  char buf[96], t[8], ok[8];
  tft.fillRect(0, y, 320, 16, BG);
  tft.setTextColor(TXT, BG);
  tft.drawString(name, 6, y, 2);
  if (!f.lastAttempt) {
    tft.setTextColor(DIM, BG);
    tft.drawString("waiting for first poll", 44, y, 2);
    return;
  }
  hhmm(f.lastSuccess, ok, sizeof ok);
  if (feedHealthy(f, intervalMin)) {
    hhmm(f.lastSuccess, t, sizeof t);
    tft.setTextColor(GREEN, BG);
    tft.drawString("OK", 44, y, 2);
    tft.setTextColor(DIM, BG);
    snprintf(buf, sizeof buf, "%s  %s", t, extra);
  } else {
    tft.setTextColor(RED, BG);
    tft.drawString(f.lastOk ? "STALE" : "FAIL", 44, y, 2);
    tft.setTextColor(AMBER, BG);
    snprintf(buf, sizeof buf, "%s  (last ok %s)", f.lastOk ? "no update" : f.detail, f.everOk ? ok : "never");
  }
  tft.drawString(buf, 92, y, 2);
}

void home(bool full, const char *polling) {
  static char lastClock[8] = "";
  time_t now = time(nullptr);
  char clk[8];
  hhmm(net::timeValid() ? now : 0, clk, sizeof clk);

  if (full) {
    tft.fillScreen(BG);
    lastClock[0] = 0;
  }

  // status bar (cheap, every call)
  tft.fillRect(0, 0, 320, 20, BAR);
  char buf[64];
  if (WiFi.status() == WL_CONNECTED) {
    tft.setTextColor(GREEN, BAR);
    snprintf(buf, sizeof buf, "WiFi %d dBm", net::rssi());
  } else {
    tft.setTextColor(RED, BAR);
    strlcpy(buf, "WiFi DOWN - retrying", sizeof buf);
  }
  tft.drawString(buf, 4, 2, 2);
  if (net::timeValid()) {
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(buf, sizeof buf, "%a %b %d", &tm);
    tft.setTextColor(TXT, BAR);
    tft.setTextDatum(TR_DATUM);
    tft.drawString(buf, 316, 2, 2);
    tft.setTextDatum(TL_DATUM);
  }

  if (strcmp(clk, lastClock) != 0) {
    strlcpy(lastClock, clk, sizeof lastClock);
    tft.setTextColor(TXT, BG);
    tft.setTextDatum(TC_DATUM);
    tft.setTextPadding(tft.textWidth("88:88", 7));
    tft.drawString(clk, 160, 28, 7);
    tft.setTextPadding(0);
    tft.setTextDatum(TL_DATUM);
  }

  store::lock();
  FeedStatus k = store::kev, n = store::nvd, v = store::adv;
  char ver[16];
  strlcpy(ver, store::kevCatalogVersion, sizeof ver);
  store::unlock();
  int nvdMin = max(NVD_POLL_MINUTES, net::nvdApiKey().length() ? 10 : 30);

  if (full) {
    tile(6, "KEV added 24h", k.count24h, feedHealthy(k, KEV_POLL_MINUTES), RED, RED_DK);
    tile(164, "CRITICAL CVEs 24h", n.count24h, feedHealthy(n, nvdMin), AMBER, AMBER_DK);
  }
  char extra[48];
  snprintf(extra, sizeof extra, "catalog %s", ver[0] ? ver : "?");
  feedLine(ADV_ENABLED ? 170 : 176, "KEV", k, KEV_POLL_MINUTES, extra);
  int shown = 0, total = store::count();
  Alert a;
  for (int i = 0; i < total; i++)
    if (store::get(i, a) && a.fromNvd && a.tier == TIER_ORANGE) shown++;
  snprintf(extra, sizeof extra, "%d shown, rest muted", shown);
  feedLine(ADV_ENABLED ? 186 : 196, "NVD", n, nvdMin, n.count24h > shown ? extra : "");
  if (ADV_ENABLED) {
    snprintf(extra, sizeof extra, "Cyber Centre: %d in 24h", v.count24h < 0 ? 0 : v.count24h);
    feedLine(202, "ADV", v, ADV_POLL_MINUTES, extra);
  }

  tft.fillRect(0, 220, 320, 20, BAR);
  if (polling) {
    tft.setTextColor(CYAN, BAR);
    snprintf(buf, sizeof buf, "Polling %s ...", polling);
  } else {
    tft.setTextColor(DIM, BAR);
    snprintf(buf, sizeof buf, "Tap: %d alert%s    Hold: refresh", total, total == 1 ? "" : "s");
  }
  tft.drawString(buf, 6, 222, 2);
}

// ------------------------------------------------------------------ alert

static int badge(int x, int y, const char *txt, uint16_t bg, uint16_t fg) {
  int w = tft.textWidth(txt, 2) + 10;
  tft.fillRoundRect(x, y, w, 20, 4, bg);
  tft.setTextColor(fg, bg);
  tft.drawString(txt, x + 5, y + 2, 2);
  return x + w + 5;
}

// Greedy word wrap with ellipsis on the last line.
static void wrap(const char *text, int x, int y, int w, int lines, int lineH, uint8_t font) {
  const char *p = text;
  char line[96];
  for (int ln = 0; ln < lines && *p; ln++) {
    while (*p == ' ') p++;
    int len = 0, lastSpace = -1;
    while (p[len] && len < (int)sizeof line - 4) {
      memcpy(line, p, len + 1);
      line[len + 1] = 0;
      if (tft.textWidth(line, font) > w) break;
      if (p[len] == ' ') lastSpace = len;
      len++;
    }
    bool more = p[len] != 0;
    int take = (more && lastSpace > 0) ? lastSpace : len;
    memcpy(line, p, take);
    line[take] = 0;
    if (more && ln == lines - 1) {
      while (take > 0 && tft.textWidth(line, font) + tft.textWidth("...", font) > w) line[--take] = 0;
      strcat(line, "...");
    }
    tft.drawString(line, x, y + ln * lineH, font);
    p += take;
  }
}

static int daysUntil(const char *ymd) {
  struct tm tm = {};
  if (sscanf(ymd, "%d-%d-%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday) != 3) return 9999;
  tm.tm_year -= 1900;
  tm.tm_mon -= 1;
  tm.tm_hour = 23;
  tm.tm_min = 59;
  return (int)floor(difftime(mktime(&tm), time(nullptr)) / 86400.0);
}

void alert(const Alert &a, int index, int total, bool bannerOn) {
  bool red = a.tier == TIER_RED, kev = red;  // RED tier == listed in CISA KEV
  bool adv = a.tier == TIER_ADVISORY;        // Canadian Centre for Cyber Security
  uint16_t hdr = red ? RED : adv ? BLUE : AMBER, hdrFg = red || adv ? TFT_WHITE : TFT_BLACK;
  tft.fillScreen(BG);

  tft.fillRect(0, 0, 320, 34, hdr);
  tft.setTextColor(hdrFg, hdr);
  tft.drawString(a.id, 6, 5, 4);
  char buf[96];
  // HOME button (tap target: top-right 90x40 px, see main.cpp) with the position below it
  tft.fillRoundRect(244, 4, 72, 26, 5, TFT_BLACK);
  tft.drawRoundRect(244, 4, 72, 26, 5, TFT_WHITE);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
  tft.drawString("HOME", 280, 17, 2);
  snprintf(buf, sizeof buf, "%d/%d", index + 1, total);
  tft.setTextColor(DIM, BG);
  tft.setTextDatum(TR_DATUM);
  tft.drawString(buf, 316, 40, 2);
  tft.setTextDatum(TL_DATUM);

  int x = 4;
  if (adv) {
    x = badge(x, 38, a.id[1] == 'L' ? "CRITICAL ALERT" : "ADVISORY", a.id[1] == 'L' ? RED : BLUE_DK, TFT_WHITE);
    x = badge(x, 38, "CYBER CENTRE", BAR, TXT);
  } else if (kev) x = badge(x, 38, "KEV EXPLOITED", RED_DK, TFT_WHITE);
  if (adv) {
    // no CVSS for advisories
  } else if (a.cvss >= 0) {
    snprintf(buf, sizeof buf, "CVSS %.1f", a.cvss);
    x = badge(x, 38, buf, a.cvss >= 9 ? RED : a.cvss >= 7 ? AMBER : YEL, a.cvss >= 9 ? TFT_WHITE : TFT_BLACK);
  } else {
    x = badge(x, 38, "CVSS n/a", BAR, DIM);
  }
  if (a.ransomware) x = badge(x, 38, "RANSOMWARE", MAG, TFT_WHITE);
  if (a.triage && x < 250) x = badge(x, 38, "TRIAGE", PURPLE, TFT_WHITE);
  if (a.watch && x < 250) x = badge(x, 38, "WATCH", YEL, TFT_BLACK);

  snprintf(buf, sizeof buf, "%s%s%s", a.vendor, a.product[0] ? " / " : "", a.product);
  tft.setTextColor(YEL, BG);
  wrap(buf, 6, 64, 308, 1, 18, 2);

  tft.setTextColor(TXT, BG);
  wrap(a.desc[0] ? a.desc : "(no description yet)", 6, 86, 308, kev || adv ? 6 : 7, 17, 2);

  int y = kev || adv ? 190 : 206;
  tft.setTextColor(DIM, BG);
  if (adv) {
    long left = a.expires ? ((long)a.expires - (long)time(nullptr)) / 3600 : -1;
    snprintf(buf, sizeof buf, left >= 0 ? "Updated %s  (shown %ldh more)" : "Updated %s", a.date, left);
    tft.drawString(buf, 6, y, 2);
    wrap(a.action, 6, y + 18, 308, 1, 17, 2);  // link to the full advisory
  } else if (kev) {
    snprintf(buf, sizeof buf, "Added %s", a.date);
    tft.drawString(buf, 6, y, 2);
    if (a.due[0]) {
      int d = daysUntil(a.due);
      snprintf(buf, sizeof buf, d < 0 ? "Due %s (OVERDUE)" : "Due %s (%dd)", a.due, d);
      tft.setTextColor(d <= 3 ? RED : AMBER, BG);
      tft.drawString(buf, 130, y, 2);
    }
    tft.setTextColor(DIM, BG);
    wrap(a.action, 6, y + 18, 308, 1, 17, 2);
  } else {
    snprintf(buf, sizeof buf, "Published %s  (NVD)", a.date);
    tft.drawString(buf, 6, y, 2);
  }

  banner(a, bannerOn);
}

void banner(const Alert &a, bool on) {
  if (a.acked) return;
  bool red = a.tier == TIER_RED, adv = a.tier == TIER_ADVISORY;
  uint16_t bb = red ? (on ? RED : BG) : adv ? BLUE : AMBER;
  uint16_t bf = red ? (on ? TFT_WHITE : RED) : adv ? TFT_WHITE : TFT_BLACK;
  tft.fillRect(0, 222, 320, 18, bb);
  tft.setTextColor(bf, bb);
  tft.setTextDatum(TC_DATUM);
  tft.drawString(red   ? "NEW EXPLOITED VULN - TAP TO ACK"
                 : adv ? "NEW CYBER CENTRE ALERT - TAP TO ACK"
                       : "NEW CRITICAL CVE - TAP TO ACK",
                 160, 223, 2);
  tft.setTextDatum(TL_DATUM);
}

void otaProgress(int pct, const char *msg) {
  static bool drawn = false;
  if (pct <= 0 || !drawn) {
    tft.fillScreen(BG);
    tft.setTextDatum(MC_DATUM);
    tft.setTextColor(CYAN, BG);
    tft.drawString("FIRMWARE UPDATE", 160, 70, 4);
    tft.setTextColor(DIM, BG);
    tft.drawString("Do not unplug", 160, 180, 2);
    tft.setTextDatum(TL_DATUM);
    tft.drawRect(30, 110, 260, 30, TXT);
    drawn = true;
  }
  tft.setTextDatum(MC_DATUM);
  tft.fillRect(0, 148, 320, 20, BG);
  if (pct < 0) {
    tft.setTextColor(RED, BG);
    tft.drawString(msg, 160, 158, 2);
    drawn = false;
  } else {
    tft.fillRect(32, 112, 256 * pct / 100, 26, GREEN);
    tft.setTextColor(TXT, BG);
    char buf[48];
    snprintf(buf, sizeof buf, "%s  %d%%", msg, pct);
    tft.drawString(buf, 160, 158, 2);
    if (pct >= 100) drawn = false;
  }
  tft.setTextDatum(TL_DATUM);
}

void toast(const char *msg) {
  int w = tft.textWidth(msg, 4) + 30;
  tft.fillRoundRect(160 - w / 2, 100, w, 40, 8, BAR);
  tft.drawRoundRect(160 - w / 2, 100, w, 40, 8, CYAN);
  tft.setTextColor(CYAN, BAR);
  tft.setTextDatum(MC_DATUM);
  tft.drawString(msg, 160, 121, 4);
  tft.setTextDatum(TL_DATUM);
}

}  // namespace ui
