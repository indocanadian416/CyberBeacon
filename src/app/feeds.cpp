// HTTPS feed clients. Both feeds are parsed as a stream, one array element at a time, so the
// 1.9 MB KEV catalog never has to fit in RAM.
#include "feeds.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>
#include <StreamUtils.h>
#include <WiFiClientSecure.h>
#include <WiFi.h>
#include <esp_task_wdt.h>

#include "certs.h"
#include "config.h"

namespace feeds {

static const char *KEV_URL =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
static const char *NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
// Canadian Centre for Cyber Security, "Alerts and advisories" (Atom, ~140 KB, ~50 newest entries).
static const char *ADV_URL = "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en";
static const char *USER_AGENT = "cyd-vuln-alert/1.0 (ESP32)";

// CISA's CDN ignores If-None-Match but honours If-Modified-Since (verified Dec 2026).
static String kevLastModified;  // RAM only: after a reboot we always fetch the full catalog once

volatile bool simulateFailure = false;

void forgetEtag() { kevLastModified = ""; }

// ------------------------------------------------------------------ helpers

static void localDate(time_t t, char out[11]) {
  struct tm tm;
  localtime_r(&t, &tm);
  strftime(out, 11, "%Y-%m-%d", &tm);
}

// Skip whitespace and return the next byte without consuming it (-1 on timeout).
static int peekNonWs(Stream &s) {
  for (;;) {
    int c = s.peek();
    if (c < 0) {
      uint32_t t0 = millis();
      while ((c = s.peek()) < 0 && millis() - t0 < HTTP_IO_TIMEOUT_MS) delay(5);
      if (c < 0) return -1;
    }
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      s.read();
      continue;
    }
    return c;
  }
}

// Read a JSON string value that follows a key we just found, e.g.  : "2026.12.10"
static bool readStringValue(Stream &s, char *out, size_t len) {
  if (!s.find("\"")) return false;
  size_t n = s.readBytesUntil('"', out, len - 1);
  out[n] = 0;
  return true;
}

struct Request {
  WiFiClientSecure tls;
  HTTPClient http;
  int code = 0;
};

// Opens a GET; returns HTTP status (<0 = transport error). Fills err on failure.
static int openGet(Request &r, const String &url, const char *ifModifiedSince, const String &apiKey, char *err,
                   size_t errLen) {
  if (simulateFailure) {
    snprintf(err, errLen, "simulated failure");
    return -1;
  }
  r.tls.setCACert(ROOT_CA_BUNDLE);  // real verification against bundled roots; no setInsecure()
  r.tls.setHandshakeTimeout(HTTP_CONNECT_TIMEOUT_MS / 1000 + 5);
  r.http.useHTTP10(true);  // no chunked encoding, so the body can be streamed straight into the parser
  r.http.setReuse(false);
  r.http.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
  r.http.setTimeout(HTTP_IO_TIMEOUT_MS);
  r.http.setUserAgent(USER_AGENT);
  static const char *keep[] = {"Last-Modified"};
  r.http.collectHeaders(keep, 1);
  if (!r.http.begin(r.tls, url)) {
    snprintf(err, errLen, "bad URL");
    return -100;
  }
  r.http.addHeader("Accept", "application/json");
  if (ifModifiedSince && *ifModifiedSince) r.http.addHeader("If-Modified-Since", ifModifiedSince);
  if (apiKey.length()) r.http.addHeader("apiKey", apiKey);
  r.code = r.http.GET();
  if (r.code < 0) {
    char tlsErr[96] = "";
    r.tls.lastError(tlsErr, sizeof tlsErr);
    Serial.printf("[http] %s -> %s / TLS: %s\n", url.c_str(), HTTPClient::errorToString(r.code).c_str(), tlsErr);
    snprintf(err, errLen, "%s", HTTPClient::errorToString(r.code).c_str());
  } else if (r.code != 200 && r.code != 304) {
    snprintf(err, errLen, "HTTP %d", r.code);
  }
  return r.code;
}

// Copy a JSON string into a fixed buffer, converted to display-safe ASCII.
static void put(char *dst, size_t len, JsonVariantConst v) { sanitizeAscii(v | "", dst, len); }

// Keeps at most MAX_ALERTS entries, replacing the lowest-ranked one when full. The vector is
// reserved before the TLS connection opens and never grows past that, so no large contiguous
// allocation is needed while TLS holds most of the heap. (A burst of 30+ KEV additions in one week
// used to grow it to 64 x 680 B mid-download, fail the allocation and reboot the board.)
// better(a, b) = a ranks above b.
template <typename Better>
static void keepBest(std::vector<Alert> &out, const Alert &a, Better better) {
  if ((int)out.size() < MAX_ALERTS) {
    out.push_back(a);
    return;
  }
  auto worst = out.begin();
  for (auto it = out.begin() + 1; it != out.end(); ++it)
    if (better(*worst, *it)) worst = it;
  if (better(a, *worst)) *worst = a;
}
static bool newerKev(const Alert &a, const Alert &b) { return strcmp(a.date, b.date) > 0; }
static bool betterNvd(const Alert &a, const Alert &b) {
  if (a.watch != b.watch) return a.watch;
  return strcmp(a.date, b.date) > 0;
}

// ArduinoJson reports a stream that stopped mid-element as IncompleteInput: that is the network
// (stall longer than the read timeout, or the server/TLS closed the connection), not bad JSON.
static void parseError(char *err, size_t errLen, DeserializationError de, int parsed) {
  if (de == DeserializationError::IncompleteInput)
    snprintf(err, errLen, "download cut at #%d", parsed);
  else
    snprintf(err, errLen, "parse #%d: %s", parsed, de.c_str());
  Serial.printf("[feed] %s (heap %u, largest %u, RSSI %d)\n", err, ESP.getFreeHeap(),
                heap_caps_get_largest_free_block(MALLOC_CAP_8BIT), WiFi.RSSI());
}

// KEV requiredAction is mostly BOD boilerplate; keep the first clause.
static void shortenAction(char *s) {
  static const char *cuts[] = {", ensuring", " ensuring compliance", ". "};
  for (const char *c : cuts)
    if (char *p = strstr(s, c)) *p = 0;
}

// ------------------------------------------------------------------ KEV

bool pollKev(std::vector<Alert> &out, int &count24h, bool &notModified, char *err, size_t errLen) {
  out.clear();
  out.reserve(MAX_ALERTS);  // before TLS: the only allocation this vector will need
  notModified = false;
  Request r;
  uint32_t t0 = millis();
  int code = openGet(r, KEV_URL, kevLastModified.c_str(), "", err, errLen);
  if (code == 304) {
    notModified = true;
    Serial.println("[kev] 304 Not Modified");
    return true;
  }
  if (code != 200) return false;
  Serial.println("[kev] HTTP 200, streaming catalog...");

  ReadBufferingStream s(r.http.getStream(), 1536);

  // Header fields come before the array in the current schema; tolerate them missing.
  char version[16] = "";
  int expected = -1;
  if (s.findUntil((char *)"\"catalogVersion\"", (char *)"\"vulnerabilities\"")) {
    readStringValue(s, version, sizeof version);
    if (s.findUntil((char *)"\"count\"", (char *)"\"vulnerabilities\"")) {
      s.find(":");
      expected = s.parseInt();
      s.find("\"vulnerabilities\"");
    }
  }
  if (!s.find("[")) {
    snprintf(err, errLen, "no vulnerabilities array");
    return false;
  }

  time_t now = time(nullptr);
  char cutRecent[11], cut24[11];
  localDate(now - KEV_RECENT_DAYS * 86400L, cutRecent);
  localDate(now - 86400L, cut24);

  JsonDocument filter;
  for (const char *k : {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
                        "requiredAction", "dueDate", "knownRansomwareCampaignUse", "forensicTriage"})
    filter[k] = true;

  JsonDocument doc;
  int parsed = 0;
  count24h = 0;
  bool more = peekNonWs(s) != ']';
  while (more) {
    esp_task_wdt_reset();
    if (millis() - t0 > FEED_MAX_SECONDS * 1000UL) {
      snprintf(err, errLen, "timeout after %d entries", parsed);
      return false;
    }
    DeserializationError de = deserializeJson(doc, s, DeserializationOption::Filter(filter));
    if (de) {
      parseError(err, errLen, de, parsed);
      return false;
    }
    parsed++;
    const char *added = doc["dateAdded"] | "";
    if (strcmp(added, cut24) >= 0) count24h++;
    if (strcmp(added, cutRecent) >= 0) {
      Alert a{};
      put(a.id, sizeof a.id, doc["cveID"]);
      put(a.vendor, sizeof a.vendor, doc["vendorProject"]);
      put(a.product, sizeof a.product, doc["product"]);
      put(a.desc, sizeof a.desc, doc["shortDescription"]);
      put(a.action, sizeof a.action, doc["requiredAction"]);
      shortenAction(a.action);
      put(a.date, sizeof a.date, doc["dateAdded"]);
      put(a.due, sizeof a.due, doc["dueDate"]);
      a.cvss = -1;
      a.tier = TIER_RED;
      a.fromKev = true;
      a.ransomware = strcmp(doc["knownRansomwareCampaignUse"] | "", "Known") == 0;
      a.triage = strcmp(doc["forensicTriage"] | "", "Yes") == 0;
      char name[128];
      put(name, sizeof name, doc["vulnerabilityName"]);
      a.watch = watchlistMatch(a.vendor, a.product, name);
      if (a.id[0]) keepBest(out, a, newerKev);  // newest MAX_ALERTS only
    }
    // next element: ',' continues, ']' ends the array
    int c = peekNonWs(s);
    if (c == ',') s.read();
    else if (c == ']') more = false;
    else {
      snprintf(err, errLen, c < 0 ? "connection lost at #%d" : "unexpected '%c'", c < 0 ? parsed : c);
      return false;
    }
  }

  // Never trust a truncated catalog.
  if ((expected > 0 && parsed != expected) || (expected <= 0 && parsed < 500)) {
    snprintf(err, errLen, "incomplete: %d of %d", parsed, expected);
    return false;
  }
  strlcpy(store::kevCatalogVersion, version, sizeof store::kevCatalogVersion);
  kevLastModified = r.http.header("Last-Modified");
  Serial.printf("[kev] catalog %s: %d entries parsed in %lu ms, %u recent, %d in 24h, heap %u\n", version, parsed,
                millis() - t0, out.size(), count24h, ESP.getFreeHeap());
  return true;
}

// ------------------------------------------------------------------ NVD

static bool isMuted(const char *source) {
  for (const char *m : NVD_MUTED_SOURCES)
    if (strcasecmp(source, m) == 0) return true;
  return false;
}

// Picks the CVSS v3.x base score: v3.1 Primary, then any v3.1, then v3.0. (-1 if none)
static float pickCvss3(JsonVariantConst metrics) {
  for (const char *key : {"cvssMetricV31", "cvssMetricV30"}) {
    JsonArrayConst arr = metrics[key];
    float any = -1;
    for (JsonVariantConst m : arr) {
      float s = m["cvssData"]["baseScore"] | -1.0f;
      if (strcmp(m["type"] | "", "Primary") == 0 && s >= 0) return s;
      if (any < 0) any = s;
    }
    if (any >= 0) return any;
  }
  return -1;
}

// Streams an NVD CVE API response. filterMode=true applies the alert rules (min CVSS, muted
// sources); false keeps everything (used for CVSS lookups of KEV entries).
static bool parseNvd(Request &r, std::vector<Alert> &out, int &total, bool filterMode, char *err, size_t errLen) {
  uint32_t t0 = millis();
  ReadBufferingStream s(r.http.getStream(), 1536);
  total = -1;
  if (s.findUntil((char *)"\"totalResults\"", (char *)"\"vulnerabilities\"")) {
    s.find(":");
    total = s.parseInt();
    s.find("\"vulnerabilities\"");
  }
  if (!s.find("[")) {
    snprintf(err, errLen, "no vulnerabilities array");
    return false;
  }

  JsonDocument filter;
  JsonObject f = filter["cve"].to<JsonObject>();
  f["id"] = true;
  f["published"] = true;
  f["sourceIdentifier"] = true;
  f["vulnStatus"] = true;
  f["descriptions"][0]["lang"] = true;
  f["descriptions"][0]["value"] = true;
  for (const char *k : {"cvssMetricV31", "cvssMetricV30"}) {
    f["metrics"][k][0]["type"] = true;
    f["metrics"][k][0]["cvssData"]["baseScore"] = true;
  }
  f["affected"][0]["affectedData"][0]["vendor"] = true;
  f["affected"][0]["affectedData"][0]["product"] = true;

  JsonDocument doc;
  int parsed = 0, kept = 0;
  bool more = peekNonWs(s) != ']';
  while (more) {
    esp_task_wdt_reset();
    if (millis() - t0 > FEED_MAX_SECONDS * 1000UL) {
      snprintf(err, errLen, "timeout after %d entries", parsed);
      return false;
    }
    DeserializationError de = deserializeJson(doc, s, DeserializationOption::Filter(filter));
    if (de) {
      parseError(err, errLen, de, parsed);
      return false;
    }
    parsed++;
    JsonVariantConst cve = doc["cve"];
    Alert a{};
    put(a.id, sizeof a.id, cve["id"]);
    a.cvss = pickCvss3(cve["metrics"]);
    JsonVariantConst ad = cve["affected"][0]["affectedData"][0];
    put(a.vendor, sizeof a.vendor, ad["vendor"]);
    put(a.product, sizeof a.product, ad["product"]);
    for (JsonVariantConst d : cve["descriptions"].as<JsonArrayConst>())
      if (strcmp(d["lang"] | "", "en") == 0) {
        put(a.desc, sizeof a.desc, d["value"]);
        break;
      }
    strlcpy(a.date, cve["published"] | "", sizeof a.date);  // first 10 chars = YYYY-MM-DD
    a.tier = TIER_ORANGE;
    a.fromNvd = true;
    // If NVD has no vendor field yet, let the description decide watchlist hits.
    a.watch = watchlistMatch(a.vendor, a.product, a.vendor[0] ? "" : a.desc);
    const char *src = cve["sourceIdentifier"] | "";
    bool keep = a.id[0] != 0;
    if (filterMode) {
      if (a.cvss >= 0 && a.cvss < NVD_MIN_CVSS) keep = false;
      if (isMuted(src) && !a.watch) keep = false;
      if (strcasecmp(cve["vulnStatus"] | "", "Rejected") == 0) keep = false;
    }
    if (filterMode)
      Serial.printf("[nvd]  %-17s %4.1f %-22.22s %-24.24s %s\n", a.id, a.cvss, src, a.vendor, keep ? "SHOW" : "muted");
    if (keep) {
      if (!a.vendor[0]) strlcpy(a.vendor, src, sizeof a.vendor);  // better than blank
      if (filterMode) keepBest(out, a, betterNvd);  // watchlist hits, then newest
      else out.push_back(a);                         // CVSS lookups: at most 20 IDs, reserved
      kept++;
    }
    int c = peekNonWs(s);
    if (c == ',') s.read();
    else if (c == ']') more = false;
    else {
      snprintf(err, errLen, c < 0 ? "connection lost at #%d" : "unexpected '%c'", c < 0 ? parsed : c);
      return false;
    }
  }
  if (total >= 0 && parsed < total && parsed < 2000) {
    snprintf(err, errLen, "incomplete: %d of %d", parsed, total);
    return false;
  }
  Serial.printf("[nvd] %d results parsed in %lu ms, %d kept, heap %u\n", parsed, millis() - t0, kept,
                ESP.getFreeHeap());
  return true;
}

bool pollNvd(const String &apiKey, std::vector<Alert> &out, int &total24h, char *err, size_t errLen) {
  out.clear();
  out.reserve(MAX_ALERTS);
  time_t now = time(nullptr), start = now - 86400;
  char a[32], b[32];
  struct tm tm;
  strftime(a, sizeof a, "%Y-%m-%dT%H:%M:%S.000Z", gmtime_r(&start, &tm));
  strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S.000Z", gmtime_r(&now, &tm));
  String url = String(NVD_URL) + "?cvssV3Severity=CRITICAL&noRejected&pubStartDate=" + a + "&pubEndDate=" + b;
  Request r;
  if (openGet(r, url, nullptr, apiKey, err, errLen) != 200) return false;
  return parseNvd(r, out, total24h, true, err, errLen);
}

bool lookupCves(const String &apiKey, const std::vector<String> &ids, std::vector<Alert> &out, char *err,
                size_t errLen) {
  out.clear();
  if (ids.empty()) return true;
  out.reserve(ids.size());
  String url = String(NVD_URL) + "?cveIds=";
  for (size_t i = 0; i < ids.size(); i++) url += (i ? "," : "") + ids[i];
  Request r;
  if (openGet(r, url, nullptr, apiKey, err, errLen) != 200) return false;
  int total;
  return parseNvd(r, out, total, false, err, errLen);
}

// ------------------------------------------------------------------ Cyber Centre advisories

// Reads bytes until `end` has been consumed. Stores up to len-1 bytes before it (the rest is
// skipped), NUL-terminated. False on timeout / connection end.
static bool readUntil(Stream &s, const char *end, char *out, size_t len) {
  const size_t m = strlen(end);
  char tail[16] = "";
  size_t total = 0;  // bytes consumed, terminator included
  for (;;) {
    char c;
    if (s.readBytes(&c, 1) != 1) return false;
    if (total < len - 1) out[total] = c;
    total++;
    if (total <= m) tail[total - 1] = c;
    else {
      memmove(tail, tail + 1, m - 1);
      tail[m - 1] = c;
    }
    if (total >= m && memcmp(tail, end, m) == 0) {
      out[min(len - 1, total - m)] = 0;  // content only, truncated to fit
      return true;
    }
  }
}

// Skips forward to whichever of `a` or `b` comes first: 1 = a, 2 = b, 0 = timeout / end.
static int findEither(Stream &s, const char *a, const char *b) {
  const size_t la = strlen(a), lb = strlen(b);
  size_t ma = 0, mb = 0;
  for (;;) {
    char c;
    if (s.readBytes(&c, 1) != 1) return 0;
    ma = (c == a[ma]) ? ma + 1 : (c == a[0] ? 1 : 0);
    mb = (c == b[mb]) ? mb + 1 : (c == b[0] ? 1 : 0);
    if (ma == la) return 1;
    if (mb == lb) return 2;
  }
}

// "2026-12-18T20:34:47Z" -> epoch seconds (UTC). 0 if malformed.
static time_t parseIsoUtc(const char *iso) {
  int y, mo, d, h, mi, se;
  if (sscanf(iso, "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &se) != 6) return 0;
  y -= mo <= 2;  // days from civil (Howard Hinnant)
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  long days = era * 146097L + (long)doe - 719468L;
  return (time_t)(days * 86400L + h * 3600L + mi * 60L + se);
}

// Finds "AL26-031" / "AV26-1279" in a title.
static bool advisoryId(const char *t, char *out, size_t len) {
  for (const char *p = t; *p; p++)
    if (p[0] == 'A' && (p[1] == 'L' || p[1] == 'V') && isdigit((uint8_t)p[2]) && isdigit((uint8_t)p[3]) &&
        p[4] == '-' && isdigit((uint8_t)p[5])) {
      int n = 5;
      while (isdigit((uint8_t)p[n])) n++;
      snprintf(out, len, "%.*s", n, p);
      return true;
    }
  return false;
}

static bool newerAdv(const Alert &a, const Alert &b) {
  if ((a.id[1] == 'L') != (b.id[1] == 'L')) return a.id[1] == 'L';  // critical alerts first
  return a.expires > b.expires;
}

bool pollAdvisories(std::vector<Alert> &out, int &count24h, char *err, size_t errLen) {
  out.clear();
  out.reserve(MAX_ALERTS);
  count24h = 0;
  Request r;
  uint32_t t0 = millis();
  if (openGet(r, ADV_URL, nullptr, "", err, errLen) != 200) return false;
  ReadBufferingStream s(r.http.getStream(), 1536);

  const time_t now = time(nullptr);
  int parsed = 0, total24h = 0;
  for (;;) {
    esp_task_wdt_reset();
    if (millis() - t0 > FEED_MAX_SECONDS * 1000UL) {
      snprintf(err, errLen, "timeout after %d entries", parsed);
      return false;
    }
    int f = findEither(s, "<entry>", "</feed>");
    if (f == 2) break;  // complete document
    if (f == 0) {
      snprintf(err, errLen, "download cut at #%d", parsed);
      return false;
    }
    char link[160], title[224], updated[32];
    if (!s.find((char *)"href=\"") || !readUntil(s, "\"", link, sizeof link) || !s.find((char *)"<title>") ||
        !readUntil(s, "</title>", title, sizeof title) || !s.find((char *)"<updated>") ||
        !readUntil(s, "<", updated, sizeof updated)) {
      snprintf(err, errLen, "download cut at #%d", parsed);
      return false;
    }
    parsed++;

    // Title is usually wrapped in CDATA.
    char *tt = title;
    if (strncmp(tt, "<![CDATA[", 9) == 0) tt += 9;
    if (char *e = strstr(tt, "]]>")) *e = 0;
    time_t ts = parseIsoUtc(updated);
    if (!ts || now - ts > 86400 || ts - now > 3600) continue;  // only the last 24 h
    total24h++;

    Alert a{};
    if (!advisoryId(tt, a.id, sizeof a.id)) continue;
    bool critical = a.id[1] == 'L';  // AL = alert (critical), AV = advisory
    sanitizeAscii(tt, a.desc, sizeof a.desc);
    if (critical) {
      strlcpy(a.vendor, "Cyber Centre", sizeof a.vendor);
      strlcpy(a.product, "Critical alert", sizeof a.product);
    } else {
      // "VMware security advisory (AV26-1279)" -> "VMware"
      const char *e = a.desc;
      while (*e && strncasecmp(e, " security advisory", 18) != 0) e++;
      snprintf(a.vendor, sizeof a.vendor, "%.*s", (int)(e - a.desc), a.desc);
      strlcpy(a.product, "Security advisory", sizeof a.product);
    }
    a.watch = watchlistMatch(critical ? "" : a.vendor, "", a.desc);
    if (!critical && !a.watch) continue;  // AV advisories only for watchlist vendors
    const char *l = link;
    if (strncmp(l, "https://", 8) == 0) l += 8;
    if (strncmp(l, "www.", 4) == 0) l += 4;
    strlcpy(a.action, l, sizeof a.action);
    localDate(ts, a.date);
    a.expires = (uint32_t)(ts + 86400);
    a.cvss = -1;
    a.tier = TIER_ADVISORY;
    a.fromAdv = true;
    keepBest(out, a, newerAdv);
  }
  if (parsed == 0) {
    snprintf(err, errLen, "no entries");
    return false;
  }
  count24h = out.size();
  Serial.printf("[adv] %d entries parsed in %lu ms, %d in 24h, %u shown, heap %u\n", parsed, millis() - t0,
                total24h, out.size(), ESP.getFreeHeap());
  for (auto &a : out) Serial.printf("[adv]  %-10s %s%s\n", a.id, a.watch ? "WATCH " : "", a.desc);
  return true;
}

}  // namespace feeds
