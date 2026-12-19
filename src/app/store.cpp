// Alert list (RAM), dedupe ring + high-water marks (NVS), shared feed status.
#include <Preferences.h>
#include <nvs.h>
#include <algorithm>

#include "config.h"
#include "model.h"

namespace store {

FeedStatus kev, nvd, adv;
char kevCatalogVersion[16] = "";

static SemaphoreHandle_t mtx;
static std::vector<Alert> alerts;
static volatile uint32_t ver = 1;
static Preferences prefs;

// Dedupe ring of recently seen keys: 'K'+CVE for KEV, 'N'+CVE for NVD. Persisted in NVS so a
// reboot never re-alerts. Only entries that passed the display filter are stored, so 200 slots
// cover well over a week of traffic; KEV additionally uses a dateAdded high-water mark.
// Sized for the 20 KB NVS partition it shares with the Wi-Fi stack: NVS needs room for a second
// copy while rewriting a blob. 'K'/'N' + CVE-YYYY-NNNNNNN fits in 20 bytes.
static constexpr int SEEN_SLOTS = 160;
static constexpr int SEEN_LEN = 20;
static char seen[SEEN_SLOTS][SEEN_LEN];
static uint16_t seenHead = 0;
static bool seenDirty = false;
static bool seededKev = false, seededNvd = false, seededAdv = false;
static char kevHW[11] = "";

// Unacknowledged alert IDs, persisted so a reboot (power cut, watchdog, OTA) never silently
// swallows an alert you have not seen yet.
static char pending[MAX_ALERTS][SEEN_LEN];
static bool isPending(const char *id) {
  for (auto &p : pending)
    if (p[0] && strcmp(p, id) == 0) return true;
  return false;
}
static void savePending() {
  char next[MAX_ALERTS][SEEN_LEN];
  memset(next, 0, sizeof next);
  int n = 0;
  for (auto &a : alerts)
    if (!a.acked && !strstr(a.id, "-TEST-") && n < MAX_ALERTS) strlcpy(next[n++], a.id, SEEN_LEN);
  if (memcmp(next, pending, sizeof next) != 0) {
    memcpy(pending, next, sizeof next);
    prefs.putBytes("pend", pending, sizeof pending);
  }
}

void lock() { xSemaphoreTakeRecursive(mtx, portMAX_DELAY); }
void unlock() { xSemaphoreGiveRecursive(mtx); }

void begin() {
  mtx = xSemaphoreCreateRecursiveMutex();
  {  // one-time cleanup of the pre-release namespace (frees ~5 KB of NVS)
    Preferences legacy;
    if (legacy.begin("cvealert", false)) {
      legacy.clear();
      legacy.end();
    }
  }
  memset(seen, 0, sizeof seen);
  prefs.begin("beacon", false);
  if (prefs.isKey("seen") && prefs.getBytesLength("seen") == sizeof seen) prefs.getBytes("seen", seen, sizeof seen);
  seenHead = prefs.getUShort("seenHead", 0) % SEEN_SLOTS;
  seededKev = prefs.getBool("seedK", false);
  seededNvd = prefs.getBool("seedN", false);
  seededAdv = prefs.getBool("seedA", false);
  if (prefs.isKey("kevHW")) prefs.getString("kevHW", kevHW, sizeof kevHW);
  memset(pending, 0, sizeof pending);
  {  // accept a blob written with a different MAX_ALERTS (e.g. 30 before v1.1): keep the first ones
    size_t plen = prefs.isKey("pend") ? prefs.getBytesLength("pend") : 0;
    char old[64][SEEN_LEN];  // 1.3 KB of stack, setup only
    if (plen && plen % SEEN_LEN == 0 && plen <= sizeof old && prefs.getBytes("pend", old, plen) == plen)
      memcpy(pending, old, min(plen, sizeof pending));
    for (auto &p : pending) p[SEEN_LEN - 1] = 0;
  }
  alerts.reserve(MAX_ALERTS + 1);  // fixed capacity from boot; the list never grows past it
  int np = 0;
  for (auto &p : pending) np += p[0] != 0;
  if (np) Serial.printf("[store] %d unacknowledged alert(s) restored from before reboot\n", np);
  int n = 0;
  for (auto &s : seen) n += s[0] != 0;
  if (n == 0 && (seededKev || seededNvd || seededAdv)) {
    // History lost or unreadable (e.g. NVS corruption, format change): re-seed silently rather
    // than raising an alert storm for everything currently in the feeds.
    seededKev = seededNvd = seededAdv = false;
    Serial.println("[store] dedupe history empty -> next sync re-seeds silently");
  }
  nvs_stats_t st;
  if (nvs_get_stats(nullptr, &st) == ESP_OK)
    Serial.printf("[store] NVS entries used %u / %u (free %u)\n", st.used_entries, st.total_entries, st.free_entries);
  Serial.printf("[store] %d seen IDs restored, KEV high-water '%s', seeded kev=%d nvd=%d\n", n, kevHW,
                seededKev, seededNvd);
}

static bool isSeen(const char *key) {
  for (auto &s : seen)
    if (s[0] && strcmp(s, key) == 0) return true;
  return false;
}

static void markSeen(const char *key) {
  if (isSeen(key)) return;
  strlcpy(seen[seenHead], key, SEEN_LEN);
  seenHead = (seenHead + 1) % SEEN_SLOTS;
  seenDirty = true;
}

static void persist() {
  if (seenDirty) {
    prefs.putBytes("seen", seen, sizeof seen);
    prefs.putUShort("seenHead", seenHead);
    seenDirty = false;
  }
}

// Display order: unacknowledged first, then newest first; same day: KEV before NVD, watchlist first.
static bool before(const Alert &a, const Alert &b) {
  if (a.acked != b.acked) return !a.acked;
  int d = strcmp(a.date, b.date);
  if (d) return d > 0;
  if (a.tier != b.tier) return a.tier > b.tier;
  if (a.watch != b.watch) return a.watch;
  return strcmp(a.id, b.id) > 0;
}

// Frees one slot for `in` when the list is full, evicting the lowest-ranked acknowledged entry
// (else the lowest overall). Returns false when `in` is acknowledged and ranks below that entry,
// i.e. it should simply not be added. Unacknowledged alerts are never dropped this way.
static bool makeRoomFor(const Alert &in) {
  if ((int)alerts.size() < MAX_ALERTS) return true;
  std::stable_sort(alerts.begin(), alerts.end(), before);
  auto it = std::find_if(alerts.rbegin(), alerts.rend(), [](const Alert &a) { return a.acked; });
  auto victim = it != alerts.rend() ? std::next(it).base() : alerts.end() - 1;
  if (in.acked && !before(in, *victim)) return false;
  alerts.erase(victim);
  return true;
}

static void dropUnreported() {
  alerts.erase(std::remove_if(alerts.begin(), alerts.end(),
                              [](const Alert &a) { return a.acked && !a.fromKev && !a.fromNvd && !a.fromAdv; }),
               alerts.end());
}

static Alert *find(const char *id) {
  for (auto &a : alerts)
    if (strcmp(a.id, id) == 0) return &a;
  return nullptr;
}

static bool &fromFlag(Alert &a, Feed f) { return f == FEED_KEV ? a.fromKev : f == FEED_NVD ? a.fromNvd : a.fromAdv; }
static bool &seededFlag(Feed f) { return f == FEED_KEV ? seededKev : f == FEED_NVD ? seededNvd : seededAdv; }
static const char *feedName(Feed f) { return f == FEED_KEV ? "KEV" : f == FEED_NVD ? "NVD" : "advisory"; }

// Advisories live for 24 h only, acknowledged or not: nothing older is kept.
static int removeAdvisories(bool (*gone)(const Alert &, time_t), time_t now) {
  size_t before = alerts.size();
  alerts.erase(std::remove_if(alerts.begin(), alerts.end(),
                              [&](const Alert &a) { return a.tier == TIER_ADVISORY && gone(a, now); }),
               alerts.end());
  return before - alerts.size();
}

void expireAdvisories(time_t now) {
  lock();
  if (removeAdvisories([](const Alert &a, time_t t) { return a.expires && (time_t)a.expires <= t; }, now)) {
    savePending();
    ver++;
  }
  unlock();
}

int mergeResults(std::vector<Alert> &incoming, Feed feed) {
  lock();
  const bool feedKev = feed == FEED_KEV;
  bool seeded = seededFlag(feed);
  int fresh = 0;

  // Entries of this feed that the feed no longer reports lose their flag.
  for (auto &a : alerts) {
    bool reported = std::any_of(incoming.begin(), incoming.end(),
                                [&](const Alert &x) { return strcmp(x.id, a.id) == 0; });
    if (!reported) fromFlag(a, feed) = false;
  }
  if (feed == FEED_ADV)  // fell out of the 24 h window: remove even if unacknowledged
    removeAdvisories([](const Alert &a, time_t) { return !a.fromAdv; }, 0);
  dropUnreported();  // free their slots before adding anything

  char newHW[11];
  strlcpy(newHW, kevHW, sizeof newHW);
  for (auto &in : incoming) {
    char key[SEEN_LEN];
    snprintf(key, sizeof key, "%c%.17s", feedKev ? 'K' : feed == FEED_NVD ? 'N' : 'A', in.id);
    // KEV: anything older than the newest dateAdded we have already processed is not "new",
    // even if it fell out of the dedupe ring.
    bool isNew = seeded && !isSeen(key) && (!feedKev || strcmp(in.date, kevHW) >= 0);
    markSeen(key);
    if (feedKev && strcmp(in.date, newHW) > 0) strlcpy(newHW, in.date, sizeof newHW);

    Alert *ex = find(in.id);
    if (ex) {
      if (feedKev) {
        Tier oldTier = ex->tier;
        float cvss = ex->cvss;
        uint8_t tries = ex->cvssTries;
        bool acked = ex->acked, fromNvd = ex->fromNvd;
        *ex = in;
        ex->fromNvd = fromNvd;
        ex->cvss = cvss >= 0 ? cvss : in.cvss;
        ex->cvssTries = tries;
        ex->acked = acked && !(isNew && oldTier < TIER_RED);  // NVD item escalated into KEV
      } else if (feed == FEED_ADV) {
        ex->fromAdv = true;
        ex->expires = in.expires;  // an update moves the 24 h window
        strlcpy(ex->desc, in.desc, sizeof ex->desc);
      } else {
        ex->fromNvd = true;
        if (in.cvss >= 0) ex->cvss = in.cvss;
        if (!ex->desc[0]) strlcpy(ex->desc, in.desc, sizeof ex->desc);
        if (in.watch) ex->watch = true;
      }
      if (!ex->acked && isNew) fresh++;
    } else {
      bool restore = isPending(in.id);  // was unacknowledged when the device last rebooted
      in.acked = !isNew && !restore;
      if (!makeRoomFor(in)) continue;  // older than all 24 kept entries and already seen
      if (isNew) fresh++;
      alerts.push_back(in);
    }
  }
  if (feedKev && strcmp(newHW, kevHW) != 0) {
    strlcpy(kevHW, newHW, sizeof kevHW);
    prefs.putString("kevHW", kevHW);
  }

  dropUnreported();
  std::stable_sort(alerts.begin(), alerts.end(), before);
  while ((int)alerts.size() > MAX_ALERTS) {
    // evict the lowest-priority acknowledged entry, else the lowest overall
    auto it = std::find_if(alerts.rbegin(), alerts.rend(), [](const Alert &a) { return a.acked; });
    alerts.erase(it != alerts.rend() ? std::next(it).base() : alerts.end() - 1);
  }

  if (!seeded) {
    prefs.putBool(feedKev ? "seedK" : feed == FEED_NVD ? "seedN" : "seedA", true);
    seededFlag(feed) = true;
    Serial.printf("[store] first %s sync: %u entries recorded silently (no alert storm)\n", feedName(feed),
                  incoming.size());
  }
  persist();
  savePending();
  ver++;
  unlock();
  return fresh;
}

std::vector<String> kevIdsNeedingCvss(size_t max) {
  std::vector<String> ids;
  lock();
  for (auto &a : alerts)
    if (a.fromKev && a.cvss < 0 && a.cvssTries < 3 && ids.size() < max) {
      ids.push_back(a.id);
      a.cvssTries++;
    }
  unlock();
  return ids;
}

void applyCvss(const std::vector<Alert> &scored, const std::vector<String> &asked) {
  lock();
  for (auto &s : scored)
    if (Alert *a = find(s.id)) {
      if (s.cvss >= 0) a->cvss = s.cvss;
      if (!a->desc[0]) strlcpy(a->desc, s.desc, sizeof a->desc);
    }
  ver++;
  unlock();
}

void injectTest(Tier t) {
  Alert a{};
  snprintf(a.id, sizeof a.id, "%s-TEST-%04lu", t == TIER_ADVISORY ? "AL26" : "CVE",
           (unsigned long)(millis() / 1000 % 10000));
  strlcpy(a.vendor, "TEST", sizeof a.vendor);
  strlcpy(a.product,
          t == TIER_RED ? "Synthetic KEV alert" : t == TIER_ORANGE ? "Synthetic critical CVE" : "Synthetic cyber alert",
          sizeof a.product);
  strlcpy(a.desc,
          "This is a synthetic alert injected from the serial console to verify the LED, banner and "
          "acknowledge flow. It is not stored in the dedupe history and disappears after the next poll "
          "once acknowledged.",
          sizeof a.desc);
  time_t now = time(nullptr);
  struct tm tm;
  localtime_r(&now, &tm);
  strftime(a.date, sizeof a.date, "%Y-%m-%d", &tm);
  now += 3 * 86400;
  localtime_r(&now, &tm);
  strftime(a.due, sizeof a.due, "%Y-%m-%d", &tm);
  strlcpy(a.action, "Apply mitigations per vendor instructions", sizeof a.action);
  a.tier = t;
  a.cvss = t == TIER_RED ? 9.8f : t == TIER_ORANGE ? 9.1f : -1;
  if (t == TIER_ADVISORY) {
    a.expires = time(nullptr) + 120;  // short, so the 24 h expiry path can be watched in 2 minutes
    strlcpy(a.action, "cyber.gc.ca/en/alerts-advisories", sizeof a.action);
  }
  // fromKev/fromNvd/fromAdv stay false: the next poll of any feed drops it once acknowledged
  a.triage = a.ransomware = t == TIER_RED;
  a.watch = true;
  lock();
  alerts.insert(alerts.begin(), a);
  std::stable_sort(alerts.begin(), alerts.end(), before);
  if ((int)alerts.size() > MAX_ALERTS) alerts.pop_back();
  ver++;
  unlock();
}

void ackAll() {
  lock();
  bool any = false;
  for (auto &a : alerts)
    if (!a.acked) a.acked = any = true;
  if (any) {
    std::stable_sort(alerts.begin(), alerts.end(), before);
    savePending();
    ver++;
  }
  unlock();
}

int count() {
  lock();
  int n = alerts.size();
  unlock();
  return n;
}

bool get(int i, Alert &out) {
  lock();
  bool ok = i >= 0 && i < (int)alerts.size();
  if (ok) out = alerts[i];
  unlock();
  return ok;
}

int unackedCount(Tier t) {
  lock();
  int n = 0;
  for (auto &a : alerts) n += (!a.acked && a.tier == t);
  unlock();
  return n;
}

uint32_t version() { return ver; }
void bump() { ver++; }

String kevHighWater() {
  lock();
  String s = kevHW;
  unlock();
  return s;
}

}  // namespace store

// ------------------------------------------------------------- util

void sanitizeAscii(const char *in, char *out, size_t outLen) {
  // Latin-1 supplement U+00C0..U+00FF without accents
  static const char latin1[] = "AAAAAAACEEEEIIIIDNOOOOOxOUUUUYPsaaaaaaaceeeeiiiidnooooo/ouuuuypy";
  size_t o = 0;
  auto put = [&](char c) {
    if (o + 1 >= outLen) return;
    if (c == ' ' && (o == 0 || out[o - 1] == ' ')) return;  // collapse whitespace
    out[o++] = c;
  };
  const uint8_t *p = (const uint8_t *)in;
  while (*p && o + 1 < outLen) {
    uint32_t cp;
    int n;
    if (*p < 0x80) { cp = *p; n = 1; }
    else if ((*p & 0xE0) == 0xC0) { cp = *p & 0x1F; n = 2; }
    else if ((*p & 0xF0) == 0xE0) { cp = *p & 0x0F; n = 3; }
    else if ((*p & 0xF8) == 0xF0) { cp = *p & 0x07; n = 4; }
    else { p++; continue; }
    int k = 1;
    for (; k < n && (p[k] & 0xC0) == 0x80; k++) cp = (cp << 6) | (p[k] & 0x3F);
    p += k;
    if (k < n) continue;  // truncated sequence
    if (cp < 0x20 || cp == 0x7F) put(' ');
    else if (cp < 0x7F) put((char)cp);
    else if (cp == 0xA0 || cp == 0x2002 || cp == 0x2003 || cp == 0x2009) put(' ');
    else if (cp >= 0xC0 && cp <= 0xFF) put(latin1[cp - 0xC0]);
    else if (cp == 0x2018 || cp == 0x2019 || cp == 0x201B || cp == 0x2032) put('\'');
    else if (cp == 0x201C || cp == 0x201D || cp == 0x2033) put('"');
    else if (cp >= 0x2010 && cp <= 0x2015) put('-');
    else if (cp == 0x2212) put('-');
    else if (cp == 0x2026) { put('.'); put('.'); put('.'); }
    else if (cp == 0x2022 || cp == 0xB7) put('*');
    else put('?');
  }
  while (o && out[o - 1] == ' ') o--;
  out[o] = 0;
}

static bool containsNoCase(const char *hay, const char *needle) {
  size_t n = strlen(needle);
  if (!n) return false;
  for (; *hay; hay++)
    if (strncasecmp(hay, needle, n) == 0) return true;
  return false;
}

bool watchlistMatch(const char *vendor, const char *product, const char *extra) {
  char buf[256];
  snprintf(buf, sizeof buf, "%s %s %s", vendor ? vendor : "", product ? product : "", extra ? extra : "");
  for (const char *w : WATCHLIST)
    if (containsNoCase(buf, w)) return true;
  return false;
}
