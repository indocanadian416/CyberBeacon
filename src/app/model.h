#pragma once
#include <Arduino.h>
#include <time.h>
#include <vector>

enum Tier : uint8_t { TIER_NONE = 0, TIER_ORANGE = 1, TIER_RED = 2 };

struct Alert {
  char id[24];          // CVE-2026-136858 (6+ digit IDs exist)
  char vendor[40];
  char product[56];
  char desc[320];
  char action[200];     // KEV requiredAction
  char date[11];        // KEV dateAdded or NVD published, YYYY-MM-DD
  char due[11];         // KEV dueDate
  float cvss;           // < 0 = unknown
  Tier tier;
  bool fromKev, fromNvd;
  bool ransomware;      // KEV knownRansomwareCampaignUse == "Known"
  bool triage;          // KEV forensicTriage == "Yes" (CISA requires forensic triage)
  bool watch;           // watchlist match
  bool acked;
  uint8_t cvssTries;    // NVD CVSS lookups attempted for KEV entries
};

struct FeedStatus {
  bool everOk = false;
  bool lastOk = false;
  time_t lastAttempt = 0;
  time_t lastSuccess = 0;
  int count24h = -1;        // -1 = unknown
  char detail[48] = "not polled yet";
};

// ------------------------------------------------------------- store.cpp
namespace store {
void begin();
void lock();
void unlock();

// Merge one feed's results. `feedKev` says which feed produced them, so entries from that feed
// that are no longer reported (and already acknowledged) can be dropped. Returns number of NEW alerts.
int mergeResults(std::vector<Alert> &incoming, bool feedKev);
// Apply CVSS scores looked up for KEV entries.
void applyCvss(const std::vector<Alert> &scored, const std::vector<String> &asked);
std::vector<String> kevIdsNeedingCvss(size_t max);

void ackAll();
void injectTest(Tier t);           // synthetic unacknowledged alert (serial 'test red|orange')
int count();
bool get(int index, Alert &out);   // sorted order
int unackedCount(Tier t);
uint32_t version();                // bumps on any change, for UI redraw
void bump();                       // signal a status change (feed status edited by caller)

String kevHighWater();             // newest KEV dateAdded seen (YYYY-MM-DD)

extern FeedStatus kev, nvd;
extern char kevCatalogVersion[16];
}  // namespace store

// ------------------------------------------------------------- util
void sanitizeAscii(const char *in, char *out, size_t outLen);  // UTF-8 -> printable ASCII
bool watchlistMatch(const char *vendor, const char *product, const char *extra);
