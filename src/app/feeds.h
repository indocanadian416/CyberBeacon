#pragma once
#include "model.h"

namespace feeds {
// Each returns true when the feed was fetched AND fully parsed. On failure `err` explains why
// (shown on screen as "feed unavailable"); `out` must then be ignored.
// KEV: entries added in the last KEV_RECENT_DAYS. notModified=true on HTTP 304 (no changes).
bool pollKev(std::vector<Alert> &out, int &count24h, bool &notModified, char *err, size_t errLen);
// NVD: CRITICAL CVEs published in the last 24 h that pass the display filter.
bool pollNvd(const String &apiKey, std::vector<Alert> &out, int &total24h, char *err, size_t errLen);
// NVD lookup of specific CVE IDs (for CVSS of KEV entries).
bool lookupCves(const String &apiKey, const std::vector<String> &ids, std::vector<Alert> &out, char *err,
                size_t errLen);
// Canadian Centre for Cyber Security: critical alerts (AL) and watchlist advisories (AV) updated
// in the last 24 h. count24h = how many are shown.
bool pollAdvisories(std::vector<Alert> &out, int &count24h, char *err, size_t errLen);
void forgetEtag();  // force the next KEV poll to download the full catalog
extern volatile bool simulateFailure;  // serial 'simfail on|off': exercise the feed-failure UI
}  // namespace feeds
