#include "settings.h"

#include <Preferences.h>

#include "config.h"

#if __has_include("secrets.h")
#include "secrets.h"
#else
#include "secrets.example.h"  // builds from a fresh clone; then the portal is used
#endif
#ifndef OTA_PASSWORD
#define OTA_PASSWORD ""
#endif

namespace settings {

static SemaphoreHandle_t mtx;
static String nvd, tz, ota;
static uint32_t bootCount = 0;

static String get(Preferences &p, const char *k) { return p.isKey(k) ? p.getString(k, "") : String(); }

void begin() {
  mtx = xSemaphoreCreateMutex();
  Preferences p;
  p.begin("cfg", false);
  nvd = get(p, "nvdkey");
  tz = get(p, "tz");
  ota = get(p, "otapass");
  bootCount = p.getUInt("boots", 0) + 1;
  p.putUInt("boots", bootCount);
  p.end();
}

static void put(const char *k, const String &v, String &cache) {
  Preferences p;
  p.begin("cfg", false);
  if (v.length()) p.putString(k, v);
  else p.remove(k);
  p.end();
  xSemaphoreTake(mtx, portMAX_DELAY);
  cache = v;
  xSemaphoreGive(mtx);
}

static String read(const String &cache) {
  xSemaphoreTake(mtx, portMAX_DELAY);
  String v = cache;
  xSemaphoreGive(mtx);
  return v;
}

String nvdKey() { return strlen(NVD_API_KEY) ? String(NVD_API_KEY) : read(nvd); }
String timezone() {
  String v = read(tz);
  return v.length() ? v : String(TZ_INFO);
}
String otaPassword() { return strlen(OTA_PASSWORD) ? String(OTA_PASSWORD) : read(ota); }
uint32_t boots() { return bootCount; }

void setNvdKey(const String &v) { put("nvdkey", v, nvd); }
void setOtaPassword(const String &v) { put("otapass", v, ota); }
void setTimezone(const String &v) {
  put("tz", v, tz);
  applyTimezone();
}

void applyTimezone() {
  setenv("TZ", timezone().c_str(), 1);
  tzset();
}

}  // namespace settings
