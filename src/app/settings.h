#pragma once
#include <Arduino.h>

// Runtime settings stored in NVS (set from the captive portal or the serial console).
// Values in include/secrets.h, when non-empty, take precedence over NVS.
namespace settings {
void begin();             // also increments the boot counter
String nvdKey();
String timezone();        // POSIX TZ string
String otaPassword();     // empty = network update disabled
uint32_t boots();
void setNvdKey(const String &v);   // "" clears
void setTimezone(const String &v); // "" = config.h default; applied immediately
void setOtaPassword(const String &v);
void applyTimezone();
}  // namespace settings
