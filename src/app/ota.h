#pragma once
#include <Arduino.h>

// Network firmware update over HTTP with Digest authentication.
//   curl --digest -u admin:<password> -F firmware=@firmware.bin http://<ip>/update
// Disabled (no listening socket at all) until an OTA password is configured.
namespace ota {
using StatusFn = String (*)();
void begin(StatusFn statusJson);  // call after Wi-Fi is up; safe to call again after the password changes
void handle();                    // call from loop()
bool active();                    // an upload is in progress (poll task pauses)
// New images boot in "pending verify" state; call once the firmware has proven itself (first
// successful feed poll). If it crashes/reboots before that, the bootloader rolls back.
void markHealthy();
const char *imageState();
}  // namespace ota
