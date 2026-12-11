#pragma once
#include <Arduino.h>

namespace net {
using PortalScreen = void (*)(const char *apName, const char *apPassword);
// Connects to Wi-Fi: secrets.h credentials first (if any), then saved credentials, else opens the
// WiFiManager captive portal. forcePortal opens the portal unconditionally (hold screen at boot).
void begin(bool forcePortal, PortalScreen showPortal);
// Call regularly from the poll task. Reconnects with exponential backoff; true when online.
bool ensureConnected();
bool timeValid();
String nvdApiKey();
int rssi();
}  // namespace net
