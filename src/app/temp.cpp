// ESP32 internal temperature sensor. The CYD has no dedicated temperature sensor, but the
// ESP32 die has one. It reads the chip, which runs well above room temperature, so it is
// shown as "chip" temperature: useful to spot overheating (e.g. the board in direct sun or
// in a closed enclosure), which can cause Wi-Fi dropouts and resets.
//
// Some ESP32 revisions have the sensor disabled: they always return the raw value 128
// (= 53.3 C). Those chips are detected and the reading is hidden instead of faked.
#include "temp.h"

#include <Arduino.h>
#include <math.h>

namespace temp {

static float smoothed = NAN;
static int samples = 0, stuckSamples = 0;
static bool noSensor = false;

void sample() {
  if (noSensor) return;
  float c = temperatureRead();
  if (isnan(c) || c < -20 || c > 125) return;  // ignore glitches
  samples++;
  if (fabsf(c - 53.33f) < 0.05f) stuckSamples++;
  if (samples >= 8 && stuckSamples == samples) {  // never moved off the "no sensor" value
    noSensor = true;
    smoothed = NAN;
    Serial.println("[temp] this ESP32 has no working internal temperature sensor; hiding it");
    return;
  }
  smoothed = isnan(smoothed) ? c : smoothed * 0.75f + c * 0.25f;  // the raw value is noisy (1 F steps)
}

bool valid() { return !noSensor && !isnan(smoothed); }
float celsius() { return smoothed; }

}  // namespace temp
