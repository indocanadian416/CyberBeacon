#pragma once
// On-chip temperature of the ESP32 (die temperature, not room temperature).
namespace temp {
void sample();        // call about once a minute (cheap, a few microseconds)
bool valid();         // false until the first good reading, or if the chip has no working sensor
float celsius();      // smoothed value; only meaningful when valid()
}  // namespace temp
