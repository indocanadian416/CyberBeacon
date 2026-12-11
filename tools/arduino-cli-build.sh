#!/usr/bin/env bash
# Build (and optionally flash) CyberBeacon with arduino-cli instead of PlatformIO.
#   tools/arduino-cli-build.sh [ili9341|st7789] [serial-port]
# Prerequisites (once):
#   arduino-cli config add board_manager.additional_urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
#   arduino-cli core update-index && arduino-cli core install esp32:esp32@2.0.17
#   arduino-cli lib install "TFT_eSPI@2.5.43" "ArduinoJson@7.4.3" "StreamUtils@1.9.2" "WiFiManager@2.0.17" "XPT2046_Touchscreen@1.4"
# The TFT_eSPI flags below mirror platformio.ini; keep them in sync.
set -euo pipefail
variant="${1:-ili9341}"
port="${2:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
build="$root/.arduino-build"
sketch="$build/CyberBeacon"

case "$variant" in
  ili9341) panel="-DILI9341_2_DRIVER=1" ;;
  st7789) panel="-DST7789_DRIVER=1 -DTFT_INVERSION_OFF=1 -DTFT_RGB_ORDER=TFT_RGB" ;;
  *) echo "usage: $0 [ili9341|st7789] [port]" >&2; exit 2 ;;
esac

version="$(git -C "$root" describe --tags --always --dirty 2>/dev/null || echo dev)"
flags="-DUSER_SETUP_LOADED=1 -DTFT_WIDTH=240 -DTFT_HEIGHT=320 -DTFT_MISO=12 -DTFT_MOSI=13 -DTFT_SCLK=14 \
-DTFT_CS=15 -DTFT_DC=2 -DTFT_RST=-1 -DTFT_BL=21 -DTFT_BACKLIGHT_ON=HIGH -DUSE_HSPI_PORT=1 \
-DSPI_FREQUENCY=55000000 -DSPI_READ_FREQUENCY=20000000 -DSPI_TOUCH_FREQUENCY=2500000 \
-DLOAD_GLCD=1 -DLOAD_FONT2=1 -DLOAD_FONT4=1 -DLOAD_FONT6=1 -DLOAD_FONT7=1 -DLOAD_GFXFF=1 -DSMOOTH_FONT=1 \
$panel"

# Assemble a flat sketch folder: Arduino wants <name>/<name>.ino plus sources beside it.
rm -rf "$build"
mkdir -p "$sketch"
cp "$root"/src/app/*.cpp "$root"/src/app/*.h "$root"/include/*.h "$sketch"/
rm -f "$sketch/secrets.h"
[ -f "$root/include/secrets.h" ] && cp "$root/include/secrets.h" "$sketch/"
printf '#pragma once\n#define FIRMWARE_VERSION "%s"\n' "$version" > "$sketch/version.h"
printf '// CyberBeacon: sources live in src/app (see main.cpp). This file exists for arduino-cli.\n' > "$sketch/CyberBeacon.ino"

fqbn="esp32:esp32:esp32:PartitionScheme=min_spiffs,FlashSize=4M,DebugLevel=error"
echo "CyberBeacon $version, panel $variant"
arduino-cli compile --fqbn "$fqbn" \
  --build-property "compiler.cpp.extra_flags=$flags" \
  --build-property "compiler.c.extra_flags=$flags" \
  --output-dir "$build/out" "$sketch"

if [ -n "$port" ]; then
  arduino-cli upload --fqbn "$fqbn" -p "$port" --input-dir "$build/out" "$sketch"
fi
echo "Firmware: $build/out/CyberBeacon.ino.bin"
