#!/usr/bin/env bash
# Upload a firmware image to a CyberBeacon over Wi-Fi (HTTP Digest auth; password never on disk).
#   CYBERBEACON_OTA_PASSWORD   required (set on the device in the portal or via serial `otapass`)
#   CYBERBEACON_HOST           optional, default cyberbeacon.local
# Usage: tools/ota_upload.sh .pio/build/cyd/firmware.bin     (or: pio run -e cyd_ota -t upload)
set -euo pipefail
bin="${1:?usage: $0 firmware.bin}"
host="${CYBERBEACON_HOST:-cyberbeacon.local}"
: "${CYBERBEACON_OTA_PASSWORD:?set CYBERBEACON_OTA_PASSWORD}"
echo "Uploading $bin ($(stat -c%s "$bin" 2>/dev/null || stat -f%z "$bin") bytes) to http://$host/update ..."
# Password goes to curl on stdin via a config line, so it does not show up in `ps`.
printf 'user = "admin:%s"\n' "$CYBERBEACON_OTA_PASSWORD" |
  curl --fail --show-error --progress-bar --digest --config - --max-time 180 -F "firmware=@$bin" "http://$host/update"
echo "Done. The device reboots, then verifies the new image on its first successful feed poll"
echo "(it rolls back automatically if the new firmware crashes before that)."
