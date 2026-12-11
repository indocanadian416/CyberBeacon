#include "ota.h"

#include <Update.h>
#include <WebServer.h>
#include <esp_ota_ops.h>
#include <esp_task_wdt.h>

#include "config.h"
#include "settings.h"
#include "ui.h"

// Keep a freshly flashed OTA image in PENDING_VERIFY until markHealthy() (Arduino core hook).
extern "C" bool verifyRollbackLater() { return true; }

namespace ota {

static WebServer *server = nullptr;
static StatusFn statusFn = nullptr;
static volatile bool uploading = false;
static bool authorized = false, finished = false;
static String failure;
static int lastPct = -1;

bool active() { return uploading; }

static bool digestOk() {
  String pw = settings::otaPassword();
  if (pw.length() < 8) return false;
  // Refuse Basic auth: it would send the password in clear text over the LAN.
  if (!server->header("Authorization").startsWith("Digest")) return false;
  return server->authenticate("admin", pw.c_str());
}

static void resetRequest() {
  authorized = finished = false;
  failure = "";
  lastPct = -1;
}

static void onUpdateDone() {
  if (!authorized) {
    resetRequest();
    return server->requestAuthentication(DIGEST_AUTH, "CyberBeacon");
  }
  bool ok = finished && !Update.hasError();
  server->send(ok ? 200 : 500, "text/plain",
               ok ? "OK: firmware written, rebooting\n" : "FAILED: " + failure + "\n");
  Serial.printf("[ota] %s\n", ok ? "update written, rebooting into new image" : failure.c_str());
  resetRequest();
  if (ok) {
    delay(800);
    ESP.restart();
  }
  uploading = false;
}

static void onUpload() {
  // Arduino-ESP32 2.x also calls this for NON-multipart POST bodies ("raw" mode), where
  // server->upload() is a null reference. curl's first Digest-auth probe is such a request, and
  // so is any stray POST on the LAN, so check the content type before touching upload().
  if (!server->header("Content-Type").startsWith("multipart/form-data")) return;
  HTTPUpload &up = server->upload();
  switch (up.status) {
    case UPLOAD_FILE_START:
      authorized = digestOk();
      if (!authorized) {
        Serial.println("[ota] rejected unauthenticated upload");
        return;
      }
      uploading = true;
      Serial.printf("[ota] receiving %s ...\n", up.filename.c_str());
      ui::otaProgress(0, "Receiving update");
      if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) failure = Update.errorString();
      break;
    case UPLOAD_FILE_WRITE:
      esp_task_wdt_reset();
      if (!authorized || failure.length()) return;
      if (Update.write(up.buf, up.currentSize) != up.currentSize) failure = Update.errorString();
      else {
        // app partition size is the upper bound; good enough for a progress bar
        int pct = min<int>(99, (int)(Update.progress() * 100 / 1300000));
        if (pct / 5 != lastPct / 5) ui::otaProgress(pct, "Receiving update");
        lastPct = pct;
      }
      break;
    case UPLOAD_FILE_END:
      if (!authorized) return;
      if (!failure.length()) {
        if (Update.end(true)) {  // verifies the image (magic, SHA-256) and sets it as boot partition
          finished = true;
          ui::otaProgress(100, "Update OK - rebooting");
          Serial.printf("[ota] %u bytes OK\n", up.totalSize);
        } else {
          failure = Update.errorString();
        }
      }
      if (failure.length()) ui::otaProgress(-1, failure.c_str());
      break;
    case UPLOAD_FILE_ABORTED:
      if (authorized) {
        Update.abort();
        failure = "upload aborted";
        ui::otaProgress(-1, "Update aborted");
      }
      uploading = false;
      break;
  }
}

void begin(StatusFn fn) {
  statusFn = fn;
  bool enabled = settings::otaPassword().length() >= 8;
  if (!enabled) {
    if (server) {
      server->stop();
      delete server;
      server = nullptr;
    }
    Serial.println("[ota] network update disabled (no OTA password set)");
    return;
  }
  if (server) return;  // already running; the password is read per request
  server = new WebServer(80);
  static const char *hdrs[] = {"Content-Type"};  // Authorization is always collected
  server->collectHeaders(hdrs, 1);
  server->on("/update", HTTP_POST, onUpdateDone, onUpload);
  server->on("/status", HTTP_GET, []() {
    if (!digestOk()) return server->requestAuthentication(DIGEST_AUTH, "CyberBeacon");
    server->send(200, "application/json", statusFn ? statusFn() : String("{}"));
  });
  server->onNotFound([]() { server->send(404, "text/plain", "CyberBeacon\n"); });
  server->begin();
  Serial.println("[ota] network update enabled: POST /update (HTTP Digest auth, user 'admin')");
}

void handle() {
  if (server) server->handleClient();
}

const char *imageState() {
  esp_ota_img_states_t st;
  if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) != ESP_OK) return "factory/usb";
  switch (st) {
    case ESP_OTA_IMG_PENDING_VERIFY: return "pending-verify";
    case ESP_OTA_IMG_VALID: return "valid";
    case ESP_OTA_IMG_NEW: return "new";
    default: return "usb-flashed";
  }
}

void markHealthy() {
  esp_ota_img_states_t st;
  if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) == ESP_OK &&
      st == ESP_OTA_IMG_PENDING_VERIFY) {
    esp_ota_mark_app_valid_cancel_rollback();
    Serial.println("[ota] new firmware verified healthy; rollback cancelled");
  }
}

}  // namespace ota
