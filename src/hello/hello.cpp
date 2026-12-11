// Smoke test for the Cheap Yellow Display (ESP32-2432S028R).
// - prints chip info to serial at 115200
// - lights the backlight, draws colour bars + text
// - cycles the RGB LED R/G/B
// - shows touch coordinates (raw) so we can calibrate later
#include <Arduino.h>
#include <SPI.h>
#include <TFT_eSPI.h>
#include <XPT2046_Touchscreen.h>

// CYD touch controller sits on its own SPI bus (VSPI)
static constexpr int XPT_IRQ = 36, XPT_MOSI = 32, XPT_MISO = 39, XPT_CLK = 25, XPT_CS = 33;
// RGB LED, active LOW
static constexpr int LED_R = 4, LED_G = 16, LED_B = 17;

TFT_eSPI tft;
SPIClass touchSpi(VSPI);
XPT2046_Touchscreen ts(XPT_CS, XPT_IRQ);

static void led(bool r, bool g, bool b) {
  digitalWrite(LED_R, r ? LOW : HIGH);
  digitalWrite(LED_G, g ? LOW : HIGH);
  digitalWrite(LED_B, b ? LOW : HIGH);
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println();
  Serial.println("=== CYD hello ===");
  Serial.printf("Chip: %s rev %d, %d cores @ %d MHz\n", ESP.getChipModel(), ESP.getChipRevision(),
                ESP.getChipCores(), ESP.getCpuFreqMHz());
  Serial.printf("Flash: %u bytes, PSRAM: %u bytes, free heap: %u\n", ESP.getFlashChipSize(),
                ESP.getPsramSize(), ESP.getFreeHeap());
  Serial.printf("MAC: %012llX\n", ESP.getEfuseMac());
#if defined(ILI9341_2_DRIVER)
  Serial.println("Display driver: ILI9341_2_DRIVER");
#elif defined(ST7789_DRIVER)
  Serial.println("Display driver: ST7789_DRIVER");
#endif

  pinMode(LED_R, OUTPUT);
  pinMode(LED_G, OUTPUT);
  pinMode(LED_B, OUTPUT);
  led(false, false, false);

  tft.init();  // also drives TFT_BL (GPIO21) high
  pinMode(TFT_BL, OUTPUT);
  digitalWrite(TFT_BL, HIGH);
  tft.setRotation(1);  // landscape 320x240, USB on the right
  tft.fillScreen(TFT_BLACK);

  const uint16_t bars[] = {TFT_RED, TFT_ORANGE, TFT_YELLOW, TFT_GREEN, TFT_CYAN, TFT_BLUE, TFT_MAGENTA, TFT_WHITE};
  for (int i = 0; i < 8; i++) tft.fillRect(i * 40, 0, 40, 40, bars[i]);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextFont(4);
  tft.drawString("Hello, CYD!", 10, 60);
  tft.setTextFont(2);
  tft.drawString("If the bars above are R O Y G C B M W", 10, 100);
  tft.drawString("in that order, colour/driver are correct.", 10, 118);
  tft.drawString("Touch the screen to see coordinates.", 10, 145);
  Serial.println("Display initialised, bars drawn.");

  touchSpi.begin(XPT_CLK, XPT_MISO, XPT_MOSI, XPT_CS);
  ts.begin(touchSpi);
  ts.setRotation(1);
  Serial.println("Touch initialised.");
}

void loop() {
  static uint32_t lastLed = 0;
  static int phase = 0;
  if (millis() - lastLed > 700) {
    lastLed = millis();
    phase = (phase + 1) % 3;
    led(phase == 0, phase == 1, phase == 2);
    Serial.printf("[%lu] LED %c, heap %u\n", millis() / 1000, "RGB"[phase], ESP.getFreeHeap());
  }
  if (ts.tirqTouched() && ts.touched()) {
    TS_Point p = ts.getPoint();
    char buf[48];
    snprintf(buf, sizeof buf, "raw x=%4d y=%4d z=%4d   ", p.x, p.y, p.z);
    tft.drawString(buf, 10, 190);
    Serial.println(buf);
    delay(80);
  }
}
