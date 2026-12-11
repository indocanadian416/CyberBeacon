#pragma once
#include <TFT_eSPI.h>

#include "model.h"

namespace ui {
extern TFT_eSPI tft;
void begin();
void boot(const char *line1, const char *line2 = nullptr);
void portal(const char *ap, const char *pw);
// Home screen; `full` repaints everything, otherwise only the clock/status lines.
void home(bool full, const char *pollingWhat);
void alert(const Alert &a, int index, int total, bool bannerOn);
void banner(const Alert &a, bool on);  // repaint only the flashing strip
void toast(const char *msg);
// pct 0..100 draws a progress bar; pct < 0 shows `msg` as an error
void otaProgress(int pct, const char *msg);
}  // namespace ui
