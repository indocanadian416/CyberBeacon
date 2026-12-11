# Contributing to CyberBeacon

Thanks for helping! Bug reports, board ports, photos, docs and code are all welcome.

## Ways to help

- **Report a bug**: use the *Bug report* issue template and include the serial log (115200 baud).
- **Add a board**: use the *New board support* template, or send a PR with a new PlatformIO env.
- **Photos/GIFs**: add them to `docs/images/` (crop out anything personal).
- **Code**: see the roadmap in the README, or open an issue to discuss first.

## Development setup

```bash
git clone https://github.com/indocanadian416/CyberBeacon.git && cd CyberBeacon
pio run -e cyd                 # build
pio run -e cyd -t upload       # flash over USB
pio device monitor             # serial, 115200
```

Handy serial commands for testing without waiting for real alerts: `test red`, `test orange`, `ack`,
`simfail on|off`, `refresh`, `status`. `pio run -e cyd_soak` builds a stress variant that downloads the
full KEV catalog every 2 minutes, which is useful for spotting leaks.

[docs/PROJECT_GUIDE.md](docs/PROJECT_GUIDE.md) describes the architecture, the data flow and the quirks we hit. Read it before
larger changes.

## Pull request checklist

- [ ] `pio run -e cyd -e cyd_st7789 -e hello` builds without new warnings (CI checks this, plus arduino-cli).
- [ ] Tested on real hardware where it matters (say which board/panel), and the serial log looks clean.
- [ ] Feed failures still show as UNAVAILABLE, never as "0" or "all clear".
- [ ] No secrets, SSIDs, IPs, tokens or personal data in code, comments, logs or screenshots.
- [ ] User-facing changes are noted in `CHANGELOG.md` under *Unreleased*.
- [ ] One logical change per PR, with a descriptive commit message.

## Style

- C++17 as supported by Arduino-ESP32 2.0.x; 2-space indent; keep functions small and commented where the
  *why* isn't obvious.
- Avoid dynamic allocation in hot paths, and never hold two TLS sessions at once (RAM is tight: no PSRAM).
- Configuration belongs in `include/config.h`; secrets belong in NVS or `include/secrets.h`.

## Releases

Maintainers tag `vX.Y.Z` on `main`. GitHub Actions builds both panel variants, attaches `-app.bin` (OTA)
and `-full.bin` (USB/browser) images with checksums and provenance to the Release, and updates the
browser installer on GitHub Pages.

By contributing you agree that your contribution is licensed under the MIT License.
