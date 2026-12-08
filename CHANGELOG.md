# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- A real send requires `--host`. Omitting it used to deliver the run to
  `127.0.0.1:514`. `--dry-run` still works with no host.
- Log timestamps follow the scenario clock from the start of the run. Heartbeats
  stay 60 seconds apart at any `--speed`, and a dry-run keeps those gaps.
- A live run prints the running line count every 30 scenario seconds.

## [0.1.2] - 2026-12-03

### Fixed

- The stderr line count matches the events a run actually emits. The C2 beacon
  is scheduled on the scenario clock instead of a side thread, so a full chain
  and `--dry-run` send the same heartbeats, and the summary cannot race ahead
  of the last packet.
- `--dry-run` stdout is only syslog. Stage progress goes to stderr, so a
  preview can be compared line-for-line with a live send and is safe to replay.
- A closed stdout (for example `... | head`) stops the run without a traceback.
- Timestamps use fixed English month and weekday names, so a non-English
  `LC_TIME` cannot produce lines the QRadar DSMs will not parse.
- An empty `--host` is rejected. It used to send the run to the local machine.
  An unresolvable host fails before any event is sent, with a one-line error.

### Changed

- Stage banners are one line on stderr (`stage 4: credentials`) and show the
  scenario clock. `--help` lists the stages.

## [0.1.1] - 2026-11-06

### Added

- `--port` validation.
- Per-log-source line-count summary on stderr at the end of a run, to compare
  against QRadar `eventcount`.

### Changed

- CI workflow token restricted to `contents: read`.

### Fixed

- `--speed` is validated; zero, negative, and non-numeric values are rejected.
- `--dry-run` prints the full line instead of truncating at 160 characters.
- `--stage 3` runs the C2 beacon on its own (it was previously rejected).
- The record counter is thread-safe.
- Clean exit on Ctrl+C.

## [0.1.0] - 2026-11-06

### Added

- Initial release: a stdlib-only, multi-stage intrusion simulator that sends a
  nine-stage attack chain as UDP syslog into a lab SIEM.
- QRadar-native DSM formats verified to parse on 7.6 CE: Cisco ASA, Palo Alto
  PAN-OS, Windows Security Event Log (Snare), and Linux OS.
- `--host`, `--port`, `--stage`, `--speed`, and `--dry-run` flags; host defaults
  to `127.0.0.1`.
- CI that dry-runs the full chain and each stage on Python 3.10 and 3.13.

[Unreleased]: https://github.com/sooua/rst-attack-sim/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/sooua/rst-attack-sim/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/sooua/rst-attack-sim/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/sooua/rst-attack-sim/releases/tag/v0.1.0
