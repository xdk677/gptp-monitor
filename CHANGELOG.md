# Changelog

## [1.1.0] - 2026-12-30

- Display M22 Grandmaster clockClass and gPTP time reliability state.
- Map clockClass 6, 13, 52, and 248 to GNSS locked, degraded,
  transitioning, and waiting states.
- Mark stale Announce state after three seconds without an update.
- Parse M22 extended Announce packets, including non-zero prefix bytes.
- Add Announce sequence, age, accuracy, variance, timeSource, and
  stepsRemoved to the Slave interface and logs.

## [1.0.0] - 2026-11-20

- Initial standalone release.
- Windows gPTP Master dashboard with message counters and scheduler metrics.
- Slave synchronization analysis with automatic Grandmaster lock.
- Standard and vendor-extended Pdelay support.
- Per-peer RTT and Path delay tracking.
- Responsive PyQt5 GUI and one-directory Windows executable.

