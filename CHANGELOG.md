# Changelog

## [Unreleased]

## [0.2.0] — 2026-12-30

### Added

- `make backup` and `make restore`: the data, Grafana and `.env` in one private folder. A damaged backup is refused before anything changes.

### Fixed

- The tiles showed "No data" or old numbers for some time after each scan, because they asked for a graph of the whole period (7 days, a step of up to half an hour) and showed
  its last step. They now ask for the current value.

## [0.1.0] — 2026-05-29

### Added
- Container policy checks: privileged mode, root user, no-new-privileges, memory/CPU limits, read-only rootfs, host network/PID
- SBOM generation via Trivy (CycloneDX format) — saved to `/data/sboms/`
- License compliance: configurable deny list (default: GPL, AGPL copyleft)
- EOL base image detection via endoflife.date API (Ubuntu, Debian, Alpine, RHEL, CentOS, Rocky, Alma, Fedora, openSUSE)
- VictoriaMetrics storage + Grafana dashboard with policy, EOL, and license violation panels
- Compliance trend time series
