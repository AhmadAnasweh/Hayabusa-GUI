# Hayabusa GUI

An unofficial investigation front end for [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato
Security). A single Windows executable for SOC analysts and DFIR investigators: it runs Hayabusa 4.4.0 over EVTX
logs from many endpoints and turns the results into timelines, an alert channel, network topologies, per-device
pages, baseline anomaly dashboards, a process tree, Kibana-style search and an attack summary. Pages open in
tabs that keep their state; search works with free text, fields, a filter builder and right-click
include / exclude; optional threat intelligence checks the case's public IP addresses with VirusTotal and/or
AbuseIPDB (your own keys).

Hayabusa is the detection engine. Everything Hayabusa GUI adds is labelled as such:

| Source | What it is | Where it appears |
|---|---|---|
| Hayabusa rules | the pinned hayabusa-rules set (Hayabusa's own rules + the complete SigmaHQ Windows set) | Hayabusa timeline, Alerts (high/critical) |
| Your Sigma rules | any folder of `.yml`/`.yaml` you choose before the analysis (default: `rules\custom` next to the exe); generic Sigma is converted for Sysmon and built-in logs (Rust port of `sigma-to-hayabusa-converter`, identical output on all 4,824 SigmaHQ Windows rules) | Alerts, Custom Sigma timeline |
| Community packs | mdecrevoisier (CC0), mbabinski, joesecurity, tsale (GPL-3.0), shipped in `rules\packs`; rules that duplicate a built-in rule are skipped | Alerts, Custom Sigma timeline |
| Baseline anomalies | built-in statistical rules (BA-001…014): connection/failed-logon/process spikes per host-day, first-time SMB/RDP contact between hosts, successful logon after password guessing, new accounts, rare processes, new services | Alerts, Anomaly dashboard |
| Threat intel (optional, online) | VirusTotal / AbuseIPDB answers for the case's public IP addresses, a high-risk country list (default NL, RU, UA, CN, SG, TH, VN, IR), and the first-seen rules BA-015 (an address or country new to a device within N days, default 1) and BA-016 (new to the case) | Threat intel, Alerts, Indicator search, Network topology |
| Analyst-view links | relationships inferred by joining events | graph, timeline |

All rules above are executed by Hayabusa except the baseline anomalies and the threat-intel verdicts, which are
computed by this tool and never stored as detections. The tool makes no network connection unless you start a
threat-intel lookup; only public IP addresses are sent, and API keys are stored encrypted with Windows DPAPI.

* Download: the latest Windows build is on the [Releases page](https://github.com/AhmadAnasweh/Hayabusa-GUI/releases/latest)
  (unzip, run `Hayabusa-GUI.exe`). Manual with screenshots: <https://ahmad.anasweh.com/#/notes/hayabusa-gui>

* Build: `powershell -ExecutionPolicy Bypass -File scripts\build.ps1` → `dist\Hayabusa-GUI.exe`
  (portable toolchain: `scripts\env.ps1` uses `..\toolchain` when present: Rust GNU target, WinLibs MinGW, Node)
* Test: `powershell -ExecutionPolicy Bypass -File tests\run-all.ps1`; GUI screenshots: `tests\gui\run-screens.ps1`
* Docs: [architecture](docs/architecture.md) · [user guide](docs/user-guide.md) ·
  [developer guide](docs/developer-guide.md) · [known limitations](docs/known-limitations.md) ·
  [test report](docs/test-report.md) · [Hayabusa findings](docs/hayabusa-findings.md) ·
  [Defender log](docs/defender-log.md)

## Licenses

* Hayabusa GUI (this code): GNU AGPL v3.0 (`LICENSE`).
* Hayabusa 4.4.0: GNU AGPL v3.0, © Yamato Security. Source: https://github.com/Yamato-Security/hayabusa/tree/v4.4.0.
  It is embedded unmodified; this tool only adds an output profile to its `config/profiles.yaml`.
* Detection rules (hayabusa-rules commit `58f8f145c65ed0bc0dcf888efde4ca9ca87ba846`, Sigma): Detection Rule
  License 1.1.
* Sigma conversion: port of Yamato Security's sigma-to-hayabusa-converter (GPL-3.0); its mapping tables are
  embedded unmodified (`crates/core/assets/sigma-mapping`).
* Community packs: licence of each pack in `rules/packs/<name>/PACK.json` and its LICENSE file.

All license texts ship in `dist/licenses/` and inside the embedded Hayabusa bundle.
