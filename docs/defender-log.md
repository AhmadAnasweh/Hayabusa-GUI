# Microsoft Defender log (build VM)

Every Defender change and detection during the build is recorded here. Remove the exclusions when the VM is
retired: `Remove-MpPreference -ExclusionPath 'E:\soc-tool'`.

## Exclusions added

| Date (VM local) | Path | Reason |
|---|---|---|
| 2026-11-23 09:3x | `E:\soc-tool` | Project folder only. Hayabusa output and EVTX attack samples contain real attack strings (PowerShell droppers, Mimikatz command lines), which Defender quarantines. Required so the pipeline can read its own output. No drive, user folder, or system-wide setting was changed. |

## Detections (candidate false-positive submissions)

| Time | Threat name | File | SHA-256 | Assessment |
|---|---|---|---|---|
| 2026-11-23 09:27:16 | Trojan:PowerShell/Splitfuse.C (ThreatID 2147741545) | `sample-afiv.jsonl` (Hayabusa 4.4.0 JSONL timeline of hayabusa-sample-evtx) | `84EC90D6532C2F6239E9DD62BB7225FAF3ABB1ABE91722AE062E965B8C8BB4F9` | Text/JSON detection output. It quotes malicious command lines recorded in the sample logs; it is not executable. Data-content detection, not a false positive in the strict sense. Submitting is optional. |
| 2026-11-23 10:14:27 | Trojan:PowerShell/Splitfuse.C | `%TEMP%\soc-vanilla-*.jsonl` (vanilla Hayabusa output written by the first version of tests/detection/verify-parity.ps1) | not recorded (quarantined before hashing) | Same content class as above. Fixed by writing verification output inside the excluded case folder; no new exclusion added. |
