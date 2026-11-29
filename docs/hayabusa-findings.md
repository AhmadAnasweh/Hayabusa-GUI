# Hayabusa 4.4.0: verified behaviour that shapes the design

Pinned: Hayabusa v4.4.0 (`hayabusa-4.4.0-win-x64.zip`, SHA-256
`ec2670062531723856e278b058473512884e8c5b8d2d1ad60e48c0c868fbf339`), rules = hayabusa-rules commit
`58f8f145c65ed0bc0dcf888efde4ca9ca87ba846` (2026-11-10), 5,020 rule files.

Each item below was verified by running the binary in the build VM (tests under `work/tests/`), not taken from docs alone.

| # | Finding | Evidence | Design consequence |
|---|---|---|---|
| 1 | Detection output is `dfir-timeline -t jsonl`; csv-/json-timeline no longer exist. | `hayabusa help` | Runner uses `dfir-timeline`. |
| 2 | Levels/channels are abbreviated (`info`, `med`, `crit`, `Sec`, `PwSh`) unless `-b` is passed. | baseline run | Always pass `-b`. |
| 3 | `-O` gives ISO-8601 UTC with microseconds (`2017-08-30T19:13:38.198482Z`). | baseline run | Always pass `-O`; store UTC epoch-micros. |
| 4 | `MitreTactics`/`MitreTags`/`OtherTags` keys are omitted when empty. | baseline run | Parser treats them as optional. |
| 5 | Correlation rows have `RecordID: ""` and only aggregate fields (`Count`, group-by values) in `AllFieldInfo`. | `PW Guessing` rows | Tool derives *candidate contributing events*, labelled as inferred. |
| 6 | **Sigma correlation `aliases` is silently ignored.** A temporal rule aliasing `IpAddress` (rule A) to `TargetUserName` (rule B) still fired 3 times; it should fire 0 times. | `work/tests/aliases/v3-alias-mismatch.*` | Cross-host correlations can only group by a field with the **same name** on both sides. All other cross-host relationships are analyst-view links. |
| 7 | **`group-by` on a field missing from the events puts everything in one group** (`NoSuchField` fired 3 times, like the real field). | `work/tests/aliases/v4-groupby-missing.*` | Every custom correlation rule gets a regression test proving each group-by field exists in both referenced rules' events. |
| 8 | Rules without `author` and `date` are rejected ("Invalid rule. Missing: author, Missing: date"). | aliases test logs | IOC generator and custom rules always emit `author` and `date`. |
| 9 | YAML multi-document separators must be `---` on their own line, LF line endings. | aliases test | Generated rules are written with `\n` only. |
| 10 | The win-x64 zip has no LICENSE files and the exe is not Authenticode-signed. | `Get-AuthenticodeSignature` = NotSigned | Licenses are fetched from the tagged repos; the release hash is the integrity anchor. |
| 11 | Hayabusa JSONL output triggers Defender (`Trojan:PowerShell/Splitfuse.C`) because it quotes attack command lines. | `docs/defender-log.md` | Cases live under the excluded project folder in the VM. On analyst machines, the user guide says to keep cases in an excluded folder. |
| 12 | For rules referenced by a `temporal`/`temporal_ordered` correlation, `generate: true` also makes Hayabusa emit **per-group aggregate rows** (`Details: {Count, <group-by value>}`, empty `AllFieldInfo`, no `RecordID`) under a **rule ID generated at random on each run**. These come alongside the normal per-event detections, which keep the rule's own ID. | `soc_crosshost_correlations.yml` on hayabusa-sample-evtx: 304 per-event rows under `…7a11`, 131 aggregate rows under a generated ID; the ID differs between runs | Aggregate rows are shown as correlation rows (no single record). The rule panel resolves them by rule file + title. Parity explains them by rule file. `verify-correlation-fields.mjs` checks group-by fields in both row kinds. |
| 13 | Hayabusa reports `<EventRecordID>`, which can differ from the EVTX record header number (exported logs: header 1..66, EventRecordID 631706..). Merged sample files repeat an EventRecordID inside one file. | `DeepBlueCLI/Powershell-Invoke-Obfuscation-encoding-menu.evtx`; Svelte `each_key_duplicate` on EVTX-ATTACK-SAMPLES | Event uid = (file, header number); alerts joined on (file, EventRecordID, SystemTime) through `erid_map`. |
| 14 | Hayabusa's timestamp is `<TimeCreated SystemTime>`; the record header timestamp can differ by milliseconds. | `4794_DSRM_password_change_t1098.evtx`: header 19:21:26.978, SystemTime 19:21:26.968669 | Raw-event time taken from SystemTime; GUI test compares the event panel with SystemTime. |
| 15 | `MitreTactics` are abbreviations even with `-b` (`LatMov`, `CredAccess`…); `attack.defense-evasion` maps to `Stealth`. | `config/mitre_tactics.txt` | Full names shown in the UI and exports; lateral-movement card matches `LatMov`. |
| 16 | A correlation rule file whose YAML becomes invalid is silently skipped apart from a "Rule parsing errors: N" line on stdout. | `generate:` injection bug during development: PW Guessing / PW Spray stopped firing | The runner records the count per run, warns in the UI, and the parity test fails on any parse error. |
