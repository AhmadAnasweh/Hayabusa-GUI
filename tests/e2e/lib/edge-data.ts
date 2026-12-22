// Synthetic Hayabusa results for the edge-case tests (no real data): JSON Lines in the format Hayabusa writes with
// -O (ISO-8601 UTC) and CSV in its default format (local time with offset), with every awkward case the importer and
// the pages must survive.
import * as fs from 'fs';
import * as path from 'path';

function line(o: Record<string, unknown>) {
  return JSON.stringify(o);
}
function alert(ts: string, title: string, level: string, computer: string, eid: number, rec: number, extra: Record<string, unknown> = {}) {
  return {
    Timestamp: ts, RuleTitle: title, Level: level, Computer: computer, Channel: 'Security', Provider: 'Microsoft-Windows-Security-Auditing', EventID: eid, RecordID: rec,
    RuleAuthor: 'test', Status: 'test', Details: { TargetUserName: 'jdoe', IpAddress: '10.1.2.3', LogonType: '3 - NETWORK' }, AllFieldInfo: { TargetUserName: 'jdoe', IpAddress: '10.1.2.3', LogonType: '3 - NETWORK', WorkstationName: 'WS1' },
    RuleFile: 'synthetic.yml', RuleID: '00000000-0000-0000-0000-000000000001', EvtxFile: 'C:\\evidence\\Security.evtx', ...extra,
  };
}
const CSV_HEAD = 'Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,MitreTactics,MitreTags,RuleFile,EvtxFile';
const csvq = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);

export const EDGE_FILES = {
  empty: 'empty.jsonl',
  headerOnly: 'header-only.csv',
  single: 'single.jsonl',
  sameSecond: 'same-second.jsonl',
  longText: 'long-text.jsonl',
  unicode: 'unicode-rtl.csv',
  missing: 'missing-fields.jsonl',
  malformed: 'malformed.jsonl',
  truncated: 'truncated.csv',
  dst: 'timezones-dst.csv',
  duplicates: 'duplicates.jsonl',
  years: 'years.jsonl',
  colleague: 'colleague-standard.csv',
  defender: 'defender.jsonl',
};

/** Threat names of the Defender detections in `defender.jsonl`, by time. */
export const THREATS = ['Exploit:Script/IISNemes.A!gen', 'Backdoor:ASPX/Chopper.F!dha', 'Trojan:Win32/Wacatac.B!ml'];

export function makeEdgeData(dir: string) {
  fs.mkdirSync(dir, { recursive: true });
  const w = (name: string, body: string) => fs.writeFileSync(path.join(dir, name), body, 'utf8');
  w(EDGE_FILES.empty, '');
  w(EDGE_FILES.headerOnly, CSV_HEAD + '\r\n');
  w(EDGE_FILES.single, line(alert('2024-05-01T10:00:00.000000Z', 'Single Detection', 'high', 'SOLO-PC', 4624, 1, { MitreTactics: ['InitAccess'], MitreTags: ['T1078'] })) + '\n');
  // 3,000 detections in the same second (and 500 with the exact same microsecond) on three hosts
  const same: string[] = [];
  for (let i = 0; i < 3000; i++) {
    const us = i < 500 ? '000000' : String(i).padStart(6, '0');
    same.push(line(alert(`2024-06-01T12:00:00.${us}Z`, i % 3 === 0 ? 'Failed Logon' : i % 3 === 1 ? 'Successful Logon' : 'Process Created', ['low', 'medium', 'high', 'critical'][i % 4], `BURST-${(i % 3) + 1}`, 4625, 10000 + i)));
  }
  w(EDGE_FILES.sameSecond, same.join('\n') + '\n');
  const longTitle = 'Extremely Long Rule Title '.repeat(18).trim();
  const longCmd = 'powershell.exe -NoP -W Hidden -Enc ' + 'QQBCAEMA'.repeat(2500);
  w(EDGE_FILES.longText, [
    line(alert('2024-07-01T08:00:00.000000Z', longTitle, 'medium', 'LONG-HOST-NAME-THAT-KEEPS-GOING-AND-GOING.corp.example.local', 1, 1, { Channel: 'Microsoft-Windows-Sysmon/Operational', Details: { CommandLine: longCmd, Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' }, AllFieldInfo: { CommandLine: longCmd } })),
    line(alert('2024-07-01T08:00:01.000000Z', 'Short one', 'low', 'H2', 1, 2)),
  ].join('\n') + '\n');
  // Unicode: Arabic, Hebrew (right to left), CJK, emoji, combining marks; a comma and quotes inside fields
  const uni = [
    CSV_HEAD,
    ['2024-08-01 10:00:00.000 +03:00', 'تسجيل دخول مشبوه من الشبكة', 'high', 'خادم-الملفات', 'Security', '4624', '1', 'TgtUser: أحمد ¦ SrcIP: 10.0.0.7', 'LogonType: 3', 'InitAccess', 'T1078', 'r.yml', 'C:\\logs\\أمن.evtx'],
    ['2024-08-01 10:00:01.000 +03:00', 'כניסה חשודה "מנהל", שרת', 'medium', 'שרת-01', 'Security', '4625', '2', 'TgtUser: משה ¦ Note: שלום, עולם', '-', 'CredAccess', 'T1110', 'r.yml', 'C:\\logs\\Security.evtx'],
    ['2024-08-01 10:00:02.000 +03:00', '可疑的登录 🔐 ログオン', 'low', 'サーバー', 'Security', '4624', '3', 'TgtUser: 田中 ¦ Emoji: 🚨✅', '-', 'LatMov', 'T1021', 'r.yml', 'C:\\logs\\Security.evtx'],
    ['2024-08-01 10:00:03.000 +03:00', 'Mixed العربية and English (RTL ↔ LTR)', 'informational', 'MIXED-01', 'Security', '4688', '4', 'Cmd: cmd /c echo "مرحبا" ¦ Ü: Ä̈ö', '-', 'Exec', 'T1059', 'r.yml', 'C:\\logs\\Security.evtx'],
  ].map((r) => (Array.isArray(r) ? r.map(csvq).join(',') : r));
  w(EDGE_FILES.unicode, '\uFEFF' + uni.join('\r\n') + '\r\n');
  // missing fields: no Computer, no Channel, no EventID, no RecordID (correlation-like), no Level, no Details
  w(EDGE_FILES.missing, [
    line({ Timestamp: '2024-09-01T00:00:00Z', RuleTitle: 'No computer', Level: 'high', EventID: 1 }),
    line({ Timestamp: '2024-09-01T00:00:01Z', RuleTitle: 'No channel no event id', Level: 'medium', Computer: 'M1' }),
    line({ Timestamp: '2024-09-01T00:00:02Z', RuleTitle: 'No level', Computer: 'M2', Channel: 'System', EventID: 7045 }),
    line({ Timestamp: '2024-09-01T00:00:03Z', RuleTitle: 'Correlation without record', Level: 'critical', Computer: 'M3 ¦ M4', Details: null }),
    line({ Timestamp: '2024-09-01T00:00:04Z', RuleTitle: 'Only title and time' }),
  ].join('\n') + '\n');
  // malformed: broken JSON lines, a line without RuleTitle, a non-object, a bad time, then a truncated last line
  w(EDGE_FILES.malformed, [
    line(alert('2024-10-01T00:00:00Z', 'Good 1', 'low', 'BAD-1', 1, 1)),
    '{"Timestamp": "2024-10-01T00:00:01Z", "RuleTitle": "broken", ',
    line({ Timestamp: '2024-10-01T00:00:02Z', Level: 'high' }),
    '[1,2,3]',
    line(alert('not-a-time', 'Bad time', 'low', 'BAD-1', 1, 2)),
    line(alert('2024-10-01T00:00:05Z', 'Good 2', 'medium', 'BAD-1', 1, 3)),
    '{"Timestamp":"2024-10-01T00:00:06Z","RuleTitle":"Trunc',
  ].join('\n'));
  // truncated CSV: the last record is cut inside a quoted field
  w(EDGE_FILES.truncated, [CSV_HEAD, '2024-11-01 09:00:00.000 +00:00,Good CSV,high,T1,Security,4624,1,TgtUser: a,-,InitAccess,T1078,r.yml,C:\\x.evtx', '2024-11-01 09:00:01.000 +00:00,"Cut off here, mid'].join('\r\n'));
  // time zones and DST: the same instant written with different offsets; the EU spring-forward and US fall-back
  w(EDGE_FILES.dst, [
    CSV_HEAD,
    '2024-03-31 01:59:59.000 +01:00,Before EU DST switch,low,TZ-1,Security,4624,1,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-03-31 03:00:00.000 +02:00,After EU DST switch (1 s later),low,TZ-1,Security,4624,2,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-11-03 01:30:00.000 -04:00,US fall-back first 01:30 (EDT),medium,TZ-2,Security,4624,3,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-11-03 01:30:00.000 -05:00,US fall-back second 01:30 (EST),medium,TZ-2,Security,4624,4,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-06-15 21:30:00.000 +09:00,Tokyo evening,high,TZ-3,Security,4624,5,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-06-15 12:30:00.000 +00:00,Same instant in UTC,high,TZ-3,Security,4624,6,-,-,-,-,r.yml,C:\\x.evtx',
    '2024-06-15 08:00:00.000 -04:30,Odd offset,low,TZ-3,Security,4624,7,-,-,-,-,r.yml,C:\\x.evtx',
  ].join('\r\n') + '\r\n');
  const dup = line(alert('2024-12-01T00:00:00.000000Z', 'Duplicated line', 'high', 'DUP-1', 4624, 77));
  w(EDGE_FILES.duplicates, [dup, dup, dup, dup, dup, line(alert('2024-12-01T00:00:01.000000Z', 'Unique line', 'low', 'DUP-1', 4624, 78))].join('\n') + '\n');
  const years: string[] = [];
  for (let y = 2001; y <= 2026; y++) years.push(line(alert(`${y}-0${(y % 9) + 1}-15T06:00:00Z`, `Year ${y}`, ['low', 'medium', 'high'][y % 3], 'YEARS-1', 4624, y)));
  w(EDGE_FILES.years, years.join('\n') + '\n');
  // a colleague's csv-timeline (standard profile, default local-time format with offset) for the import scenario
  const col = [
    CSV_HEAD,
    '2024-02-10 08:01:12.120 +01:00,Phishing Attachment Opened (Office Child Process),high,FIN-WS07,Microsoft-Windows-Sysmon/Operational,1,5001,ParentImage: WINWORD.EXE ¦ Image: powershell.exe,User: CORP\\l.meyer,InitAccess ¦ Exec,T1566.001 ¦ T1059.001,office_child.yml,C:\\evidence\\FIN-WS07\\Sysmon.evtx',
    '2024-02-10 08:03:40.500 +01:00,Scheduled Task Created,high,FIN-WS07,Security,4698,5002,TaskName: \\Updater ¦ User: CORP\\l.meyer,-,Persis,T1053.005,schtask.yml,C:\\evidence\\FIN-WS07\\Security.evtx',
    '2024-02-10 08:20:02.000 +01:00,Mimikatz Use,critical,FIN-WS07,Security,4688,5003,Cmdline: m.exe privilege::debug,-,CredAccess,T1003.001,mimikatz.yml,C:\\evidence\\FIN-WS07\\Security.evtx',
    '2024-02-10 09:15:30.250 +01:00,Logon Type 10 (RDP) from Internal Host,medium,FIN-SRV02,Security,4624,9001,TgtUser: CORP\\adm-l.meyer ¦ SrcIP: 10.20.30.47 ¦ LogonType: 10,-,LatMov,T1021.001,rdp.yml,C:\\evidence\\FIN-SRV02\\Security.evtx',
    '2024-02-10 09:42:11.000 +01:00,Large Archive Created With 7-Zip,high,FIN-SRV02,Microsoft-Windows-Sysmon/Operational,1,9002,Cmdline: 7z.exe a -p c:\\temp\\x.7z d:\\finance,-,Collect,T1560.001,archive.yml,C:\\evidence\\FIN-SRV02\\Sysmon.evtx',
    '2024-02-10 09:55:48.000 +01:00,Rclone Upload To Cloud Storage,critical,FIN-SRV02,Microsoft-Windows-Sysmon/Operational,1,9003,Cmdline: rclone copy c:\\temp\\x.7z mega:,-,Exfil,T1567.002,rclone.yml,C:\\evidence\\FIN-SRV02\\Sysmon.evtx',
    '2024-02-10 10:02:00.000 +01:00,Security Log Cleared,high,FIN-SRV02,Security,1102,9004,SubjectUserName: adm-l.meyer,-,Evas,T1070.001,logclear.yml,C:\\evidence\\FIN-SRV02\\Security.evtx',
  ];
  w(EDGE_FILES.colleague, col.join('\r\n') + '\r\n');
  // Microsoft Defender detections on a mail server: the rule title says "antivirus alert", the threat name is in
  // Details (event 1116) or only in the event itself (1117); the last one is no antivirus detection
  const av = (ts: string, title: string, level: string, eid: number, rec: number, threat: string, file: string, inDetails = true) =>
    line(alert(ts, title, level, 'EXCH01.corp.example', eid, rec, {
      Channel: 'Microsoft-Windows-Windows Defender/Operational', Provider: 'Microsoft-Windows-Windows Defender', MitreTactics: ['Persis'], MitreTags: ['T1505.003'], RuleID: `00000000-0000-0000-0000-00000000${1000 + rec}`,
      Details: inDetails ? { Threat: threat, Severity: 'Severe', Type: 'Exploit', User: 'CORP\\svc-exch', Path: file, Proc: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe' } : { User: 'CORP\\svc-exch' },
      AllFieldInfo: { 'Threat Name': threat, 'Threat ID': 2147000000 + rec, 'Detection User': 'CORP\\svc-exch', Path: file, 'Source Name': 'AMSI', SubjectUserSid: 'S-1-5-21-1111111111-2222222222-3333333333-1105' },
      EvtxFile: 'C:\\evidence\\ACME-Corp\\EXCH01\\Defender.evtx',
    }));
  w(EDGE_FILES.defender, [
    av('2024-03-05T02:11:09.500000Z', 'Defender Alert (Severe)', 'critical', 1116, 1, THREATS[0], 'file:_C:\\inetpub\\wwwroot\\aspnet_client\\x.aspx'),
    av('2024-03-05T02:12:30.000000Z', 'Defender Alert (Severe)', 'critical', 1116, 2, THREATS[1], 'file:_C:\\inetpub\\wwwroot\\aspnet_client\\s.aspx'),
    av('2024-03-05T02:12:31.000000Z', 'Antivirus Web Shell Detection', 'high', 1117, 3, THREATS[2], 'file:_C:\\Windows\\Temp\\d.exe', false),
    line(alert('2024-03-05T02:20:00.000000Z', 'Suspicious Process By Web Server Process', 'high', 'EXCH01.corp.example', 4688, 4, { MitreTactics: ['Exec'], RuleID: '00000000-0000-0000-0000-000000002000' })),
  ].join('\n') + '\n');
}
