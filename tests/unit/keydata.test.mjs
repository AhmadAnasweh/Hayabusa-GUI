// What stands on top of an alert ("what happened"): every value under a name that says what it is.
//   node --test tests/unit/keydata.test.mjs
// The forms are those of real events (field names, Hayabusa's own abbreviations and texts), the values are made up.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ts = await import('file:///' + path.join(root, 'frontend', 'node_modules', 'typescript', 'lib', 'typescript.js').replace(/\\/g, '/'));
const src = readFileSync(path.join(root, 'frontend', 'src', 'lib', 'keydata.ts'), 'utf8')
  // the one helper it takes from format.ts (which needs the Svelte compiler)
  .replace(/import \{ jsonOr \} from '\.\/format';/, 'const jsonOr = (s: any, d: any) => { try { return typeof s === "string" ? JSON.parse(s) : s ?? d; } catch { return d; } };');
assert.ok(!/^import /m.test(src), 'keydata.ts imports something this test does not know');
const js = (ts.default ?? ts).transpileModule(src, { compilerOptions: { module: 99, target: 99 } }).outputText;
const { allFields, keyFacts, brief } = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));

/** the facts of an event as { label: value } */
const facts = (all, details = {}, eventId = null) => Object.fromEntries(keyFacts(allFields(all, details, {}), eventId).map((f) => [f.label, f.value]));

test('a path is what the event means by it', () => {
  // Microsoft Defender 1116: the file it found, not something a service runs
  const av = facts({ 'Threat Name': 'Test:Win32/Harmless.A', Path: 'file:_C:\\Users\\anna\\Downloads\\sample.ps1', 'Process Name': 'C:\\Windows\\explorer.exe', 'Detection User': 'CORP\\anna' }, {}, 1116);
  assert.equal(av['Infected file'], 'file:_C:\\Users\\anna\\Downloads\\sample.ps1');
  assert.equal(av['Service runs'], undefined);
  // PowerShell 4104: the script the block comes from
  assert.equal(facts({ ScriptBlockText: 'Get-Date', Path: 'C:\\Tools\\inventory.ps1' }, {}, 4104)['Script file'], 'C:\\Tools\\inventory.ps1');
  // Sysmon 11: "Path" in Hayabusa's short details is the file that was written, and it is named once
  const file = facts({ TargetFilename: 'C:\\Windows\\Temp\\a.txt', Image: 'C:\\Windows\\System32\\svchost.exe' }, { Path: 'C:\\Windows\\Temp\\a.txt', Proc: 'C:\\Windows\\System32\\svchost.exe' }, 11);
  assert.equal(file.File, 'C:\\Windows\\Temp\\a.txt');
  assert.deepEqual(Object.keys(file).sort(), ['File', 'Program']);
  // 7045: here it is what the service runs (long and short names)
  assert.equal(facts({ ServiceName: 'Updater', ImagePath: 'C:\\Program Files\\Updater\\updater.exe' }, {}, 7045)['Service runs'], 'C:\\Program Files\\Updater\\updater.exe');
  assert.equal(facts({}, { Svc: 'Updater', Path: 'C:\\Program Files\\Updater\\updater.exe' })['Service runs'], 'C:\\Program Files\\Updater\\updater.exe');
  // 5145 in short: a file on the share
  assert.equal(facts({}, { ShareName: '\\\\*\\Data', Path: 'plans\\q3.xlsx' })['File on the share'], 'plans\\q3.xlsx');
});

test('the name of an object is called what the object is', () => {
  const of = (ObjectType, ObjectName, id = 4663) => facts({ ObjectType, ObjectName }, {}, id);
  assert.deepEqual(of('File', 'C:\\Users\\anna\\Login Data'), { File: 'C:\\Users\\anna\\Login Data' });
  assert.deepEqual(of('Key', '\\REGISTRY\\USER\\S-1-5-21-1\\Printers'), { 'Registry key': '\\REGISTRY\\USER\\S-1-5-21-1\\Printers' });
  assert.deepEqual(of('Process', '\\Device\\HarddiskVolume1\\Windows\\System32\\services.exe', 4656), { 'Acts on program': 'services.exe' });
  assert.deepEqual(of('SERVICE OBJECT', 'Spooler', 4674), { Service: 'Spooler' });
  assert.deepEqual(of('SAM_GROUP', 'S-1-5-21-1-512', 4661), { Object: 'S-1-5-21-1-512', 'Object type': 'SAM_GROUP' });
  // a share access always says "File": that is no news
  assert.deepEqual(facts({ ObjectType: 'File', ShareName: '\\\\*\\IPC$' }, {}, 5140), { Share: '\\\\*\\IPC$' });
});

test('why a logon failed, in Hayabusa\'s words, as a code, and for Kerberos', () => {
  const why = (f, id = 4625) => facts(f, {}, id)['Failed because'];
  assert.equal(why({ SubStatus: 'WRONG PW', Status: 'BAD USER OR PW' }), 'wrong password');
  assert.equal(why({ SubStatus: 'UNKNOWN USER', Status: 'BAD USER OR PW' }), 'no such user');
  assert.equal(why({ SubStatus: '0xC000006A', Status: '0xC000006D' }), 'wrong password');
  assert.equal(why({ SubStatus: '0xc0000072', Status: 'ACCOUNT RESTRICTION POLICY PREVENTED LOGON' }), 'account disabled');
  assert.equal(why({ SubStatus: 'SUCCESS', Status: 'ACCOUNT RESTRICTION POLICY PREVENTED LOGON' }), 'account restriction');
  assert.equal(why({ SubStatus: '0x0', Status: '0x0' }), undefined);
  assert.equal(why({ Status: '0x6' }, 4768), 'no such user');
  assert.equal(why({ Status: '0x18' }, 4771), 'wrong password');
  assert.equal(why({ Status: '0x0' }, 4768), undefined);
  assert.equal(why({ Status: '0x6' }, 823), undefined, 'the same number means nothing in another event');
});

test('names that mean something else in another event', () => {
  // 5379 (credentials read): "Type" is no logon type
  assert.equal(facts({ SubjectUserName: 'anna', Type: 0 }, {}, 5379)['Logon type'], undefined);
  assert.equal(facts({}, { Type: '3 - NETWORK', TgtUser: 'anna' })['Logon type'], '3: network (shares, remote management)');
  assert.equal(facts({ LogonType: 10, TargetUserName: 'anna' }, {}, 4624)['Logon type'], '10: remote desktop (RDP)');
  // param1 is a service for the service control manager only
  assert.deepEqual(facts({ param1: 'Print Spooler' }, {}, 7036), { Service: 'Print Spooler' });
  assert.deepEqual(facts({ param1: 'C:\\DNS\\plugin.dll' }, {}, 770), { param1: 'C:\\DNS\\plugin.dll' });
  // Sysmon 19 and 22 both have a query
  assert.deepEqual(facts({ Query: '"SELECT * FROM __InstanceModificationEvent WITHIN 60"' }, {}, 19), { 'WMI query': '"SELECT * FROM __InstanceModificationEvent WITHIN 60"' });
  assert.deepEqual(facts({ QueryName: 'update.example' }, {}, 22), { 'DNS name': 'update.example' });
  assert.deepEqual(facts({ Consumer: 'Log to file', Filter: 'Every hour' }, {}, 21), { 'WMI filter': 'Every hour', 'WMI consumer': 'Log to file' });
  // a port of 0 is none
  assert.equal(facts({ IpAddress: '10.0.0.5', IpPort: '0' }, {}, 4624).From, '10.0.0.5');
  assert.equal(facts({ IpAddress: '10.0.0.5', IpPort: '50612' }, {}, 4624).From, '10.0.0.5:50612');
});

test('the command stays first, in the list too', () => {
  const all = { CommandLine: 'net.exe view \\\\FS01', Image: 'C:\\Windows\\System32\\net.exe', ParentImage: 'C:\\Windows\\explorer.exe', User: 'CORP\\anna' };
  assert.deepEqual(keyFacts(allFields(all, {}, {}), 1).map((f) => f.label), ['Command line', 'Program', 'Started by', 'User']);
  assert.equal(brief({ Cmdline: 'net.exe view \\\\FS01', Proc: 'C:\\Windows\\System32\\net.exe' }), 'net.exe view \\\\FS01');
  assert.equal(brief({ Path: 'C:\\Windows\\Temp\\a.txt', Proc: 'C:\\Windows\\System32\\svchost.exe' }), 'C:\\Windows\\Temp\\a.txt');
});
