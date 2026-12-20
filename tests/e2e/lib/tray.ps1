# The launcher's notification-area icon, seen from outside: finds the icon's window of a launcher process and sends
# it what Explorer sends when the analyst clicks the icon.
#   tray.ps1 -ProcessId N [-Action find|click|exit]
#     find  : {"found":true,"iconHr":0,"icon":{...}}  (iconHr 0: icon on the taskbar, 1: in the hidden-icons flyout,
#             negative: no icon)
#     click : a left click on the icon (the launcher opens a signed-in browser tab)
#     exit  : the message the launcher's own Quit path posts to end its message loop
param([Parameter(Mandatory = $true)][int]$ProcessId, [ValidateSet('find', 'click', 'exit')][string]$Action = 'find')
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HgTray {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [StructLayout(LayoutKind.Sequential)] public struct NII { public uint cbSize; public IntPtr hWnd; public uint uID; public Guid guidItem; }
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int l, t, r, b; }
    [DllImport("shell32.dll")] public static extern int Shell_NotifyIconGetRect(ref NII id, out RECT rc);
    public static IntPtr Find(uint want) {
        IntPtr h = IntPtr.Zero;
        while ((h = FindWindowExW(IntPtr.Zero, h, "HayabusaGUITray", null)) != IntPtr.Zero) {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == want) return h;
        }
        return IntPtr.Zero;
    }
    public static int IconRect(IntPtr h, out RECT rc) {
        NII id = new NII(); id.cbSize = (uint)Marshal.SizeOf(typeof(NII)); id.hWnd = h; id.uID = 1;
        return Shell_NotifyIconGetRect(ref id, out rc);
    }
}
'@
$h = [HgTray]::Find([uint32]$ProcessId)
if ($h -eq [IntPtr]::Zero) { '{"found":false}'; exit 0 }
$rc = New-Object HgTray+RECT
$hr = [HgTray]::IconRect($h, [ref]$rc)
switch ($Action) {
    'click' { [void][HgTray]::PostMessageW($h, 0x8001, [IntPtr]::Zero, [IntPtr]0x0202) }  # WM_APP+1 (icon message), WM_LBUTTONUP
    'exit' { [void][HgTray]::PostMessageW($h, 0x8002, [IntPtr]::Zero, [IntPtr]::Zero) }  # WM_APP+2
}
@{ found = $true; iconHr = $hr; icon = @{ left = $rc.l; top = $rc.t; right = $rc.r; bottom = $rc.b } } | ConvertTo-Json -Compress
