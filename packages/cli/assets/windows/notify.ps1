# Kovo: show a Windows toast attributed to "Kovo". Text arrives via environment variables (never argv) so URLs
# carrying a sign-in token never appear in the process list. Exit 0 = toast shown; non-zero = caller prints instead.
# Toasts from a desktop process need a registered AppUserModelID: a per-user Start-menu shortcut carrying
# System.AppUserModel.ID registers it without admin (the shortcut opens the "Kovo setup" window).
$ErrorActionPreference = 'Stop'
$appId = $env:KOVO_APP_ID
$shortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Kovo.lnk'
$fresh = -not (Test-Path -LiteralPath $shortcut)
if ($fresh) {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace KovoShell {
  [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IShellLinkW {
    void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder f, int cch, IntPtr fd, uint flags);
    void GetIDList(out IntPtr pidl);
    void SetIDList(IntPtr pidl);
    void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder s, int cch);
    void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string s);
    void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder s, int cch);
    void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string s);
    void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder s, int cch);
    void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string s);
    void GetHotkey(out short k);
    void SetHotkey(short k);
    void GetShowCmd(out int c);
    void SetShowCmd(int c);
    void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder s, int cch, out int i);
    void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string s, int i);
    void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string s, uint r);
    void Resolve(IntPtr hwnd, uint flags);
    void SetPath([MarshalAs(UnmanagedType.LPWStr)] string s);
  }
  [StructLayout(LayoutKind.Sequential, Pack = 4)]
  public struct PropertyKey { public Guid fmtid; public uint pid; }
  [StructLayout(LayoutKind.Explicit)]
  public struct PropVariant { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr p; }
  [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IPropertyStore {
    void GetCount(out uint c);
    void GetAt(uint i, out PropertyKey k);
    void GetValue(ref PropertyKey k, out PropVariant v);
    void SetValue(ref PropertyKey k, ref PropVariant v);
    void Commit();
  }
  [ComImport, Guid("0000010b-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IPersistFile {
    void GetClassID(out Guid g);
    [PreserveSig] int IsDirty();
    void Load([MarshalAs(UnmanagedType.LPWStr)] string f, uint mode);
    void Save([MarshalAs(UnmanagedType.LPWStr)] string f, bool remember);
    void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string f);
    void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string f);
  }
  [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
  class CShellLink {}
  public static class Shortcut {
    public static void Create(string path, string target, string args, string appId) {
      var link = (IShellLinkW)new CShellLink();
      link.SetPath(target);
      link.SetArguments(args);
      link.SetDescription("Kovo setup");
      var key = new PropertyKey { fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid = 5 };
      var value = new PropVariant { vt = 31, p = Marshal.StringToCoTaskMemUni(appId) };
      try {
        var store = (IPropertyStore)link;
        store.SetValue(ref key, ref value);
        store.Commit();
        ((IPersistFile)link).Save(path, true);
      } finally {
        Marshal.FreeCoTaskMem(value.p);
      }
    }
  }
}
'@
  [KovoShell.Shortcut]::Create($shortcut, $env:KOVO_LAUNCH_EXE, $env:KOVO_LAUNCH_ARGS, $appId)
  # Windows indexes a new Start-menu shortcut asynchronously; a toast sent before its AppUserModelID is known is
  # dropped without an error. Wait (bounded) until the Start menu lists the ID.
  for ($i = 0; $i -lt 20; $i++) {
    if (Get-StartApps | Where-Object { $_.AppID -eq $appId }) { break }
    Start-Sleep -Milliseconds 500
  }
}
$title = [Security.SecurityElement]::Escape($env:KOVO_NOTIFY_TITLE)
$body = [Security.SecurityElement]::Escape($env:KOVO_NOTIFY_BODY)
$url = [Security.SecurityElement]::Escape($env:KOVO_NOTIFY_URL)
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$launch = ''
if ($url -ne '') { $launch = " activationType=`"protocol`" launch=`"$url`"" }
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast$launch><visual><binding template=`"ToastGeneric`"><text>$title</text><text>$body</text></binding></visual></toast>")
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)
# A fixed tag + group: showing again REPLACES the toast, so the retry below never stacks a duplicate.
function Show-KovoToast {
  $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
  $toast.Tag = 'kovo-setup'
  $toast.Group = 'kovo'
  $notifier.Show($toast)
}
Show-KovoToast
if ($fresh) {
  # First toast after registering the ID: confirm it reached the notification center, else show it once more.
  Start-Sleep -Seconds 2
  # An unreadable history counts as not delivered: the retry replaces the same tagged toast, never duplicates it.
  $delivered = $false
  try { $delivered = @([Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($appId)).Count -gt 0 }
  catch { $delivered = $false }
  if (-not $delivered) { Show-KovoToast }
}
exit 0
