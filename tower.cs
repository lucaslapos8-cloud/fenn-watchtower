// Watchtower's program, compiled on your PC by tower.py.
//   watchtower.exe watch <data folder>                      stays and watches: starts, installs, microphone, camera, location, internet, autostart
//   watchtower.exe window <data folder> <dark 0/1> <look>   the map
//   watchtower.exe list <data folder>                       what runs right now, as JSON
//   watchtower.exe nudge <side> <monitor> <margin> <notch 0/1> <b64 text> <b64 more> <look> <red 0/1>
// It only looks. It ends or blocks something when you say so, never by itself.
using System; using System.Collections.Concurrent; using System.Collections.Generic; using System.Diagnostics; using System.Globalization; using System.IO; using System.Linq; using System.Runtime.InteropServices; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates; using System.Text; using System.Text.RegularExpressions; using System.Threading;
using System.Windows; using System.Windows.Controls; using System.Windows.Input; using System.Windows.Interop; using System.Windows.Media; using System.Windows.Media.Animation; using System.Windows.Media.Imaging; using System.Windows.Shapes; using Microsoft.Win32;
using Path = System.IO.Path;

[assembly: System.Reflection.AssemblyTitle("Watchtower")]
[assembly: System.Reflection.AssemblyProduct("Watchtower for Fenn")]
[assembly: System.Reflection.AssemblyVersion("0.1.0.0")]

namespace FennTower {

static class Out {
    static readonly object one = new object(); static StreamWriter w;
    public static void Say(string s) { lock (one) { try { if (w == null) w = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)); w.WriteLine(s); w.Flush(); } catch { } } }
    public static string E64(string s) { return Convert.ToBase64String(Encoding.UTF8.GetBytes(s ?? "")); }
    public static string D64(string s) { try { return Encoding.UTF8.GetString(Convert.FromBase64String(s)); } catch { return ""; } }
    public static long Now { get { return Unix(DateTime.UtcNow.ToFileTimeUtc()); } }
    public static long Unix(long filetime) { return filetime / 10000000 - 11644473600L; }
}

/// Who signed a file, and what the file says about itself.
sealed class Sign { public string State = "none"; public string By = ""; public bool Microsoft; public string Company = "", About = "", Product = ""; public long Made; }      // none, good, broken, untrusted, package, unread

/// One running process.
sealed class Proc { public int Pid, Parent, Session, Threads; public long Start, Cpu, Mem; public string Name, Path, Line; public double Load; public List<Link> Links = new List<Link>(); }
sealed class Link { public string To; public int Port, Local; public bool Listens; }

// ---- what runs
static class Look {
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int what, IntPtr to, int size, out int need);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr p, int what, IntPtr to, int size, out int need);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr p, int f, StringBuilder s, ref int n);
    [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr to, ref int size, bool order, int family, int what, int no);

    static readonly ConcurrentDictionary<string, string[]> known = new ConcurrentDictionary<string, string[]>();     // pid + start -> path, command line: they never change
    /// Everything that runs, with its path and command line where Windows lets us see them.
    public static List<Proc> Now() {
        var l = new List<Proc>(); int size = 1 << 20, need; IntPtr b = Marshal.AllocHGlobal(size); try {
            while (NtQuerySystemInformation(5, b, size, out need) != 0) { Marshal.FreeHGlobal(b); b = IntPtr.Zero; if (size > 1 << 26) return l; size = Math.Max(size * 2, need + 65536); b = Marshal.AllocHGlobal(size); }
            long at = b.ToInt64(); while (true) {
                var p = new IntPtr(at); int next = Marshal.ReadInt32(p), len = Marshal.ReadInt16(p, 56); IntPtr np = Marshal.ReadIntPtr(p, 64); int pid = (int)Marshal.ReadIntPtr(p, 80);
                if (pid != 0) l.Add(new Proc { Pid = pid, Parent = (int)Marshal.ReadIntPtr(p, 88), Threads = Marshal.ReadInt32(p, 4), Start = Marshal.ReadInt64(p, 32), Cpu = Marshal.ReadInt64(p, 40) + Marshal.ReadInt64(p, 48), Session = Marshal.ReadInt32(p, 100), Mem = Marshal.ReadInt64(p, 8), Name = np == IntPtr.Zero ? "System" : Marshal.PtrToStringUni(np, len / 2) });
                if (next == 0) break; at += next;
            }
        } finally { if (b != IntPtr.Zero) Marshal.FreeHGlobal(b); }
        foreach (var p in l) { string[] k; string key = p.Pid + "/" + p.Start; if (!known.TryGetValue(key, out k)) known[key] = k = Ask(p.Pid); p.Path = k[0]; p.Line = k[1]; } if (known.Count > 6000) { var alive = new HashSet<string>(l.Select(p => p.Pid + "/" + p.Start)); foreach (var k in known.Keys.Where(k => !alive.Contains(k)).ToList()) { string[] x; known.TryRemove(k, out x); } }
        return l;
    }
    // Services hide their path from everybody else, but Windows has a list of them.
    [StructLayout(LayoutKind.Sequential)] struct SERVICE { public IntPtr Name, Show; public int Type, State, Controls, Code, Special, Check, Wait, Pid, Flags; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManager(string m, string d, int a);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern bool EnumServicesStatusEx(IntPtr m, int level, int type, int state, IntPtr to, int size, out int need, out int n, ref int resume, string group);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
    static Dictionary<int, string> services = new Dictionary<int, string>(); static DateTime servicesAt;
    static string Service(int pid) {
        if ((DateTime.UtcNow - servicesAt).TotalSeconds > 20) { servicesAt = DateTime.UtcNow; var d = new Dictionary<int, string>(); IntPtr m = OpenSCManager(null, null, 4); if (m != IntPtr.Zero) try { int need, n, res = 0; EnumServicesStatusEx(m, 0, 0x30, 1, IntPtr.Zero, 0, out need, out n, ref res, null); int size = need + 8192; IntPtr b = Marshal.AllocHGlobal(size); try { res = 0; if (EnumServicesStatusEx(m, 0, 0x30, 1, b, size, out need, out n, ref res, null)) for (int i = 0; i < n; i++) { var s = (SERVICE)Marshal.PtrToStructure(new IntPtr(b.ToInt64() + i * Marshal.SizeOf(typeof(SERVICE))), typeof(SERVICE)); if (s.Pid != 0) d[s.Pid] = Marshal.PtrToStringUni(s.Name); } } finally { Marshal.FreeHGlobal(b); } } finally { CloseServiceHandle(m); } services = d; }
        string name; if (!services.TryGetValue(pid, out name)) return ""; try { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name)) { string p = Environment.ExpandEnvironmentVariables(Convert.ToString(k.GetValue("ImagePath"))); var m = Regex.Match(p, "^\\s*(?:\"([^\"]+)\"|(.+?\\.exe)(?:\\s|$))", RegexOptions.IgnoreCase); string f = m.Success ? m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value : ""; return f.Length > 3 && f[1] == ':' && File.Exists(f) ? f : ""; } } catch { return ""; }
    }
    static string[] Ask(int pid) { var r = Asked(pid); if (r[0] == "") r[0] = Image(pid); if (r[0] == "") r[0] = Service(pid); return r; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int QueryDosDevice(string d, StringBuilder t, int n); static Dictionary<string, string> disks;
    /// The file of any process: Windows tells it by number, without opening the process.
    static string Image(int pid) {
        IntPtr text = Marshal.AllocHGlobal(2048), b = Marshal.AllocHGlobal(24); try { Marshal.WriteIntPtr(b, new IntPtr(pid)); Marshal.WriteInt16(b, 8, 0); Marshal.WriteInt16(b, 10, 2046); Marshal.WriteInt32(b, 12, 0); Marshal.WriteIntPtr(b, 16, text); int need; if (NtQuerySystemInformation(88, b, 24, out need) != 0) return ""; string p = Marshal.PtrToStringUni(text, Marshal.ReadInt16(b, 8) / 2); if (p.StartsWith("\\??\\")) return p.Substring(4);
            if (disks == null) { var d = new Dictionary<string, string>(); foreach (var x in Environment.GetLogicalDrives()) { var s = new StringBuilder(260); if (QueryDosDevice(x.Substring(0, 2), s, 260) > 0) d[s.ToString()] = x.Substring(0, 2); } disks = d; } foreach (var d in disks) if (p.StartsWith(d.Key + "\\", StringComparison.OrdinalIgnoreCase)) return d.Value + p.Substring(d.Key.Length); return ""; } catch { return ""; } finally { Marshal.FreeHGlobal(text); Marshal.FreeHGlobal(b); }
    }
    static string[] Asked(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return new[] { "", "" }; string path = "", line = "";
        try { var s = new StringBuilder(1024); int n = s.Capacity; if (QueryFullProcessImageName(h, 0, s, ref n)) path = s.ToString(); int need; NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out need); if (need > 16 && need < 1 << 20) { IntPtr b = Marshal.AllocHGlobal(need); try { if (NtQueryInformationProcess(h, 60, b, need, out need) == 0) { int len = Marshal.ReadInt16(b); IntPtr q = Marshal.ReadIntPtr(b, 8); if (len > 0 && q != IntPtr.Zero) line = Marshal.PtrToStringUni(q, len / 2); } } finally { Marshal.FreeHGlobal(b); } } } catch { } finally { CloseHandle(h); } return new[] { path, line };
    }
    static ushort Port(int v) { return (ushort)((v & 0xff) << 8 | v >> 8 & 0xff); }
    /// The open connections, by process.
    public static Dictionary<int, List<Link>> Net() {
        var o = new Dictionary<int, List<Link>>(); foreach (int family in new[] { 2, 23 }) {
            int size = 0; GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0); if (size == 0) continue; size += 4096; IntPtr b = Marshal.AllocHGlobal(size); try {
                if (GetExtendedTcpTable(b, ref size, false, family, 5, 0) != 0) continue; int n = Marshal.ReadInt32(b), row = family == 2 ? 24 : 56; long at = b.ToInt64() + 4;
                for (int i = 0; i < n; i++, at += row) { var p = new IntPtr(at); int state, local, remote, pid; System.Net.IPAddress to; if (family == 2) { state = Marshal.ReadInt32(p); local = Marshal.ReadInt32(p, 8); to = new System.Net.IPAddress((uint)Marshal.ReadInt32(p, 12)); remote = Marshal.ReadInt32(p, 16); pid = Marshal.ReadInt32(p, 20); } else { local = Marshal.ReadInt32(p, 20); var a = new byte[16]; Marshal.Copy(new IntPtr(at + 24), a, 0, 16); to = new System.Net.IPAddress(a); if (to.IsIPv4MappedToIPv6) to = to.MapToIPv4(); remote = Marshal.ReadInt32(p, 44); state = Marshal.ReadInt32(p, 48); pid = Marshal.ReadInt32(p, 52); }
                    if (state != 5 && state != 2) continue; List<Link> l; if (!o.TryGetValue(pid, out l)) o[pid] = l = new List<Link>(); l.Add(new Link { To = to.ToString(), Port = Port(remote), Local = Port(local), Listens = state == 2 }); }
            } finally { Marshal.FreeHGlobal(b); }
        }
        return o;
    }
    /// An address out in the internet, not this PC and not your home.
    public static bool Outside(string ip) { System.Net.IPAddress a; if (!System.Net.IPAddress.TryParse(ip, out a) || System.Net.IPAddress.IsLoopback(a)) return false; var b = a.GetAddressBytes(); if (b.Length == 4) return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] == 172 && b[1] >= 16 && b[1] < 32 || b[0] == 192 && b[1] == 168 || b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] >= 64 && b[1] < 128 || b[0] >= 224); return !(a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast || (b[0] & 0xfe) == 0xfc || b.All(x => x == 0)); }
}

// ---- who signed it. Windows checks the signature itself; what it found is kept, as long as the file stays the same.
static class Signs {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct FILEINFO { public int Size; [MarshalAs(UnmanagedType.LPWStr)] public string Path; public IntPtr File, Subject; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct CATINFO { public int Size, Version; [MarshalAs(UnmanagedType.LPWStr)] public string Catalog; [MarshalAs(UnmanagedType.LPWStr)] public string Tag; [MarshalAs(UnmanagedType.LPWStr)] public string Member; public IntPtr MemberFile, Hash; public int HashSize; public IntPtr Context, Admin; }
    [StructLayout(LayoutKind.Sequential)] struct TRUST { public int Size; public IntPtr Policy, Sip; public int Ui, Revoke, Choice; public IntPtr What; public int Action; public IntPtr State, Url; public int Flags, Context; public IntPtr Settings; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct CATALOG { public int Size; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string File; }
    [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr w, ref Guid action, ref TRUST d);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern bool CryptCATAdminAcquireContext2(out IntPtr a, IntPtr sub, string alg, IntPtr pol, int f);
    [DllImport("wintrust.dll")] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr a, IntPtr file, ref int n, byte[] hash, int f);
    [DllImport("wintrust.dll")] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr a, byte[] hash, int n, int f, IntPtr prev);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern bool CryptCATCatalogInfoFromContext(IntPtr c, ref CATALOG i, int f);
    [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr a, IntPtr c, int f);
    [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr a, int f);

    static readonly ConcurrentDictionary<string, Sign> have = new ConcurrentDictionary<string, Sign>(StringComparer.OrdinalIgnoreCase); static readonly ConcurrentDictionary<string, string> stamp = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); static string file; static bool changed; static readonly object save = new object();
    static string Stamp(string p) { try { var f = new FileInfo(p); return f.Length + "/" + f.LastWriteTimeUtc.Ticks; } catch { return ""; } }
    public static void Open(string data) { file = Path.Combine(data, "signs.txt"); try { foreach (var l in File.ReadLines(file)) { var f = l.Split('\t'); if (f.Length < 10 || f[0] != "3") continue; have[f[1]] = new Sign { State = f[3], By = f[4], Microsoft = f[5] == "1", Company = f[6], About = f[7], Made = long.Parse(f[8]), Product = f[9] }; stamp[f[1]] = f[2]; } } catch { } }
    public static void Keep() { if (!changed || file == null) return; lock (save) { changed = false; try { File.WriteAllLines(file + ".new", have.Take(6000).Select(k => string.Join("\t", new[] { "3", k.Key, stamp.ContainsKey(k.Key) ? stamp[k.Key] : "", k.Value.State, Flat(k.Value.By), k.Value.Microsoft ? "1" : "0", Flat(k.Value.Company), Flat(k.Value.About), k.Value.Made.ToString(), Flat(k.Value.Product) }))); File.Copy(file + ".new", file, true); File.Delete(file + ".new"); } catch { } } }
    static string Flat(string s) { return (s ?? "").Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ').Trim(); }
    public static bool Has(string path) { return have.ContainsKey(path); }
    public static Sign Of(string path) {
        if (string.IsNullOrEmpty(path)) return new Sign { State = "unread" }; Sign s; string now = Stamp(path), was; if (have.TryGetValue(path, out s) && stamp.TryGetValue(path, out was) && was == now) return s;
        s = new Sign(); if (now == "") s.State = "unread"; else { try { s.Made = Out.Unix(File.GetCreationTimeUtc(path).ToFileTimeUtc()); var v = FileVersionInfo.GetVersionInfo(path); s.Company = Flat(v.CompanyName); s.About = Flat(v.FileDescription); s.Product = Flat(v.ProductName); } catch { } try { if (!Package(path, s)) Check(path, s); } catch { s.State = "unread"; } } have[path] = s; stamp[path] = now; changed = true; return s;
    }
    /// Store apps: the whole package is signed, and only Windows can write into that folder.
    static bool Package(string path, Sign s) {
        string root = Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? @"C:\Program Files", "WindowsApps") + "\\"; if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return false; int i = path.IndexOf('\\', root.Length); if (i < 0) return false; string man = path.Substring(0, i) + "\\AppxManifest.xml"; if (!File.Exists(man) || !File.Exists(path.Substring(0, i) + "\\AppxSignature.p7x")) return false;
        string t = File.ReadAllText(man); var m = Regex.Match(t, "Publisher=\"([^\"]+)\""); var n = Regex.Match(t, "<PublisherDisplayName>([^<]+)<"); string pub = m.Success ? System.Net.WebUtility.HtmlDecode(m.Groups[1].Value) : ""; s.State = "package"; s.Microsoft = pub.IndexOf("O=Microsoft Corporation", StringComparison.Ordinal) >= 0; s.By = s.Microsoft ? "Microsoft Corporation" : n.Success && !n.Groups[1].Value.StartsWith("ms-resource") ? System.Net.WebUtility.HtmlDecode(n.Groups[1].Value) : Name(pub); return true;
    }
    static string Name(string subject) { var o = Regex.Match(subject, "(?:^|, )O=(?:\"((?:[^\"]|\"\")+)\"|([^,]+))"); var c = Regex.Match(subject, "(?:^|, )CN=(?:\"((?:[^\"]|\"\")+)\"|([^,]+))"); var m = o.Success ? o : c; return !m.Success ? "" : (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).Trim(); }
    static int Trust(int choice, IntPtr what) { var act = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); var d = new TRUST { Size = Marshal.SizeOf(typeof(TRUST)), Ui = 2, Revoke = 0, Choice = choice, What = what, Action = 1, Flags = 0x1000 | 0x10 }; int r = WinVerifyTrust(new IntPtr(-1), ref act, ref d); d.Action = 2; WinVerifyTrust(new IntPtr(-1), ref act, ref d); return r; }      // nothing is asked on the internet
    static void Who(X509Certificate c, Sign s) { s.By = Name(c.Subject); s.Microsoft = Regex.IsMatch(c.Subject, "(^|, )O=\"?Microsoft Corporation\"?(,|$)"); }
    static void Check(string path, Sign s) {
        var fi = new FILEINFO { Size = Marshal.SizeOf(typeof(FILEINFO)), Path = path }; IntPtr p = Marshal.AllocHGlobal(fi.Size); int r; try { Marshal.StructureToPtr(fi, p, false); r = Trust(1, p); } finally { Marshal.DestroyStructure(p, typeof(FILEINFO)); Marshal.FreeHGlobal(p); }
        X509Certificate cert = null; try { cert = X509Certificate.CreateFromSignedFile(path); } catch { }
        if (r == 0) { s.State = "good"; if (cert != null) Who(cert, s); return; }
        if (Catalog(path, s)) return;      // most of Windows' own files are signed in a list beside them
        if (cert == null) { s.State = "none"; return; } Who(cert, s); uint e = (uint)r; s.State = e == 0x80096010 ? "broken" : "untrusted"; if (s.State == "untrusted") s.Microsoft = false; if (e == 0x800B0101 && !s.Microsoft) s.State = "good";      // only out of date
    }
    static bool Catalog(string path, Sign s) {
        foreach (var alg in new[] { "SHA256", "SHA1" }) {
            IntPtr a; if (!CryptCATAdminAcquireContext2(out a, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue; try { using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                int n = 0; IntPtr fh = f.SafeFileHandle.DangerousGetHandle(); CryptCATAdminCalcHashFromFileHandle2(a, fh, ref n, null, 0); if (n == 0) continue; var h = new byte[n]; if (!CryptCATAdminCalcHashFromFileHandle2(a, fh, ref n, h, 0)) continue; IntPtr c = CryptCATAdminEnumCatalogFromHash(a, h, n, 0, IntPtr.Zero); if (c == IntPtr.Zero) continue;
                try { var ci = new CATALOG { Size = Marshal.SizeOf(typeof(CATALOG)) }; if (!CryptCATCatalogInfoFromContext(c, ref ci, 0)) continue; IntPtr hp = Marshal.AllocHGlobal(n); Marshal.Copy(h, 0, hp, n); var wi = new CATINFO { Size = Marshal.SizeOf(typeof(CATINFO)), Catalog = ci.File, Tag = BitConverter.ToString(h).Replace("-", ""), Member = path, MemberFile = fh, Hash = hp, HashSize = n, Admin = a }; IntPtr wp = Marshal.AllocHGlobal(wi.Size); try { Marshal.StructureToPtr(wi, wp, false); if (Trust(2, wp) != 0) continue; } finally { Marshal.DestroyStructure(wp, typeof(CATINFO)); Marshal.FreeHGlobal(wp); Marshal.FreeHGlobal(hp); }
                    s.State = "good"; try { var cms = new System.Security.Cryptography.Pkcs.SignedCms(); cms.Decode(File.ReadAllBytes(ci.File)); Who(cms.SignerInfos[0].Certificate, s); } catch { s.By = "Microsoft Corporation"; s.Microsoft = path.StartsWith(Know.Win, StringComparison.OrdinalIgnoreCase); } return true; } finally { CryptCATAdminReleaseCatalogContext(a, c, 0); }
            } } catch { } finally { CryptCATAdminReleaseContext(a, 0); }
        }
        return false;
    }
}

/// A reason to look at something, and how much it weighs.
sealed class Why { public string Text; public int Weight; public bool Acts; }      // Acts: it is what the program does, not only what it is
/// A program on the map: all running processes that belong to one app.
sealed class App {
    public string Key, Name, Path = "", By = "", Owner = "", OwnerPath = ""; public int Group, Score; public Sign Sign; public List<Proc> Procs = new List<Proc>(); public List<Why> Whys = new List<Why>(); public long First, Mem; public double Load; public bool Trusted, Stopped, Offline, Online, Helper; public string Using = "";
    public long Start { get { return Procs.Count == 0 ? 0 : Out.Unix(Procs.Min(p => p.Start == 0 ? long.MaxValue : p.Start)); } }
}

static class Know {
    public static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant(), Me = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).ToLowerInvariant(), Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData).ToLowerInvariant(), Roam = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData).ToLowerInvariant(), Drive = Win.Substring(0, 2);
    /// Windows' own programs, and where the real ones are.
    public static readonly Dictionary<string, string[]> Real = new Dictionary<string, string[]>();
    static Know() {
        foreach (var n in "svchost lsass services csrss winlogon smss wininit dwm taskhostw runtimebroker conhost spoolsv sihost ctfmon fontdrvhost dllhost searchindexer taskmgr lsm rundll32 regsvr32 cmd wscript cscript mshta wmiprvse msdtc audiodg dashost logonui userinit backgroundtaskhost applicationframehost smartscreen consent securityhealthservice securityhealthsystray wudfhost werfault systemsettingsbroker useroobebroker lsaiso ntoskrnl wlanext unsecapp sppsvc compattelrunner searchprotocolhost searchfilterhost openwith wuauclt tiworker trustedinstaller".Split(' ')) Real[n + ".exe"] = new[] { Win + "\\system32\\", Win + "\\syswow64\\", Win + "\\winsxs\\", Win + "\\servicing\\", Win + "\\uus\\", Win + "\\systemapps\\", Win + "\\immersivecontrolpanel\\" }; Real["explorer.exe"] = new[] { Win + "\\explorer.exe", Win + "\\syswow64\\", Win + "\\winsxs\\" };
    }
    static readonly string[] famous = "chrome firefox msedge discord spotify steam telegram whatsapp slack teams zoom obs64 vlc notepad++ python pythonw node code onedrive dropbox skype opera brave epicgameslauncher nvcontainer adobe".Split(' ');
    public static readonly HashSet<string> Never = new HashSet<string> { "system", "registry", "memory compression", "secure system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe" };
    /// Hosts that run what somebody else wrote: signed by Microsoft, used by everybody.
    public static readonly HashSet<string> Hosts = new HashSet<string> { "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "conhost.exe", "openconsole.exe" };

    static int Far(string a, string b) { var d = new int[a.Length + 1, b.Length + 1]; for (int i = 0; i <= a.Length; i++) d[i, 0] = i; for (int j = 0; j <= b.Length; j++) d[0, j] = j; for (int i = 1; i <= a.Length; i++) for (int j = 1; j <= b.Length; j++) { d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)); if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1); } return d[a.Length, b.Length]; }
    static string Plain(string s) { return s.Replace("0", "o").Replace("1", "l").Replace("i", "l").Replace("rn", "m").Replace("vv", "w").Replace("5", "s").Replace("3", "e").Replace("\u0430", "a").Replace("\u0435", "e").Replace("\u043e", "o").Replace("\u0441", "c").Replace("\u0440", "p"); }
    /// A name that is nearly, but not quite, the one of something you know: svch0st.exe, scvhost.exe, chrorne.exe.
    public static string Nearly(string exe) {
        string n = exe.ToLowerInvariant(); if (n.EndsWith(".exe")) n = n.Substring(0, n.Length - 4); if (n.Length < 5 || Real.ContainsKey(n + ".exe") || famous.Contains(n)) return null; string p = Plain(n);
        foreach (var r in Real.Keys.Select(k => k.Substring(0, k.Length - 4)).Concat(famous)) { if (r.Length < 5) continue; if (Plain(r) == p || r.Length > 5 && Math.Abs(r.Length - n.Length) < 2 && Far(r, n) == 1 && r[0] == n[0] && !(n.Length > r.Length && (n.EndsWith("w") || char.IsDigit(n[n.Length - 1])))) return r; } return null;
    }
    static readonly Regex id = new Regex(@"[0-9a-f]{8,}|\{[0-9a-f-]+\}", RegexOptions.IgnoreCase);
    /// The folder an app lives in: the first one that is its own.
    public static string Home(string path) {
        string p = path.ToLowerInvariant(); foreach (var b in new[] { Local + "\\programs\\", Local + "\\packages\\", Local + "\\", Roam + "\\", Drive + "\\program files\\windowsapps\\", Drive + "\\program files (x86)\\steam\\steamapps\\common\\", Drive + "\\program files\\", Drive + "\\program files (x86)\\", Drive + "\\programdata\\" }) if (p.StartsWith(b)) { int i = p.IndexOf('\\', b.Length); return i < 0 ? "" : p.Substring(0, i); }
        var m = Regex.Match(p, @"^[a-z]:\\(?:.*\\)?steamapps\\common\\[^\\]+"); return m.Success ? m.Value : "";
    }
}

static class Warn {
    static readonly Regex enc = new Regex(@"\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}", RegexOptions.IgnoreCase), pull = new Regex(@"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|net\.webclient|start-bitstransfer|\bcurl\b|\bwget\b", RegexOptions.IgnoreCase), run = new Regex(@"\biex\b|invoke-expression|frombase64string|reflection\.assembly|virtualalloc|createthread", RegexOptions.IgnoreCase), hid = new Regex(@"-w(indowstyle)?\s+h(idden)?\b", RegexOptions.IgnoreCase);
    static readonly string[] offices = { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe" };
    static readonly HashSet<int> badPorts = new HashSet<int> { 1337, 3333, 4444, 4445, 5555, 6666, 6667, 6697, 7777, 9001, 9030, 14433, 14444, 31337, 45700 };
    static void Add(App a, int w, string text, bool acts = false) { if (!a.Whys.Any(y => y.Text == text)) a.Whys.Add(new Why { Text = text, Weight = w, Acts = acts }); }

    /// What the program is: its name, its signature, where it lies.
    public static void File(App a) {
        string path = a.Path, p = path.ToLowerInvariant(), exe = Path.GetFileName(p), dir = p.Length > exe.Length ? p.Substring(0, p.Length - exe.Length) : ""; var s = a.Sign; if (p == "") return; bool good = s.State == "good" || s.State == "package"; string[] real;
        if (Know.Real.TryGetValue(exe, out real) && !real.Any(r => p.StartsWith(r)) && !(s.Microsoft && good)) Add(a, 95, "It is called " + exe + " like a part of Windows, but it isn\u2019t in Windows\u2019 folder and Microsoft didn\u2019t sign it");
        else { string near = Know.Nearly(exe); if (near != null && !(good && s.Microsoft)) Add(a, good ? 10 : Know.Real.ContainsKey(near + ".exe") ? 75 : 45, "Its name is nearly, but not quite, \u201C" + near + "\u201D"); }
        if (s.State == "broken") Add(a, 80, "The file was changed after it was signed"); else if (s.State == "untrusted") Add(a, 40, "It is signed, but by nobody Windows trusts" + (s.By == "" ? "" : ": \u201C" + s.By + "\u201D"));
        if (!good && Regex.IsMatch(s.Company, "microsoft", RegexOptions.IgnoreCase) && !Know.Home(p).Contains("windowsapps")) Add(a, 50, "It says it is from Microsoft, but Microsoft didn\u2019t sign it");
        if (Regex.IsMatch(exe, @"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip|rar|html?)\s*\.(exe|scr|com|pif|bat|cmd)$")) Add(a, 80, "It pretends to be a document: the name ends in two types"); if (exe.IndexOf('\u202e') >= 0) Add(a, 90, "Its name has a hidden sign that turns letters around"); if (Regex.IsMatch(exe, @"\s{6,}")) Add(a, 60, "Its name hides the real ending behind many spaces"); if (Regex.IsMatch(exe, @"\.(scr|pif|com)$") && !p.StartsWith(Know.Win)) Add(a, 35, "An unusual kind of program (" + Path.GetExtension(exe) + ")");
        if (good && !dir.Contains("$recycle.bin")) return;      // the place only matters for what nobody vouches for
        bool own = a.Helper; Action<bool, int, string> at = (yes, w, t) => { if (yes) Add(a, w, t); };
        at(dir.Contains("$recycle.bin"), 70, "It runs from the Recycle Bin"); at(dir.StartsWith(Know.Win + "\\temp") || new[] { "\\fonts\\", "\\tasks\\", "\\debug\\", "\\tracing\\", "\\media\\", "\\help\\", "\\cursors\\" }.Any(x => dir.StartsWith(Know.Win + x)), 55, "It runs from a folder of Windows where no programs belong"); at(dir.StartsWith(Know.Drive + "\\users\\public"), 45, "It runs from the public folder, which every program can write to"); at(!own && dir.StartsWith(Know.Local + "\\temp"), 35, "It runs from the folder for temporary files"); at(!own && dir.StartsWith(Know.Me + "\\downloads"), 12, "It runs right from Downloads");
        at(!own && (dir == Know.Local + "\\" || dir == Know.Roam + "\\" || dir == Know.Drive + "\\programdata\\" || dir == Know.Me + "\\"), 35, "It lies loose in a folder where apps normally have one of their own"); at(dir.Contains("\\start menu\\programs\\startup"), 30, "It lies in the startup folder"); at(p.StartsWith(Know.Win + "\\") && !dir.StartsWith(Know.Win + "\\temp") && s.State == "none", 20, "It is in Windows\u2019 folder without a signature");
        try { var f = System.IO.File.GetAttributes(path); at((f & FileAttributes.Hidden) != 0, 25, "The file is hidden"); at((f & FileAttributes.System) != 0 && !p.StartsWith(Know.Win), 15, "The file is marked as part of the system"); } catch { }
        if (!own) { string from = Web(path); at(from != null, 12, "It was downloaded from the internet" + (string.IsNullOrEmpty(from) ? "" : " (" + from + ")")); if (s.Made > 0 && Out.Now - s.Made < 86400) Add(a, 10, "The file is less than a day old"); if (s.Company == "" && s.About == "") Add(a, 8, "It doesn\u2019t say who made it"); if (Dense(path)) Add(a, 15, "Its code is packed, so nobody can look inside"); }
    }
    /// Where Windows noted that a file was downloaded from; null when it wasn't.
    static string Web(string path) { IntPtr h = CreateFile(path + ":Zone.Identifier", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero); if (h == new IntPtr(-1)) return null; try { using (var r = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(h, true), FileAccess.Read))) { string t = r.ReadToEnd(); if (!Regex.IsMatch(t, "ZoneId=[34]")) return null; var m = Regex.Match(t, @"HostUrl=https?://([^/\r\n]+)"); return m.Success ? m.Groups[1].Value : ""; } } catch { return null; } }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr x, uint h, uint f, IntPtr t);
    static bool Dense(string path) { try { using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { long len = f.Length; if (len < 65536) return false; var b = new byte[65536]; f.Seek(Math.Min(len / 4, 1 << 20), SeekOrigin.Begin); int n = f.Read(b, 0, b.Length); var c = new int[256]; for (int i = 0; i < n; i++) c[b[i]]++; double e = 0; foreach (int v in c) if (v > 0) { double q = (double)v / n; e -= q * Math.Log(q, 2); } f.Seek(0, SeekOrigin.Begin); n = f.Read(b, 0, 4096); string head = Encoding.ASCII.GetString(b, 0, n); return e > 7.6 || head.Contains("UPX0"); } } catch { return false; } }

    /// What a process does: its command line, who started it, whom it talks to.
    public static void Doing(App a, Proc p, Proc parent, App by) {
        string exe = p.Name.ToLowerInvariant(), l = p.Line ?? "", low = l.ToLowerInvariant(); bool shell = exe == "powershell.exe" || exe == "pwsh.exe";
        if (shell) { bool e = enc.IsMatch(l), d = pull.IsMatch(l), r = run.IsMatch(l), h = hid.IsMatch(l); if (d && r) Add(a, 65, "A PowerShell command that loads something from the internet and runs it at once", true); else if (e && h) Add(a, 45, "A hidden PowerShell with a scrambled command", true); else if (e) Add(a, 18, "A PowerShell with a scrambled command", true); if (low.Contains("add-mppreference") && low.Contains("exclusion") || low.Contains("set-mppreference") && low.Contains("disable")) Add(a, 90, "It tells Windows Defender to look away", true); }
        if (exe == "mshta.exe" && Regex.IsMatch(low, "https?:|javascript:|vbscript:")) Add(a, 70, "A web page that runs as a program (mshta)", true); if (exe == "regsvr32.exe" && low.Contains("scrobj") && low.Contains("http")) Add(a, 85, "It loads a script from the internet through regsvr32", true); if (exe == "rundll32.exe" && Regex.IsMatch(low, "javascript:|\\\\temp\\\\[^ ]+\\.(tmp|dat|png|jpg)")) Add(a, 75, "It starts code from an odd place through rundll32", true);
        if (exe == "certutil.exe" && Regex.IsMatch(low, "urlcache|-decode")) Add(a, 60, "It uses a certificate tool to download or unpack something", true); if (exe == "bitsadmin.exe" && low.Contains("transfer")) Add(a, 35, "It downloads in the background with bitsadmin", true);
        if (Regex.IsMatch(low, @"vssadmin(\.exe)?""?\s+delete|wbadmin(\.exe)?""?\s+delete|bcdedit(\.exe)?""?.*recoveryenabled.*no|shadowcopy\s+delete")) Add(a, 95, "It deletes the backups Windows keeps. Ransomware does that first", true); if (Regex.IsMatch(low, @"\bnet1?(\.exe)?""?\s+(user|localgroup)\s+.*\/add")) Add(a, 45, "It creates a user account or gives one more rights", true);
        if ((exe == "wscript.exe" || exe == "cscript.exe") && Regex.IsMatch(low, @"\\(temp|downloads|public)\\")) Add(a, 50, "A script from Temp, Downloads or the public folder", true);
        if (parent != null) {
            string pe = parent.Name.ToLowerInvariant(); if (offices.Contains(pe) && (Know.Hosts.Contains(exe) && exe != "conhost.exe" || a.Group == 3)) Add(a, 70, "A document started it (" + parent.Name + ")", true);
            if (exe == "svchost.exe" && p.Session == 0 && pe != "services.exe" && pe != "msmpeng.exe" && pe != "svchost.exe") Add(a, 40, "Windows normally starts it in another way (here: " + parent.Name + ")", true); if (exe == "lsass.exe" && pe != "wininit.exe") Add(a, 70, "Windows normally starts it in another way (here: " + parent.Name + ")", true);
        }
        if (a.Sign.State == "good" || a.Sign.State == "package") return; bool young = a.First > 0 && Out.Now - a.First < 900; var far = p.Links.Where(k => !k.Listens && Look.Outside(k.To)).ToList();
        if (far.Any(k => badPorts.Contains(k.Port))) Add(a, 40, "It talks to " + far.First(k => badPorts.Contains(k.Port)).To + " on a port that miners and remote control tools like", true); if (young && far.Count > 0 && !a.Helper) Add(a, 22, "It went online right after it ran for the first time", true); if (far.Select(k => k.To).Distinct().Count() > 60) Add(a, 28, "It talks to very many computers at once", true);
    }
    public static void Judge(App a) { int s = a.Whys.Sum(w => w.Weight); a.Score = Math.Min(100, s); if (a.Trusted) return; if (a.Score >= 90) a.Group = 5; else if (a.Score >= 45) a.Group = 4; }
}

/// All of it together: processes become apps, apps become groups.
static class Tower {
    public static readonly string[] Groups = { "Windows", "Known apps", "Helpers of apps", "Unsigned", "Suspicious", "Likely malware" };
    static readonly Dictionary<string, KeyValuePair<long, long>> cpu = new Dictionary<string, KeyValuePair<long, long>>();
    static readonly Dictionary<string, List<Why>> files = new Dictionary<string, List<Why>>(StringComparer.OrdinalIgnoreCase);
    public static Dictionary<string, long> Seen = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase); public static HashSet<string> Trust = new HashSet<string>(StringComparer.OrdinalIgnoreCase); public static Dictionary<string, List<Why>> Watched = new Dictionary<string, List<Why>>(StringComparer.OrdinalIgnoreCase); public static double Load; public static long Mem;
    public static void Read(string data) {
        try { var d = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase); foreach (var l in File.ReadLines(Path.Combine(data, "seen.txt"))) { int i = l.IndexOf('\t'); long t; if (i > 0 && long.TryParse(l.Substring(0, i), out t)) d[l.Substring(i + 1)] = t; } Seen = d; } catch { }
        try { Trust = new HashSet<string>(File.ReadLines(Path.Combine(data, "trust.txt")), StringComparer.OrdinalIgnoreCase); } catch { Trust = new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
        try { var w = new Dictionary<string, List<Why>>(StringComparer.OrdinalIgnoreCase); foreach (var l in File.ReadLines(Path.Combine(data, "watched.txt"))) { var f = l.Split('\t'); int n; if (f.Length < 3 || !int.TryParse(f[1], out n)) continue; if (!w.ContainsKey(f[0])) w[f[0]] = new List<Why>(); w[f[0]].Add(new Why { Text = f[2], Weight = n, Acts = true }); } Watched = w; } catch { }
    }
    /// The path without version numbers and random parts: an update isn't a new program.
    public static string Plain(string p) { return Regex.Replace(Regex.Replace(Regex.Replace(Regex.Replace(p.ToLowerInvariant(), @"\{[0-9a-f-]+\}", "{*}"), @"\d+([._]\d+)+", "*"), @"-[0-9a-f]{8,}(?=\.exe$)", "-*"), @"\\(is-|nsu?|_iu|7zs)[0-9a-z]+(\.tmp)?(?=\\)", "\\$1*"); }
    static string Mark(string path) { try { var f = new FileInfo(path); return path + "|" + f.Length + "|" + f.LastWriteTimeUtc.Ticks; } catch { return path; } }
    public static string TrustMark(App a) { return Mark(a.Path); }

    /// Unsigned programs of one app in Program Files are one; anywhere else each file stands for itself.
    static string Shared(string home, string path) { return home.StartsWith(Know.Drive + "\\program files") ? "home:" + home : path; }
    static string home0(Proc p) { return Know.Home(p.Path); }
    static readonly Dictionary<string, string> mates = new Dictionary<string, string>();
    /// Unsigned, but in the folder of an app in Program Files whose main program is signed: a part of that app.
    static string Mates(string home, List<Proc> all) {
        string r; if (mates.TryGetValue(home, out r)) return r; r = null; if (home.StartsWith(Know.Drive + "\\program files")) try { foreach (var f in Directory.GetFiles(home, "*.exe").Take(12)) { var s = Signs.Of(f); if (s.State == "good") { r = Path.GetFileName(home); r = char.ToUpperInvariant(r[0]) + r.Substring(1); if (s.Product != "" && s.Product.Length < 32) r = Tidy(s.Product); break; } } } catch { } return mates[home] = r;
    }
    static bool Inside(string path, string home) { return home != "" && path.StartsWith(home + "\\", StringComparison.OrdinalIgnoreCase); }
    /// The app a process without a name of its own belongs to: up the family to the first real app, when its file lies with that app (or is only a tool the app uses).
    static Proc Owner(Proc p, Dictionary<int, Proc> by) {
        var q = p; string at = p.Path; string home = Know.Home(at); for (int i = 0; i < 6; i++) {
            Proc up; if (!by.TryGetValue(q.Parent, out up) || up.Start > q.Start || up == q) return null; string n = up.Name.ToLowerInvariant(); if (n == "explorer.exe" || n == "services.exe" || n == "svchost.exe" || n == "wininit.exe" || n == "userinit.exe" || n == "winlogon.exe") return null; q = up; if (Know.Hosts.Contains(n) || up.Path == "") continue; var s = Signs.Of(up.Path); bool real = s.State == "good" || s.State == "package"; if (!real && Know.Home(up.Path) == "") continue; return up;
        } return null;
    }
    public static List<App> Now(string data, bool full) {
        var all = Look.Now(); var net = Look.Net(); var by = new Dictionary<int, Proc>(); foreach (var p in all) by[p.Pid] = p; long now = DateTime.UtcNow.ToFileTimeUtc(); double sum = 0; Mem = 0; int cores = Environment.ProcessorCount; var using_ = Uses.Now();
        foreach (var p in all) { List<Link> l; if (net.TryGetValue(p.Pid, out l)) p.Links = l; string k = p.Pid + "/" + p.Start; KeyValuePair<long, long> was; if (cpu.TryGetValue(k, out was) && now > was.Key) p.Load = Math.Max(0, Math.Min(100, 100.0 * (p.Cpu - was.Value) / (now - was.Key) / cores)); cpu[k] = new KeyValuePair<long, long>(now, p.Cpu); sum += p.Load; Mem += p.Mem; } Load = Math.Min(100, sum); if (cpu.Count > 4000) { var alive = new HashSet<string>(all.Select(p => p.Pid + "/" + p.Start)); foreach (var k in cpu.Keys.Where(k => !alive.Contains(k)).ToList()) cpu.Remove(k); }
        System.Threading.Tasks.Parallel.ForEach(all.Select(p => p.Path).Where(p => p != "").Distinct(StringComparer.OrdinalIgnoreCase), new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 4 }, p => Signs.Of(p));
        var apps = new Dictionary<string, App>(StringComparer.OrdinalIgnoreCase); foreach (var p in all.OrderBy(p => p.Start)) {
            string n = p.Name.ToLowerInvariant(), low = p.Path.ToLowerInvariant(); var s = Signs.Of(p.Path); int group; string key, name, owner = "", ownerPath = ""; bool good = s.State == "good" || s.State == "package", helper = false; string sub = "";
            if (p.Path == "" || !low.Contains("\\")) { bool kernel = p.Pid == 4 || p.Parent == 4 || p.Parent == 0; string[] r; group = kernel || Know.Real.TryGetValue(n, out r) || Know.Never.Contains(n) ? 0 : 3; key = "name:" + n; name = Nice(p.Name, null); s = new Sign { State = "unread" }; }
            else if (good && s.Microsoft && (low.StartsWith(Know.Win + "\\") || low.StartsWith(Know.Drive + "\\programdata\\microsoft\\windows defender\\"))) {
                group = 0; key = p.Path; name = Nice(p.Name, s); if (Know.Hosts.Contains(n)) { var o = Owner(p, by); if (o != null) { var os = Signs.Of(o.Path); group = 1; helper = true; string h = Know.Home(o.Path); key = AppKey(o, os); name = AppName(o, os); owner = name; ownerPath = o.Path; } }
            } else {
                string home = Know.Home(p.Path); if (good && !Know.Hosts.Contains(n)) { group = 1; key = AppKey(p, s); name = AppName(p, s); }
                else { var o = Owner(p, by); var os = o == null ? null : Signs.Of(o.Path); bool related = o != null && (good || Inside(p.Path, Know.Home(o.Path)) || Family(p, o, os)); if (related && !good && os.State != "good" && os.State != "package") { group = 3; key = Shared(home, p.Path); name = Nice(p.Name, s); } else if (related) { group = good ? 1 : 2; helper = true; owner = AppName(o, os); ownerPath = o.Path; key = good ? AppKey(o, os) : p.Path; name = good ? owner : Nice(p.Name, s); } else { group = good ? 1 : 3; key = good ? AppKey(p, s) : Shared(home, p.Path); name = good ? AppName(p, s) : Nice(p.Name, s); } }
            }
            if (group == 3 && p.Path != "" && home0(p) != "") { string who = Mates(home0(p), all); if (who != null) { group = 2; helper = true; owner = who; ownerPath = ""; } }
            App a; if (!apps.TryGetValue(key, out a)) { apps[key] = a = new App { Key = key, Name = name, Path = helper && ownerPath != "" && group == 1 ? ownerPath : p.Path, Group = group, Helper = group == 2, Owner = group == 2 ? owner : "", OwnerPath = group == 2 ? ownerPath : "" }; a.Sign = a.Path == p.Path ? s : Signs.Of(a.Path); a.By = a.Sign.By != "" ? a.Sign.By : a.Sign.Company; long f; a.First = Seen.TryGetValue(Plain(a.Path), out f) ? f : 0; }
            a.Procs.Add(p); a.Mem += p.Mem; a.Load += p.Load; if (p.Links.Any(k => !k.Listens && Look.Outside(k.To))) a.Online = true; string u; if (p.Path != "" && using_.TryGetValue(p.Path, out u) && a.Using.IndexOf(u) < 0) a.Using += (a.Using == "" ? "" : ", ") + u;
        }
        foreach (var a in apps.Values) {
            a.Trusted = Trust.Count > 0 && a.Path != "" && Trust.Contains(Mark(a.Path)); if (a.Group != 0 || a.Sign.State == "broken" || a.Path != "" && a.Sign.State != "good") { List<Why> w; string fk = a.Path + "|" + a.Sign.State + "|" + a.Helper; if (!files.TryGetValue(fk, out w)) { Warn.File(a); files[fk] = a.Whys.ToList(); } else a.Whys.AddRange(w); }
            foreach (var p in a.Procs) { Proc up; by.TryGetValue(p.Parent, out up); if (up != null && up.Start > p.Start) up = null; Warn.Doing(a, p, up, null); } List<Why> seen; if (a.Path != "" && Watched.TryGetValue(a.Path, out seen)) foreach (var w in seen) if (!a.Whys.Any(y => y.Text == w.Text)) a.Whys.Add(w); Warn.Judge(a);
        }
        Signs.Keep(); return apps.Values.ToList();
    }
    static bool Family(Proc p, Proc o, Sign os) {      // a helper an app keeps in its data folder: %AppData%\Fenn\... started by Fenn
        string a = Know.Home(p.Path), b = Path.GetFileNameWithoutExtension(o.Path).ToLowerInvariant(); if (a == "") return false; string f = Path.GetFileName(a); return f.Length > 2 && (b.StartsWith(f) || f.StartsWith(b) || f == "temp" && p.Path.ToLowerInvariant().Contains("\\" + b));
    }
    static string AppKey(Proc p, Sign s) { string h = Know.Home(p.Path); return h == "" ? p.Path : "home:" + h + (s.State == "good" || s.State == "package" ? "|" + s.By : "|" + p.Path); }
    static string AppName(Proc p, Sign s) {
        string h = Know.Home(p.Path); if (h.Contains("\\windowsapps\\")) { string f = Path.GetFileName(h).Split('_')[0]; int d = f.LastIndexOf('.'); f = d > 0 && d < f.Length - 1 ? p.Path.Substring(p.Path.ToLowerInvariant().IndexOf(f) + d + 1, f.Length - d - 1) : f; if (f.StartsWith("Windows") && f.Length > 9) f = f.Substring(7); if (f.StartsWith("Fenn")) return "Fenn"; if (Regex.IsMatch(f, "[0-9A-F]{6}") && s.About != "") return Tidy(s.About); return Words(f); }
        if (h != "" && s.Product != "" && s.Product.Length < 36 && !s.Product.Contains(":") && !Regex.IsMatch(s.Product, "operating system", RegexOptions.IgnoreCase)) return Tidy(s.Product);
        return Speaks(s.About) && s.About.Length < 40 ? Tidy(s.About) : Nice(p.Name, s);
    }
    public static string Tidy(string s) { s = Regex.Replace(s, @"\s*(\(R\)|\(TM\)|\u00ae|\u2122)", ""); if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) s = s.Substring(0, s.Length - 4); if (Regex.IsMatch(s, "^nvcontainer$", RegexOptions.IgnoreCase)) return "NVIDIA Container"; if (Regex.IsMatch(s, @"^nvdisplay\.container$", RegexOptions.IgnoreCase)) return "NVIDIA Display"; s = s.Replace('_', ' '); return Regex.IsMatch(s, "^([A-Z][a-z]+){3,}$") ? Words(s) : s; }
    /// Some makers put a checksum where the name should be.
    static bool Speaks(string s) { return s != "" && !Regex.IsMatch(s, "^(SHA|MD5)|:0x", RegexOptions.IgnoreCase); }
    public static string Words(string s) { var b = new StringBuilder(); for (int i = 0; i < s.Length; i++) { if (i > 1 && char.IsUpper(s[i]) && !char.IsUpper(s[i - 1])) b.Append(' '); b.Append(s[i]); } return b.ToString(); }
    static string Nice(string exe, Sign s) { if (s != null && Speaks(s.About) && s.About.Length < 44 && s.State == "good") return Tidy(s.About); string n = exe; if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) n = n.Substring(0, n.Length - 4); n = Tidy(Regex.Replace(n, "-[0-9a-f]{8,}$", "")); return n.Length > 1 && char.IsLower(n[0]) ? char.ToUpperInvariant(n[0]) + n.Substring(1) : n; }
}

/// Microphone, camera and location: Windows writes down who used them last, and since when.
static class Uses {
    const string At = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\"; static readonly string[][] what = { new[] { "microphone", "microphone" }, new[] { "webcam", "camera" }, new[] { "location", "location" } };
    public sealed class Use { public string What, Path; public long From, To; }
    public static List<Use> All() {
        var o = new List<Use>(); foreach (var w in what) try { using (var k = Registry.CurrentUser.OpenSubKey(At + w[0])) { if (k == null) continue; Action<RegistryKey, string, bool> one = (r, n, desk) => { long a = Num(r.GetValue("LastUsedTimeStart")), b = Num(r.GetValue("LastUsedTimeStop")); if (a > 0) o.Add(new Use { What = w[1], Path = desk ? n.Replace('#', '\\') : n, From = Out.Unix(a), To = b == 0 ? 0 : Out.Unix(b) }); };
            foreach (var n in k.GetSubKeyNames()) if (n != "NonPackaged") using (var r = k.OpenSubKey(n)) one(r, n, false); using (var d = k.OpenSubKey("NonPackaged")) if (d != null) foreach (var n in d.GetSubKeyNames()) using (var r = d.OpenSubKey(n)) one(r, n, true); } } catch { } return o;
    }
    static long Num(object o) { return o is long ? (long)o : o is int ? (int)o : 0; }
    static Dictionary<string, string> last = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public static Dictionary<string, string> Now() { var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); foreach (var u in All().Where(u => u.To == 0 || u.To < u.From)) d[u.Path] = d.ContainsKey(u.Path) ? d[u.Path] + ", " + u.What : u.What; return last = d; }
}

/// Something that happened. new, start, install, remove, update, microphone, camera, location, net, auto, warn, end, block, allow
sealed class Event { public long At; public string Kind, Path, Name, More; }
static class Diary {
    static string File_(string data, DateTime d) { return Path.Combine(data, "events-" + d.ToString("yyyyMM", CultureInfo.InvariantCulture) + ".txt"); }
    static string Flat(string s) { return (s ?? "").Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' '); }
    public static void Write(string data, IEnumerable<Event> l) { foreach (var g in l.GroupBy(e => File_(data, new DateTime(1970, 1, 1).AddSeconds(e.At)))) try { File.AppendAllLines(g.Key, g.OrderBy(e => e.At).Select(e => e.At + "\t" + e.Kind + "\t" + Flat(e.Path) + "\t" + Flat(e.Name) + "\t" + Flat(e.More))); } catch { } }
    public static void Write(string data, string kind, string path, string name, string more) { Write(data, new[] { new Event { At = Out.Now, Kind = kind, Path = path, Name = name, More = more } }); }
    public static List<Event> Read(string data, long from) { var o = new List<Event>(); foreach (var f in Directory.GetFiles(data, "events-*.txt").OrderBy(x => x)) try { string m = Path.GetFileNameWithoutExtension(f).Substring(7); var end = DateTime.ParseExact(m, "yyyyMM", CultureInfo.InvariantCulture).AddMonths(1); if ((end - new DateTime(1970, 1, 1)).TotalSeconds < from) continue; using (var r = new StreamReader(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))) { string l; while ((l = r.ReadLine()) != null) { var p = l.Split('\t'); long t; if (p.Length > 4 && long.TryParse(p[0], out t) && t >= from) o.Add(new Event { At = t, Kind = p[1], Path = p[2], Name = p[3], More = p[4] }); } } } catch { } return o.OrderBy(e => e.At).ToList(); }
}

// Stays and watches. A look at the list of processes every two seconds costs next to nothing; everything else comes less often.
sealed class Watch {
    readonly string data; readonly Dictionary<string, int> running = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase); readonly Dictionary<string, long> started = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase), warned = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase), busy = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
    HashSet<string> pids = new HashSet<string>(), net, installs, autos; readonly Dictionary<string, Uses.Use> uses = new Dictionary<string, Uses.Use>(StringComparer.OrdinalIgnoreCase); readonly Dictionary<string, List<long>> calls = new Dictionary<string, List<long>>(); readonly HashSet<string> open = new HashSet<string>(); bool fresh, soon;
    public Watch(string data) { this.data = data; }
    string F(string n) { return Path.Combine(data, n); }
    static HashSet<string> Lines(string f) { try { return new HashSet<string>(File.ReadAllLines(f), StringComparer.OrdinalIgnoreCase); } catch { return null; } }
    void Tell(string kind, string path, string name, string more) { Diary.Write(data, kind, path, name, more); Out.Say("event|" + kind + "|" + Out.E64(name) + "|" + Out.E64(more) + "|" + Out.E64(path)); }
    static string NameOf(string path) { if (path.IndexOf('\\') < 0) { string n = path.Split('_')[0]; int d = n.LastIndexOf('.'); return d > 0 ? n.Substring(d + 1) : n; } var s = Signs.Of(path); return s.About != "" && s.About.Length < 44 ? s.About : Path.GetFileNameWithoutExtension(path); }

    // ---- what is installed, and what starts by itself
    static Dictionary<string, long> Installed() {
        var o = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase); foreach (var root in new[] { new { K = Registry.LocalMachine, P = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" }, new { K = Registry.LocalMachine, P = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" }, new { K = Registry.CurrentUser, P = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" } }) try { using (var k = root.K.OpenSubKey(root.P)) { if (k == null) continue; foreach (var n in k.GetSubKeyNames()) using (var a = k.OpenSubKey(n)) { string name = Convert.ToString(a.GetValue("DisplayName")); if (name == "" || Convert.ToString(a.GetValue("SystemComponent")) == "1" || a.GetValue("ParentKeyName") != null) continue; string key = name + "\t" + Convert.ToString(a.GetValue("Publisher")); long t = Changed(a), was; if (!o.TryGetValue(key, out was) || t > was) o[key] = t; } } } catch { }
        string apps = Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? "", "WindowsApps"); try { using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages")) if (k != null) foreach (var n in k.GetSubKeyNames()) { if (n.Contains("_neutral_") || n.EndsWith("_cw5n1h2txyewy") || n.StartsWith("Microsoft") && (n.Contains("VCLibs") || n.Contains("NET.") || n.Contains("UI.Xaml") || n.Contains("Runtime"))) continue; using (var a = k.OpenSubKey(n)) { string shown = Convert.ToString(a.GetValue("DisplayName")), last = n.Split('_')[0].Split('.').Last(); if (shown == "" || shown.StartsWith("@") || shown.StartsWith("ms-")) shown = Tower.Words(last); if (shown.Length < 2 || Regex.IsMatch(shown, "^[0-9A-F ]{6,}$")) continue; o["Store: " + shown + "\t" + n.Split('_')[0]] = Changed(a); } } } catch { }
        return o;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle k, IntPtr c, IntPtr cl, IntPtr r, IntPtr s, IntPtr ms, IntPtr mc, IntPtr v, IntPtr mv, IntPtr md, IntPtr sd, out long time);
    static long Changed(RegistryKey k) { long t; return RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out t) == 0 ? Out.Unix(t) : 0; }
    /// name, tab, what it starts
    public static HashSet<string> Autostart() {
        var o = new HashSet<string>(StringComparer.OrdinalIgnoreCase); foreach (var k0 in new[] { Registry.CurrentUser, Registry.LocalMachine }) foreach (var p in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" }) try { using (var k = k0.OpenSubKey(p)) if (k != null) foreach (var n in k.GetValueNames()) o.Add(n + "\t" + k.GetValue(n)); } catch { }
        foreach (var d in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup }) try { foreach (var f in Directory.GetFiles(Environment.GetFolderPath(d))) if (!f.EndsWith("desktop.ini")) o.Add(Path.GetFileNameWithoutExtension(f) + "\t" + f); } catch { }
        try { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")) foreach (var n in k.GetSubKeyNames()) using (var s = k.OpenSubKey(n)) { object st = s.GetValue("Start"); string im = Convert.ToString(s.GetValue("ImagePath")); if (st is int && (int)st == 2 && im != "" && im.IndexOf("svchost.exe", StringComparison.OrdinalIgnoreCase) < 0 && !im.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) o.Add(Regex.Replace(n, "_[0-9a-f]{4,}$", "") + " (service)\t" + Environment.ExpandEnvironmentVariables(im)); } } catch { }
        try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree")) if (k != null) foreach (var n in k.GetSubKeyNames()) if (n != "Microsoft") o.Add(Regex.Replace(n, @"[_-]?(S-1-5-21[\d-]+|\{[0-9A-Fa-f-]+\})", "") + " (task)\t"); } catch { }
        return o;
    }
    static string Exe(string cmd) { var m = Regex.Match(cmd ?? "", "^\\s*(?:\"([^\"]+)\"|(.+?\\.(?:exe|scr|bat|cmd|vbs|js|lnk))(?:\\s|$))", RegexOptions.IgnoreCase); return m.Success ? Environment.ExpandEnvironmentVariables(m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value) : ""; }
    void Note(string path, int weight, string text) { try { string l = path + "\t" + weight + "\t" + text; var h = Lines(F("watched.txt")); if (h == null || !h.Contains(l)) File.AppendAllLines(F("watched.txt"), new[] { l }); } catch { } }

    // ---- the first time: what Windows already knows
    void First() {
        var l = new List<Event>(); long now = Out.Now, old = now - 90 * 86400; foreach (var u in Uses.All()) if (u.From > old && u.From < now) l.Add(new Event { At = u.From, Kind = u.What, Path = u.Path, Name = NameOf(u.Path), More = u.To > u.From ? Long(u.To - u.From) : "" });
        var by = Installed().Where(i => i.Value > old && i.Value <= now).ToList(); foreach (var g in by.GroupBy(i => i.Value / 120)) if (g.Count() <= 8) foreach (var i in g) l.Add(new Event { At = i.Value, Kind = "update", Path = "", Name = i.Key.Split('\t')[0].Replace("Store: ", ""), More = i.Key.Split('\t')[1] });       // many at once is Windows tidying up, not you installing
        Diary.Write(data, l); File.WriteAllLines(F("seen.txt"), Look.Now().Where(p => p.Path != "").Select(p => Tower.Plain(p.Path)).Distinct().Select(p => "0\t" + p));
    }
    static string Long(long s) { return s < 90 ? s + " s" : s < 5400 ? (s + 30) / 60 + " min" : ((s + 1800) / 3600) + " h"; }

    [DllImport("kernel32.dll")] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    [DllImport("kernel32.dll")] static extern bool SetPriorityClass(IntPtr p, uint c);
    public void Run() {
        SetPriorityClass(Process.GetCurrentProcess().Handle, 0x4000); Directory.CreateDirectory(data); Signs.Open(data); fresh = !File.Exists(F("seen.txt")); if (fresh) First(); Tower.Read(data); net = Lines(F("online.txt")) ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase); installs = Lines(F("installed.txt")); autos = Lines(F("autostart.txt")); foreach (var u in Uses.All()) uses[u.What + "|" + u.Path] = u;
        Out.Say("ready"); long idle0, k0, u0; GetSystemTimes(out idle0, out k0, out u0); long loadAt = 0, deepAt = 0, slowAt = 0, trust = 0; bool begun = false;
        while (true) {
            long now = Out.Now; try { Quick(begun); begun = true; } catch (Exception e) { Out.Say("error|quick " + e.GetType().Name + " " + e.Message); }
            try { if (now - deepAt >= 10 || soon) { soon = false; deepAt = now; Tower.Read(data); Deep(); } } catch (Exception e) { Out.Say("error|deep " + e.GetType().Name + " " + e.Message); }
            try { if (now - slowAt >= 30) { slowAt = now; Slow(); } } catch (Exception e) { Out.Say("error|slow " + e.GetType().Name + " " + e.Message); }
            if (now - loadAt >= 30) { long i, k, u; GetSystemTimes(out i, out k, out u); double all = k - k0 + u - u0; if (loadAt > 0 && all > 0) try { File.AppendAllText(F("load.txt"), now + " " + (100 * (1 - (i - idle0) / all)).ToString("0.0", CultureInfo.InvariantCulture) + " " + (Tower.Mem >> 20) + "\n"); if (new FileInfo(F("load.txt")).Length > 1500000) File.WriteAllLines(F("load.txt"), File.ReadAllLines(F("load.txt")).Skip(20000)); } catch { } loadAt = now; idle0 = i; k0 = k; u0 = u; }
            Thread.Sleep(2000);
        }
    }
    /// Who came and who went.
    void Quick(bool begun) {
        var l = Look.Now(); var now = new HashSet<string>(); long t = Out.Now; var count = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase); foreach (var p in l) { now.Add(p.Pid + "/" + p.Start); if (p.Path != "") { int c; count.TryGetValue(p.Path, out c); count[p.Path] = c + 1; } }
        if (begun) foreach (var p in l.Where(p => p.Path != "" && !pids.Contains(p.Pid + "/" + p.Start)).GroupBy(p => p.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First())) {
            string plain = Tower.Plain(p.Path); bool known = Tower.Seen.ContainsKey(plain); var s = Signs.Of(p.Path); bool win = s.Microsoft && s.State == "good" && p.Path.StartsWith(Know.Win, StringComparison.OrdinalIgnoreCase); if (!known) { Tower.Seen[plain] = t; try { File.AppendAllLines(F("seen.txt"), new[] { t + "\t" + plain }); } catch { } if (!win) { Tell("new", p.Path, NameOf(p.Path), s.By != "" ? s.By : "Not signed"); if (s.State != "good" && s.State != "package") soon = true; } }
            else if (!win && !Know.Hosts.Contains(p.Name.ToLowerInvariant())) { long last; if (!running.ContainsKey(p.Path) && (!started.TryGetValue(p.Path, out last) || t - last > 600)) Diary.Write(data, "start", p.Path, NameOf(p.Path), s.By); } started[p.Path] = t;
        }
        running.Clear(); foreach (var c in count) running[c.Key] = c.Value; pids = now;
        foreach (var u in Uses.All()) { string k = u.What + "|" + u.Path; Uses.Use was; uses.TryGetValue(k, out was); if (was == null || u.From > was.From) Tell(u.What, u.Path, NameOf(u.Path), u.To >= u.From ? Long(u.To - u.From) : ""); uses[k] = u; }
    }
    /// The groups and the warnings.
    void Deep() {
        var l = Tower.Now(data, false); long t = Out.Now; int bad = l.Count(a => a.Group >= 4 && !a.Trusted); foreach (var a in l) {
            if (a.Path == "") continue; bool good = a.Sign.State == "good" || a.Sign.State == "package"; if (a.Online && net.Add(a.Path)) { try { File.AppendAllLines(F("online.txt"), new[] { a.Path }); } catch { } if (!fresh && a.Group > 0) Tell("net", a.Path, a.Name, string.Join(", ", a.Procs.SelectMany(p => p.Links).Where(k => !k.Listens && Look.Outside(k.To)).Select(k => k.To).Distinct().Take(3))); }
            if (!good && a.Group >= 3) {
                if (a.Load > 40) { long since; if (!busy.TryGetValue(a.Path, out since)) busy[a.Path] = t; else if (t - since > 300) Note(a.Path, 25, "It keeps the processor busy for minutes, like a hidden miner"); } else busy.Remove(a.Path);
                foreach (var k in a.Procs.SelectMany(p => p.Links.Where(x => !x.Listens && Look.Outside(x.To)).Select(x => a.Path + "|" + x.To + "|" + x.Port + "|" + x.Local))) if (open.Add(k)) { var f = k.Split('|'); string to = f[0] + "|" + f[1] + "|" + f[2]; List<long> c; if (!calls.TryGetValue(to, out c)) calls[to] = c = new List<long>(); c.Add(t); if (c.Count > 12) c.RemoveAt(0); if (Regular(c)) Note(a.Path, 30, "It calls the same address again and again, always after the same time (" + f[1] + ")"); } if (open.Count > 20000) open.Clear();
            }
            long w; if (a.Group >= 4 && !a.Trusted && (!warned.TryGetValue(a.Path, out w) || t - w > 86400)) { warned[a.Path] = t; Tell("warn", a.Path, a.Name, a.Score + " " + string.Join(". ", a.Whys.OrderByDescending(y => y.Weight).Take(2).Select(y => y.Text))); }
        }
        Out.Say("state|" + l.Count + "|" + l.Sum(a => a.Procs.Count) + "|" + l.Count(a => a.Group == 3) + "|" + bad + "|" + l.Count(a => a.Online) + "|" + Tower.Load.ToString("0", CultureInfo.InvariantCulture) + "|" + (Tower.Mem >> 20)); fresh = false;
    }
    public static bool Regular(List<long> c) { if (c.Count < 7) return false; var d = new List<double>(); for (int i = c.Count - 6; i < c.Count; i++) d.Add(c[i] - c[i - 1]); double m = d.Average(), v = Math.Sqrt(d.Average(x => (x - m) * (x - m))); return m >= 25 && v < Math.Max(6, m * 0.08); }
    /// The name without its version: a new version of the same thing is an update.
    static string Bare(string x) { return Regex.Replace(x, @"[\d.]+", ""); }
    void Slow() {
        var i = Installed(); if (installs != null) { var plus = i.Keys.Where(x => !installs.Contains(x)).ToList(); var minus = installs.Where(x => !i.ContainsKey(x)).ToList(); foreach (var x in plus) { string same = minus.FirstOrDefault(y => Bare(y) == Bare(x)); if (same != null) minus.Remove(same); Tell(same != null ? "update" : "install", "", x.Split('\t')[0].Replace("Store: ", ""), x.Split('\t')[1]); } foreach (var x in minus) Tell("remove", "", x.Split('\t')[0].Replace("Store: ", ""), x.Split('\t')[1]); } if (installs == null || !installs.SetEquals(i.Keys)) { installs = new HashSet<string>(i.Keys, StringComparer.OrdinalIgnoreCase); File.WriteAllLines(F("installed.txt"), installs); }
        var a = Autostart(); if (autos != null) foreach (var x in a.Where(x => !autos.Contains(x))) { string exe = Exe(x.Split('\t')[1]); Tell("auto", exe, x.Split('\t')[0], x.Split('\t')[1]); if (exe != "" && File.Exists(exe)) { var s = Signs.Of(exe); long f; if (s.State != "good" && s.State != "package") Note(exe, Tower.Seen.TryGetValue(Tower.Plain(exe), out f) && Out.Now - f < 900 ? 35 : 15, "It added itself to what starts with Windows"); } } if (autos == null || !autos.SetEquals(a)) { autos = a; File.WriteAllLines(F("autostart.txt"), a); }
    }
}

// ---- drawing
sealed class Spring {
    public double X, V, To, W, Z, Scale = 1;
    public Spring(double x, double response, double damping) { X = To = x; Set(response, damping); }
    public void Set(double response, double damping) { W = 2 * Math.PI / response; Z = damping; }
    public void Jump(double x) { X = To = x; V = 0; }
    public bool Calm { get { return X == To && V == 0; } }
    public bool Step(double dt) {
        if (X == To && V == 0) return false;
        for (int n = Math.Max(1, (int)Math.Ceiling(dt / 0.002)), i = 0; i < n; i++) { double h = dt / n; V += (W * W * (To - X) - 2 * Z * W * V) * h; X += V * h; }
        if (Math.Abs(To - X) < 0.002 * Scale && Math.Abs(V) < 0.05 * Scale) { X = To; V = 0; }
        return true;
    }
}

static class UI {
    public static readonly FontFamily Font = new FontFamily("Segoe UI Variable Text, Segoe UI"), Big = new FontFamily("Segoe UI Variable Display, Segoe UI"), Glyphs = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
    public static readonly Color Dim = Color.FromArgb(0xA8, 255, 255, 255), Blue = Color.FromRgb(0x4C, 0xA6, 0xFF);
    public static readonly Color[] Tones = { Color.FromRgb(196, 88, 78), Color.FromRgb(200, 130, 50), Color.FromRgb(96, 150, 72), Color.FromRgb(50, 146, 150), Color.FromRgb(70, 118, 200), Color.FromRgb(124, 92, 196), Color.FromRgb(186, 80, 140), Color.FromRgb(110, 118, 132) };
    static readonly Dictionary<Color, SolidColorBrush> brushes = new Dictionary<Color, SolidColorBrush>();
    static readonly Dictionary<string, BitmapSource> images = new Dictionary<string, BitmapSource>();
    public static SolidColorBrush Brush(Color c) { SolidColorBrush b; if (!brushes.TryGetValue(c, out b)) { b = new SolidColorBrush(c); b.Freeze(); brushes[c] = b; } return b; }
    public static Color Hex(string s) { return (Color)ColorConverter.ConvertFromString(s); }
    public static TextBlock Text(string t, double size, FontWeight w, Color c) { var x = new TextBlock { Text = t, FontSize = size, FontWeight = w, Foreground = Brush(c), FontFamily = Font, IsHitTestVisible = false }; TextOptions.SetTextFormattingMode(x, TextFormattingMode.Ideal); return x; }      // measured before it is on the window: in the same mode as there
    public static void Put(Canvas on, UIElement e, double x, double y) { Canvas.SetLeft(e, x); Canvas.SetTop(e, y); if (!on.Children.Contains(e)) on.Children.Add(e); }
    public static UIElement Cap(string t, bool sign = false) { var x = Text(t, sign ? 10.5 : 11, FontWeights.SemiBold, Colors.White); if (sign) x.FontFamily = Glyphs; x.VerticalAlignment = VerticalAlignment.Center; return new Border { Height = 18, Background = Brush(Color.FromArgb(0x2A, 255, 255, 255)), CornerRadius = new CornerRadius(5), Padding = new Thickness(5.5, 1, 5.5, 2), Margin = new Thickness(9, 0, 5, 0), Child = x }; }
    public static UIElement Label(string t) { var x = Text(t, 12, FontWeights.Normal, Color.FromArgb(0xC8, 255, 255, 255)); x.VerticalAlignment = VerticalAlignment.Center; return x; }
    public static BitmapSource Image(string path) {
        if (string.IsNullOrEmpty(path)) return null;
        BitmapSource b;
        if (images.TryGetValue(path, out b)) return b;
        try {
            var i = new BitmapImage(); i.BeginInit(); i.CacheOption = BitmapCacheOption.OnLoad; i.DecodePixelWidth = 72; i.UriSource = new Uri(path); i.EndInit(); i.Freeze(); b = i;
        } catch { b = null; }
        if (images.Count > 300) images.Clear();
        return images[path] = b;
    }
    public static double Width(string t, double size, FontWeight w) {
        var f = new FormattedText(t, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface(Big, FontStyles.Normal, w, FontStretches.Normal), size, Brushes.White);
        return f.WidthIncludingTrailingWhitespace;
    }
}

// All colours of the map come from here: from Fenn's own settings, from one of the themes, or from a colour of your own.
static class Theme {
    public sealed class One { public string Id, Name, Light, Deep; public string[] Haze; }
    public static readonly One[] All = {
        new One { Id = "fenn", Name = "Like Fenn" },
        new One { Id = "nebula", Name = "Nebula", Light = "#A79BFF", Deep = "#5B4BD6", Haze = new[] { "#5A4BC8", "#4C46B0", "#A0489A", "#7A3A78", "#3A62C8" } },
        new One { Id = "ocean", Name = "Ocean", Light = "#8DF0E6", Deep = "#0C7E8C", Haze = new[] { "#107C88", "#1A6E9C", "#1F9478", "#1C5F9A", "#2C54A8" } },
        new One { Id = "forest", Name = "Forest", Light = "#A5F0BC", Deep = "#1F8A56", Haze = new[] { "#1F7A52", "#22806A", "#5C8A2A", "#1D6A68", "#2A6AA0" } },
        new One { Id = "sunset", Name = "Sunset", Light = "#FFC596", Deep = "#D8552C", Haze = new[] { "#B8502E", "#C8742A", "#A83A62", "#7E3A78", "#B84A3A" } },
        new One { Id = "rose", Name = "Rose", Light = "#FFB8D8", Deep = "#CC3F80", Haze = new[] { "#A83A72", "#8E3A8A", "#C24A5E", "#7A3A6A", "#5A4BC8" } },
        new One { Id = "graphite", Name = "Graphite", Light = "#DCE0EA", Deep = "#636B7E", Haze = new[] { "#4A5060", "#3E4454", "#565A6A", "#444958", "#3C4458" } },
        new One { Id = "own", Name = "Your own" } };
    public static string Id = "fenn", Own = "#7C5CFF", Base = "auto", Accent = "#7C5CFF", FennBack = ""; public static double Glow = 0.7; public static bool ByKind = true, FennDark = true;
    public static Color Light, Deep, Top, Text, Back, Card, Field; public static Color[] Haze = new Color[5], Dots = new Color[5]; public static bool Dark;

    /// id;own colour;auto/dark/light/black;glow %;by kind 0/1;Fenn's accent;Fenn's glass (or nothing)
    public static void Set(string s, bool fennDark) {
        var f = s.Split(';'); FennDark = fennDark; Func<int, string, string> at = (i, no) => f.Length > i && f[i] != "" ? f[i] : no; Id = All.Any(x => x.Id == at(0, "")) ? f[0] : "fenn"; if (Good(at(1, ""))) Own = f[1]; Base = new[] { "dark", "light", "black" }.Contains(at(2, "")) ? f[2] : "auto";
        double g; Glow = double.TryParse(at(3, "70"), NumberStyles.Float, CultureInfo.InvariantCulture, out g) ? Math.Max(0, Math.Min(1, g / 100)) : 0.7; ByKind = at(4, "1") != "0"; Fenn(fennDark, at(5, ""), at(6, "")); }
    public static void Fenn(bool dark, string accent, string glass) { FennDark = dark; if (Good(accent)) Accent = accent; FennBack = Good(glass) ? glass : ""; Make(); }
    public static string Line { get { return Id + ";" + Own + ";" + Base + ";" + (Glow * 100).ToString("0", CultureInfo.InvariantCulture) + ";" + (ByKind ? 1 : 0); } }
    static bool Good(string c) { return System.Text.RegularExpressions.Regex.IsMatch(c ?? "", "^#[0-9a-fA-F]{6}$"); }

    public static void Make() {
        Dark = Base == "auto" ? FennDark : Base != "light"; var one = All.First(x => x.Id == Id); Paint(one, out Light, out Deep, Haze); Top = Ground(Mix(Deep, Light, 0.30), 3.0); Text = Dark ? Read(Mix(Deep, Light, 0.62), 4.6) : Ground(Deep, 5.3);
        Back = UI.Hex(!Dark ? "#F3F3F5" : Base == "black" ? "#000000" : "#1C1C1F"); Card = Dark ? Mix(UI.Hex(Base == "black" ? "#0E0E11" : "#2A2A2E"), Deep, 0.05) : Colors.White; Field = Dark ? Mix(UI.Hex(Base == "black" ? "#050507" : "#121216"), Deep, 0.025) : Mix(UI.Hex("#FCFCFE"), Light, 0.05);
        if (Id == "fenn" && Base == "auto" && FennBack != "") { var b = UI.Hex(FennBack); double h, s, l; Hsl(b, out h, out s, out l); l = Dark ? Math.Max(0.05, Math.Min(0.14, l)) : Math.Max(0.93, l); s = Math.Min(s, 0.45); Back = From(h, s, l); Card = From(h, s, Dark ? l + 0.05 : 0.985); Field = From(h, s, Dark ? l * 0.62 : 0.975); }
        if (one.Id == "nebula") { string[] d = { "#7FE0F0", "#B79BFF", "#FF9FD0", "#FFB98A", "#8FA8FF" }; for (int i = 0; i < 5; i++) Dots[i] = UI.Hex(d[i]); } else { double h, s, l; Hsl(Deep, out h, out s, out l); double[] turn = { 0, -28, 34, 58, -50 }; for (int i = 0; i < 5; i++) Dots[i] = From(h + turn[i], Math.Min(0.9, s * 1.05), 0.76); }
    }
    /// The colours of one of them; also for the little previews.
    public static void Paint(One one, out Color light, out Color deep, Color[] haze) {
        if (one.Haze != null) { light = UI.Hex(one.Light); deep = Ground(UI.Hex(one.Deep), 3.6); if (haze != null) for (int i = 0; i < 5; i++) haze[i] = UI.Hex(one.Haze[i]); return; }
        double h, s, l; Hsl(UI.Hex(one.Id == "own" ? Own : Accent), out h, out s, out l); light = From(h, Math.Min(1, s), 0.80); deep = Ground(From(h, s * 0.86, Math.Max(0.40, Math.Min(0.56, l))), 3.6);
        double[] turn = { 0, -20, 32, 50, -38 }, lum = { 0.42, 0.38, 0.40, 0.34, 0.42 }; if (haze != null) for (int i = 0; i < 5; i++) haze[i] = From(h + turn[i], Math.Min(0.62, s * 0.72), lum[i]);
    }
    /// The bubbles: a colour for each kind of thing, or all of them in the theme's colours.
    public static Color[] Tone(int kind, string[] usual) {
        if (ByKind) return new[] { UI.Hex(usual[0]), UI.Hex(usual[1]) }; double h, s, l; Hsl(Deep, out h, out s, out l); double[] turn = { -12, 0, 18, 32, -28, 46, 0, 0 }, sat = { 0.55, 1, 1, 0.95, 0.95, 0.9, 0.22, 0.3 }, lum = { 0.50, 0.55, 0.60, 0.52, 0.58, 0.54, 0.55, 0.42 };
        var deep = Ground(From(h + turn[kind], s * sat[kind], lum[kind]), Dark ? 2.6 : 3.1); return new[] { Mix(deep, Colors.White, 0.46), deep };
    }

    // ---- counting with colours
    public static Color Mix(Color a, Color b, double k) { return Color.FromRgb((byte)(a.R + (b.R - a.R) * k), (byte)(a.G + (b.G - a.G) * k), (byte)(a.B + (b.B - a.B) * k)); }
    static double Lum(Color c) { Func<byte, double> f = v => { double x = v / 255.0; return x <= 0.04045 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c.R) + 0.7152 * f(c.G) + 0.0722 * f(c.B); }
    public static double Contrast(Color a, Color b) { double x = Lum(a), y = Lum(b); return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05); }
    /// Dark enough for white words on it.
    public static Color Ground(Color c, double least) { double h, s, l; Hsl(c, out h, out s, out l); while (Contrast(c, Colors.White) < least && l > 0.05) { l -= 0.01; c = From(h, s, l); } return c; }
    /// Light enough to be read on the dark window.
    static Color Read(Color c, double least) { var on = UI.Hex("#34343A"); double h, s, l; Hsl(c, out h, out s, out l); while (Contrast(c, on) < least && l < 0.97) { l += 0.01; c = From(h, s, l); } return c; }
    public static void Hsl(Color c, out double h, out double s, out double l) { double r = c.R / 255.0, g = c.G / 255.0, b = c.B / 255.0, hi = Math.Max(r, Math.Max(g, b)), lo = Math.Min(r, Math.Min(g, b)), d = hi - lo; l = (hi + lo) / 2; s = d < 1e-6 ? 0 : d / (1 - Math.Abs(2 * l - 1)); h = d < 1e-6 ? 0 : hi == r ? 60 * (((g - b) / d + 6) % 6) : hi == g ? 60 * ((b - r) / d + 2) : 60 * ((r - g) / d + 4); }
    public static Color From(double h, double s, double l) { h = ((h % 360) + 360) % 360; s = Math.Max(0, Math.Min(1, s)); l = Math.Max(0, Math.Min(1, l)); double c = (1 - Math.Abs(2 * l - 1)) * s, x = c * (1 - Math.Abs(h / 60 % 2 - 1)), m = l - c / 2, r = 0, g = 0, b = 0; if (h < 60) { r = c; g = x; } else if (h < 120) { r = x; g = c; } else if (h < 180) { g = c; b = x; } else if (h < 240) { g = x; b = c; } else if (h < 300) { r = x; b = c; } else { r = c; b = x; } return Color.FromRgb((byte)Math.Round(255 * (r + m)), (byte)Math.Round(255 * (g + m)), (byte)Math.Round(255 * (b + m))); }
}

// What the windows share: colours for light and dark, text, buttons.
abstract class Pane : Window {
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr pid);
    [DllImport("user32.dll")] static extern bool AttachThreadInput(uint a, uint b, bool on);
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    /// Windows only lets the program with the latest input take the front, so the front window's input queue is borrowed for the moment.
    static void Fore(IntPtr h) {
        for (int i = 0; i < 3 && GetForegroundWindow() != h; i++) {
            uint me = GetCurrentThreadId(), other = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero); bool tied = other != 0 && other != me && AttachThreadInput(me, other, true);
            BringWindowToTop(h); SetForegroundWindow(h); if (tied) AttachThreadInput(me, other, false); Thread.Sleep(10);
        }
    }
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int a, ref int v, int size);
    protected bool dark; protected Color back, card, ink, soft, line, blue;
    protected void Colour() {
        dark = Theme.Dark; back = Theme.Back; card = Theme.Card; blue = Theme.Text; ink = dark ? Colors.White : UI.Hex("#1B1B1F"); soft = dark ? Color.FromArgb(0xA6, 255, 255, 255) : Color.FromArgb(0x99, 20, 20, 28); line = dark ? Color.FromArgb(0x1C, 255, 255, 255) : Color.FromArgb(0x16, 0, 0, 0); Background = UI.Brush(back);
    }
    protected Pane(string title, double w, double h) {
        Colour();
        Title = title; Width = w; Height = h; WindowStyle = WindowStyle.None; ResizeMode = ResizeMode.NoResize; WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ShowInTaskbar = true; UseLayoutRounding = true; FontFamily = UI.Font;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
        SourceInitialized += (s, e) => { int round = 2; DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 33, ref round, 4); };
        MouseLeftButtonDown += (s, e) => { if (e.ButtonState == MouseButtonState.Pressed) try { DragMove(); } catch { } };
        if (Program.Testing) { WindowStartupLocation = WindowStartupLocation.Manual; Left = -6000; Top = 0; ShowActivated = false; ShowInTaskbar = false; }
        shown = this;
    }
    /// In front of everything, with the keyboard. It is opened from Fenn, so Windows would rather only blink in the taskbar.
    public void Forward() {
        if (Program.Testing) return;
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Topmost = true; Activate(); Fore(new WindowInteropHelper(this).Handle); Activate();
        var t = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) }; t.Tick += (s, e) => { t.Stop(); Topmost = false; }; t.Start();
    }
    // For the tests only: presses what carries this text and fills the fields, without the real mouse and keyboard.
    static Pane shown;
    static IEnumerable<DependencyObject> Inside(DependencyObject o) { for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++) { var c = VisualTreeHelper.GetChild(o, i); yield return c; foreach (var x in Inside(c)) yield return x; } }
    public static void Press(string text) {
        var t = Inside(shown).OfType<TextBlock>().LastOrDefault(x => x.Text == text && x.IsVisible && x.Opacity > 0); DependencyObject b = t;
        while (b != null && !(b is FrameworkElement && ((FrameworkElement)b).Cursor == Cursors.Hand)) b = VisualTreeHelper.GetParent(b);
        var e = b as UIElement; if (e == null) { Out.Say("nothing to press|" + Out.E64(text)); return; }
        e.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = UIElement.MouseLeftButtonUpEvent });
    }
    public static void Fill(int n, string text) { var c = Inside(shown).OfType<System.Windows.Controls.Control>().Where(x => x.IsHitTestVisible && (x is TextBox || x is PasswordBox)).ElementAt(n); if (c is TextBox) ((TextBox)c).Text = text; else ((PasswordBox)c).Password = text; }
    protected TextBlock Say(string t, double size, FontWeight w, Color c, double width, TextAlignment a) { var x = UI.Text(t, size, w, c); x.TextWrapping = TextWrapping.Wrap; x.Width = width; x.TextAlignment = a; if (size > 17) x.FontFamily = UI.Big; x.LineHeight = size * 1.36; return x; }
    protected Border Button(string t, bool main, Action a) {
        var x = UI.Text(t, 13.5, FontWeights.SemiBold, main ? Colors.White : ink); x.HorizontalAlignment = HorizontalAlignment.Center; x.VerticalAlignment = VerticalAlignment.Center;
        var b = new Border { MinWidth = 104, Height = 36, CornerRadius = new CornerRadius(18), Padding = new Thickness(18, 0, 18, 1), Background = main ? (Brush)new LinearGradientBrush(Theme.Top, Theme.Deep, 90) : UI.Brush( dark ? Color.FromArgb(0x1F, 255, 255, 255) : Color.FromArgb(0x12, 0, 0, 0)), Cursor = Cursors.Hand, Child = x };
        b.MouseEnter += (s, e) => b.Opacity = 0.86; b.MouseLeave += (s, e) => b.Opacity = 1;
        b.MouseLeftButtonDown += (s, e) => e.Handled = true; b.MouseLeftButtonUp += (s, e) => { e.Handled = true; a(); };
        return b;
    }
    protected TextBlock Link(string t, Action a) { var x = UI.Text(t, 13, FontWeights.Normal, blue); x.IsHitTestVisible = true; x.Background = Brushes.Transparent; x.Cursor = Cursors.Hand; x.MouseLeftButtonDown += (s, e) => e.Handled = true; x.MouseLeftButtonUp += (s, e) => { e.Handled = true; a(); }; return x; }
    protected static double Ease(double x) { x = Math.Max(0, Math.Min(1, x)); return x * x * (3 - 2 * x); }
    /// 0 to 1 between two moments, softly; for things that arrive, a little past 1 and back.
    protected static double Pop(double t, double from, double time) { double x = Math.Max(0, Math.Min(1, (t - from) / time)); return x >= 1 ? 1 : 1 - Math.Exp(-6.2 * x) * Math.Cos(5.2 * x); }
}

/// One thing on the map or the timeline: a program, a group, an event.
sealed class Thing { public string Key = "", Title = "", Sub = "", Special = "", Glyph = "\uE71D", Icon = "", Number = ""; public int Tone = 6; public App App; public Event Event; public int Group = -1; }
/// One bubble's place. From: the one it belongs to.
sealed class Spot { public Thing G; public double R; public Point P; public Spot From; public bool Small, Dot, Lone, Plain, Quiet; }

// Pictures: the icon of an app or a file from Windows itself, looked up on a thread of its own.
static class Pics {
    [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItemImageFactory { [PreserveSig] int GetImage(SIZE size, int flags, out IntPtr bitmap); }
    [StructLayout(LayoutKind.Sequential)] struct SIZE { public int W, H; }
    [StructLayout(LayoutKind.Sequential)] struct BITMAP { public int Type, Width, Height, WidthBytes; public ushort Planes, Bits; public IntPtr Data; }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)] static extern int SHCreateItemFromParsingName(string name, IntPtr bind, ref Guid id, [MarshalAs(UnmanagedType.Interface)] out IShellItemImageFactory item);
    [DllImport("gdi32.dll")] static extern int GetObject(IntPtr h, int n, out BITMAP b);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] struct HEAD { public int Size, Width, Height; public short Planes, Bits; public int Packing, Bytes, X, Y, Used, Needed; }
    [DllImport("gdi32.dll")] static extern int GetDIBits(IntPtr dc, IntPtr h, uint from, uint lines, byte[] to, ref HEAD head, uint use);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
    [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);

    static BitmapSource Read(IntPtr h) {
        BITMAP b; GetObject(h, Marshal.SizeOf(typeof(BITMAP)), out b);
        if (b.Bits != 32) { var s = Imaging.CreateBitmapSourceFromHBitmap(h, IntPtr.Zero, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); s.Freeze(); return s; }
        int row = b.Width * 4; var px = new byte[row * b.Height];
        // Some pictures lie in memory bottom line first (icons), others top line first (thumbnails), and nothing says which.
        // Windows knows: asked with a negative height it always gives the top line first.
        var head = new HEAD { Size = 40, Width = b.Width, Height = -b.Height, Planes = 1, Bits = 32 }; IntPtr dc = CreateCompatibleDC(IntPtr.Zero);
        try { if (GetDIBits(dc, h, 0, (uint)b.Height, px, ref head, 0) == 0) return null; } finally { DeleteDC(dc); }
        bool clear = true; for (int i = 3; i < px.Length && clear; i += 4) clear = px[i] == 0;
        var r = BitmapSource.Create(b.Width, b.Height, 96, 96, clear ? PixelFormats.Bgr32 : PixelFormats.Pbgra32, null, px, row); r.Freeze(); return r;
    }
    static readonly Dictionary<string, BitmapSource> have = new Dictionary<string, BitmapSource>(); static readonly Queue<KeyValuePair<string, Action<BitmapSource>>> todo = new Queue<KeyValuePair<string, Action<BitmapSource>>>(); static readonly AutoResetEvent more = new AutoResetEvent(false); static bool running;
    /// `got` comes on the window's thread, once there is something to show.
    public static void Get(Thing g, Action<BitmapSource> got) {
        string key = g.Icon; if (string.IsNullOrEmpty(key)) return; BitmapSource b; lock (have) if (have.TryGetValue(key, out b)) { if (b != null) got(b); return; }
        var ui = System.Windows.Threading.Dispatcher.CurrentDispatcher; lock (todo) { todo.Enqueue(new KeyValuePair<string, Action<BitmapSource>>(key, x => ui.BeginInvoke(new Action(() => got(x))))); if (!running) { running = true; var t = new Thread(Work) { IsBackground = true, Priority = ThreadPriority.BelowNormal }; t.SetApartmentState(ApartmentState.STA); t.Start(); } } more.Set();
    }
    static void Work() {
        while (true) {
            KeyValuePair<string, Action<BitmapSource>> j; lock (todo) { if (todo.Count > 0) j = todo.Dequeue(); else j = new KeyValuePair<string, Action<BitmapSource>>(null, null); } if (j.Key == null) { more.WaitOne(); continue; }
            BitmapSource b = null; bool known; lock (have) known = have.TryGetValue(j.Key, out b); if (!known) { try { b = Any(j.Key); } catch { } lock (have) have[j.Key] = b; } if (b != null) j.Value(b);
        }
    }
    static BitmapSource Load(string path, bool icon) {
        Guid id = typeof(IShellItemImageFactory).GUID; IShellItemImageFactory f; IntPtr h; if (SHCreateItemFromParsingName(path, IntPtr.Zero, ref id, out f) != 0 || f == null) return null;
        try { if (f.GetImage(new SIZE { W = 96, H = 96 }, icon ? 0x4 : 0x4, out h) != 0) return null; try { return Read(h); } finally { DeleteObject(h); } } finally { Marshal.ReleaseComObject(f); }
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int ExtractIconEx(string f, int i, IntPtr a, IntPtr b, int n);
    /// The icon of a program. Store apps have a nicer one in the Start menu, by the number of their package.
    static BitmapSource Any(string path) {
        var m = Regex.Match(path, @"\\WindowsApps\\([^_\\]+)_[^\\]*__([a-z0-9]+)\\", RegexOptions.IgnoreCase); if (m.Success) { string man = path.Substring(0, path.IndexOf('\\', m.Index + 13)) + "\\AppxManifest.xml"; string id = "App"; try { var a = Regex.Match(File.ReadAllText(man), "<Application\\s[^>]*?Id=\"([^\"]+)\""); if (a.Success) id = a.Groups[1].Value; } catch { } var b = Load("shell:AppsFolder\\" + m.Groups[1].Value + "_" + m.Groups[2].Value + "!" + id, true); if (b != null) return b; }
        return File.Exists(path) && ExtractIconEx(path, -1, IntPtr.Zero, IntPtr.Zero, 0) > 0 ? Load(path, true) : null;
    }
}

sealed class Bubble {
    // Windows, apps, helpers, unsigned, suspicious, malware, neutral, fine
    static readonly string[][] tones = { new[] { "#A9B7DC", "#5D6C99" }, new[] { "#86AEFF", "#4468EE" }, new[] { "#74E8D8", "#239A98" }, new[] { "#FFE09A", "#C98A1E" }, new[] { "#FFB27A", "#E8602C" }, new[] { "#FF9AA2", "#DD2F45" }, new[] { "#9097B0", "#4F5670" }, new[] { "#7BEBA3", "#2FA862" }, new[] { "#C9A6FF", "#7E4DF0" }, new[] { "#6FE0F5", "#2496DA" } };
    public static Color[] Tone(Thing g) { if (g.Tone < 0) return new[] { Theme.Light, Theme.Deep }; var t = tones[g.Tone]; return new[] { UI.Hex(t[0]), Theme.Ground(UI.Hex(t[1]), Theme.Dark ? 2.5 : 3.0) }; }
    public static string Sign(Thing g) { return g.Glyph; }

    public readonly Canvas Root = new Canvas(); public Thing G; public double Full; public bool Gone, Chosen, Over; public readonly bool Hub, Small, Dot, Lone; public Bubble From; public double Wait;
    public readonly Spring X = new Spring(0, 0.56, 1) { Scale = 60 }, Y = new Spring(0, 0.56, 1) { Scale = 60 }, R = new Spring(0, 0.58, 0.76) { Scale = 40 }, Op = new Spring(0, 0.26, 1), Ink = new Spring(0, 0.32, 1), Glow = new Spring(0, 0.28, 1);
    readonly Ellipse glow = new Ellipse { IsHitTestVisible = false }, ball = new Ellipse { Cursor = Cursors.Hand }, rim = new Ellipse { IsHitTestVisible = false }, shine = new Ellipse { IsHitTestVisible = false }, disc = new Ellipse { IsHitTestVisible = false };
    readonly TextBlock name = UI.Text("", 13, FontWeights.SemiBold, Colors.White), sum = UI.Text("", 12, FontWeights.Normal, Color.FromArgb(0xE0, 255, 255, 255)), sign = UI.Text("", 16, FontWeights.Normal, Colors.White); readonly Image pic = new Image { IsHitTestVisible = false, Stretch = Stretch.Uniform, Visibility = Visibility.Collapsed }; double nameH, iconD, still; bool below;
    readonly Line line; readonly Polyline head;
    static Color A(double a, Color c) { return Color.FromArgb((byte)Math.Round(255 * a), c.R, c.G, c.B); } static Color Mix(Color a, Color b, double k) { return Color.FromRgb((byte)(a.R + (b.R - a.R) * k), (byte)(a.G + (b.G - a.G) * k), (byte)(a.B + (b.B - a.B) * k)); }

    public Bubble(Spot s, string words, bool dark, Bubble from, Canvas lines) {
        G = s.G; From = from; Dot = s.Dot; Hub = s.From == null && !Dot && !s.Lone; Lone = s.Lone; Small = s.Small; var t = Tone(G); bool many = G.Special == "many" || G.Special == "more"; Color night = dark ? Theme.Mix(Theme.Field, UI.Hex("#15151C"), 0.5) : Colors.White;
        // Glass: darker and see-through in the middle, its colour gathers at the edge, and a bright line runs around it.
        glow.Fill = new RadialGradientBrush(new GradientStopCollection { new GradientStop(A(dark ? 0.62 : 0.5, t[1]), 0), new GradientStop(A(dark ? 0.62 : 0.5, t[1]), 0.62), new GradientStop(A(dark ? 0.20 : 0.16, t[1]), 0.80), new GradientStop(A(0, t[1]), 1) });
        ball.Fill = new RadialGradientBrush(new GradientStopCollection { new GradientStop(Mix(night, t[1], dark ? 0.62 : 0.80), 0), new GradientStop(Mix(night, t[1], dark ? 0.52 : 0.84), 0.55), new GradientStop(Mix(night, t[1], dark ? 0.80 : 0.96), 0.88), new GradientStop(Mix(t[1], t[0], 0.35), 1) }) { GradientOrigin = new Point(0.42, 0.30), Center = new Point(0.5, 0.5), RadiusX = 0.5, RadiusY = 0.5 };
        rim.StrokeThickness = Hub ? 2.2 : Small ? 1.3 : 1.7; rim.Stroke = new LinearGradientBrush(t[0], Mix(t[0], t[1], 0.55), 70);
        shine.Fill = new RadialGradientBrush(new GradientStopCollection { new GradientStop(Color.FromArgb(0x48, 255, 255, 255), 0), new GradientStop(Color.FromArgb(0x1C, 255, 255, 255), 0.5), new GradientStop(Color.FromArgb(0, 255, 255, 255), 1) });
        disc.Fill = UI.Brush(Color.FromArgb(dark ? (byte)0x66 : (byte)0x3A, 8, 8, 16)); sign.FontFamily = UI.Glyphs; sign.Text = Sign(G); sign.Foreground = UI.Brush(Mix(t[0], Colors.White, 0.55)); RenderOptions.SetBitmapScalingMode(pic, BitmapScalingMode.HighQuality);
        name.TextAlignment = sum.TextAlignment = TextAlignment.Center; name.TextTrimming = TextTrimming.CharacterEllipsis; name.LineStackingStrategy = LineStackingStrategy.BlockLineHeight; name.Text = G.Title; sum.Text = words;
        foreach (UIElement e in new UIElement[] { glow, ball, shine, rim, disc, sign, pic, name, sum }) Root.Children.Add(e); Fit(s.R); if (many) { sign.Text = G.Number; sign.FontFamily = UI.Big; sign.FontWeight = FontWeights.Bold; sign.FontSize = 15.5; sign.Foreground = Brushes.White; disc.Visibility = Visibility.Collapsed; } if (Lone && !s.Plain) { sum.Visibility = Visibility.Visible; sum.FontSize = 10.5; sum.Width = 72; sum.Foreground = UI.Brush(dark ? Color.FromArgb(0xD8, 255, 255, 255) : UI.Hex("#1B1B1F")); still = 0; below = true; }
        if (Dot) { ball.Fill = UI.Brush(dark ? Colors.White : Theme.Deep); foreach (UIElement e in new UIElement[] { shine, rim, disc, sign, name, sum }) e.Visibility = Visibility.Collapsed; Root.IsHitTestVisible = false; }
        ball.MouseEnter += (o, e) => { Over = true; Map.Self.Hover(this); }; ball.MouseLeave += (o, e) => { Over = false; Map.Self.Hover(null); }; ball.MouseLeftButtonDown += (o, e) => { e.Handled = true; Map.Self.Press(this, e.ClickCount); };
        if (!Hub && !Dot) Pics.Get(G, b => { pic.Source = b; pic.Visibility = Visibility.Visible; sign.Visibility = Visibility.Collapsed; if (b.PixelWidth != b.PixelHeight || true) disc.Visibility = Visibility.Visible; Map.Self.Wake(); Step(0); });
        if (from != null) {
            var c = Small ? A(dark ? 0.75 : 0.8, t[0]) : A(dark ? 0.85 : 0.75, Mix(Mix(Theme.Deep, Theme.Light, 0.6), t[0], 0.45)); if (!dark) c = A(0.75, Mix(Theme.Deep, t[1], 0.5));
            line = new Line { Stroke = UI.Brush(c), StrokeThickness = Small ? 1.7 : 1.6, IsHitTestVisible = false }; if (Small) { line.StrokeDashArray = new DoubleCollection { 0.1, 2.6 }; line.StrokeDashCap = PenLineCap.Round; }
            head = new Polyline { Stroke = UI.Brush(c), StrokeThickness = 1.7, StrokeLineJoin = PenLineJoin.Round, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, IsHitTestVisible = false }; lines.Children.Add(line); lines.Children.Add(head);
        }
    }
    /// How much fits inside is decided once, so nothing jumps while it grows.
    void Fit(double r) {
        Full = r; bool words = r >= 50, tight = r >= 38 && !words; name.FontSize = Hub ? 15 : r > 72 ? 14.5 : words ? 12.5 : 10.5; sum.FontSize = Hub ? 13 : r > 72 ? 17 : words ? 13.5 : 10.5; sum.FontWeight = words && !Hub ? FontWeights.SemiBold : FontWeights.Normal; name.LineHeight = name.FontSize * 1.22; name.Width = r * 1.66; sum.Width = r * 2; bool longer = UI.Width(name.Text, name.FontSize, FontWeights.SemiBold) > r * 1.6; if (tight && longer && r < 41) tight = false; bool two = r >= 41; name.TextWrapping = two ? TextWrapping.Wrap : TextWrapping.NoWrap; int rows = two ? 2 : 1; name.MaxHeight = name.LineHeight * (rows + 0.6);
        bool shown = words || tight || Hub; name.Visibility = shown ? Visibility.Visible : Visibility.Collapsed; sum.Visibility = r >= 27 ? Visibility.Visible : Visibility.Collapsed; // Nothing breaks in the middle of a word, and a line that only just fits counts as two: the screen may round it differently.
        double longest = name.Text.Split(' ', '-').Max(q => UI.Width(q, name.FontSize, FontWeights.SemiBold)); if (rows > 1 && longest > name.Width - 4) { rows = 1; name.TextWrapping = TextWrapping.NoWrap; name.MaxHeight = name.LineHeight * 1.6; }
        if (rows > 1) { name.Measure(new Size(400, 200)); double one = name.DesiredSize.Height; name.Width -= 7; name.Measure(new Size(400, 200)); if (name.DesiredSize.Height <= one + 1) name.Width += 7; }
        name.Measure(new Size(400, 200)); nameH = shown ? Math.Min(name.DesiredSize.Height, name.LineHeight * rows + 1) : 0;
        iconD = Hub ? 34 : words ? Math.Min(46, r * (longer && r < 64 ? 0.46 : 0.60)) : tight ? r * (longer ? 0.42 : 0.56) : r >= 27 ? r * 0.78 : r * 1.12; sign.FontSize = iconD * 0.52; sign.Width = iconD * 2; sign.TextAlignment = TextAlignment.Center; still = nameH + (sum.Visibility == Visibility.Visible ? sum.FontSize * 1.32 : 0);
    }
    /// For the tests: a name that takes another height on the screen than was planned for.
    public string Wrong() { return name.Visibility == Visibility.Visible && Math.Abs(Math.Min(name.ActualHeight, name.LineHeight * 2 + 1) - nameH) > 3 ? G.Title + " " + name.ActualHeight.ToString("0.0") + "/" + nameH.ToString("0.0") : ""; }
    public void Count(string s) { if (sign.Text != s) sign.Text = s; }
    public void Rename(string s) { if (name.Text != s) name.Text = s; }
    public void Words(string s) { if (sum.Text != s) sum.Text = s; }
    public bool Nameless { get { return name.Visibility != Visibility.Visible; } }
    public bool Calm { get { return Wait <= 0 && X.Calm && Y.Calm && R.Calm && Op.Calm && Ink.Calm && Glow.Calm; } }
    public void Step(double dt) {
        if (Wait > 0) { Wait -= dt; if (Wait > 0) { Root.Opacity = 0; if (line != null) line.Opacity = head.Opacity = 0; return; } }
        if (!Gone) R.To = Full + (Over && !Hub ? Math.Min(4, 1.5 + Full * 0.03) : 0); Glow.To = Gone ? 0 : Chosen ? 1 : Over ? 0.7 : Hub ? 0.55 : Small ? 0.16 : 0.34; foreach (var q in new[] { X, Y, R, Op, Ink, Glow }) q.Step(dt); double r = Math.Max(0.1, R.X), x = X.X, y = Y.X, i = Math.Max(0, Math.Min(1, Ink.X));
        Root.Opacity = Math.Max(0, Math.Min(1, Op.X)); At(glow, x, y, r * 1.56, r * 1.56); glow.Opacity = Math.Min(1, Glow.X * Theme.Glow / 0.7); At(ball, x, y, r, r); At(rim, x, y, r, r); At(shine, x - r * 0.10, y - r * 0.52, r * 0.66, r * 0.36);
        double gap = still > 0 ? 3 : 0, h = iconD + gap + still, top = y - h / 2 - (still > 0 && Full >= 50 ? Full * 0.04 : 0), d = iconD * Math.Min(1, r / Full); At(disc, x, top + iconD / 2, d / 2, d / 2); disc.Opacity = i; Canvas.SetLeft(sign, x - iconD); Canvas.SetTop(sign, top + iconD / 2 - sign.FontSize * (G.Special == "many" || G.Special == "more" ? 0.68 : 0.5)); sign.Opacity = i;
        double p = iconD * (true ? 0.66 : 0.62); pic.Width = pic.Height = p; Canvas.SetLeft(pic, x - p / 2); Canvas.SetTop(pic, top + iconD / 2 - p / 2); pic.Opacity = i;
        name.Opacity = i; sum.Opacity = i * 0.92; Canvas.SetLeft(name, x - name.Width / 2); Canvas.SetTop(name, top + iconD + gap); Canvas.SetLeft(sum, x - sum.Width / 2); Canvas.SetTop(sum, below ? y + r + 4 : top + iconD + gap + nameH - 1);
        if (line != null) {
            var v = new Vector(x - From.X.X, y - From.Y.X); double l = v.Length, a = From.R.X + 4, b = l - r - 5, seen = Math.Min(Root.Opacity, From.Gone ? 0 : Math.Min(1, R.X / Math.Max(1, Full) * 1.4 - 0.4)); if (l < 1 || b - a < 5) seen = 0; line.Opacity = head.Opacity = Math.Max(0, seen); if (seen > 0) {
                v /= l; var s = new Point(From.X.X, From.Y.X) + v * a; var e = new Point(From.X.X, From.Y.X) + v * b; line.X1 = s.X; line.Y1 = s.Y; line.X2 = e.X; line.Y2 = e.Y; var n = new Vector(-v.Y, v.X); double z = Small ? 4.2 : 5.5; head.Points = new PointCollection { e - v * z + n * z * 0.8, e, e - v * z - n * z * 0.8 }; }
        }
    }
    public void Remove(Canvas field, Canvas lines) { field.Children.Remove(Root); if (line != null) { lines.Children.Remove(line); lines.Children.Remove(head); } }
    static void At(Ellipse e, double x, double y, double rx, double ry) { rx = Math.Max(0, rx); ry = Math.Max(0, ry); e.Width = rx * 2; e.Height = ry * 2; Canvas.SetLeft(e, x - rx); Canvas.SetTop(e, y - ry); }
}

// Where the bubbles of the map go.
static class Plan {
    sealed class Heap { public Spot Hub; public List<Spot> Of = new List<Spot>(); public double R; public Point P, Way; }
    /// The PC in the middle, each group as a cluster of its own around it.
    public static List<Spot> Clusters(Thing pc, List<KeyValuePair<Thing, List<KeyValuePair<Thing, double>>>> groups, Func<int, int, Thing> more, double w, double h) {
        int[] most = { 14, 18, 9, 9, 10, 10 }; var room = groups.Select(g => Math.Min(g.Value.Count, most[Math.Max(0, Math.Min(5, g.Key.Group))])).ToArray(); for (int tries = 0; ; tries++) {
            bool small = false; var l = new List<Heap>(); var mid = new Point(w / 2, h / 2 + 8); foreach (var g in groups) {
                var c = new Heap { Hub = new Spot { G = g.Key, R = 44 + Math.Min(8, g.Value.Count * 0.3) } }; int n = room[l.Count]; bool cut = n < g.Value.Count; var part = g.Value.Take(cut ? n - 1 : n).ToList(); if (cut) part.Add(new KeyValuePair<Thing, double>(more(g.Key.Group, g.Value.Count - part.Count), part.Max(x => x.Value) * 0.2)); double big = part.Count == 0 ? 1 : part.Max(x => x.Value), none = 0; int i = 0, ring = 0; c.R = c.Hub.R;
                while (i < part.Count) { double r1 = 13 + 11 * Math.Sqrt(part[i].Value / big), d = c.R + 12 + r1 + (ring == 0 ? 6 : 0); if (ring == 1 && part.Count - i < 9) { room[l.Count] = i; small = true; break; } int fit = 0; double free = 2 * Math.Asin(Math.Min(1, 13 / d)), used = free; while (i + fit < part.Count) { double r = 13 + 11 * Math.Sqrt(part[i + fit].Value / big), a = 2 * Math.Asin(Math.Min(1, (r + 4.5) / d)); if (used + a > 2 * Math.PI && fit > 0) break; used += a; fit++; } if (fit == 0) break; double gap = (2 * Math.PI - used) / fit, v = free / 2; for (int k = 0; k < fit; k++) { double r = 13 + 11 * Math.Sqrt(part[i + k].Value / big), a = 2 * Math.Asin(Math.Min(1, (r + 4.5) / d)); v += (a + gap) / 2; c.Of.Add(new Spot { G = part[i + k].Key, R = r, P = new Point(Math.Cos(v) * d, Math.Sin(v) * d), Small = true, From = c.Hub, Quiet = ring > 0 }); v += (a + gap) / 2; } i += fit; ring++; c.R = d + r1; }
                if (small) break; double way = new[] { 180.0, 0, 122, 58, 296, 244 }[Math.Min(5, Math.Max(0, g.Key.Group))] * Math.PI / 180; c.Way = new Point(Math.Cos(way), Math.Sin(way)); c.P = new Point(mid.X + c.Way.X * (c.R + 110), mid.Y + c.Way.Y * (c.R + 90)); l.Add(c);
            }
            if (small) continue; const double hub = 60; for (int t = 0; t < 700; t++) {
                foreach (var c in l) { c.P.X += (mid.X + c.Way.X * (hub + c.R + 34) - c.P.X) * 0.02; c.P.Y += (mid.Y + c.Way.Y * (hub + c.R + 26) - c.P.Y) * 0.02; }
                for (int s = 0; s < 3; s++) { for (int a = 0; a < l.Count; a++) { var v = l[a].P - mid; double d = Math.Max(1, v.Length), need = hub + l[a].R + 26; if (d < need) l[a].P += v / d * (need - d); for (int b = a + 1; b < l.Count; b++) { v = l[b].P - l[a].P; d = Math.Max(1, v.Length); need = l[a].R + l[b].R + 12; if (d < need) { var q = v / d * (need - d) / 2; l[a].P -= q; l[b].P += q; } } } foreach (var c in l) { c.P.X = Math.Max(c.R + 10, Math.Min(w - c.R - 10, c.P.X)); c.P.Y = Math.Max(c.R + 48, Math.Min(h - c.R - 10, c.P.Y)); } }
            }
            double over = 1; int fat = -1; for (int a = 0; a < l.Count; a++) { double x = hub + l[a].R + 14 - (l[a].P - mid).Length; if (x > over) { over = x; fat = a; } for (int b = a + 1; b < l.Count; b++) { x = l[a].R + l[b].R + 4 - (l[a].P - l[b].P).Length; if (x > over) { over = x; fat = l[a].R > l[b].R ? a : b; } } } if (fat >= 0 && room[fat] <= 4) fat = Enumerable.Range(0, l.Count).OrderByDescending(a => room[a] > 4 ? l[a].R : 0).First(); if (fat >= 0 && room[fat] > 4 && tries < 60) { room[fat]--; continue; }
            var o = new List<Spot> { new Spot { G = pc, R = hub, P = mid } }; foreach (var c in l) { c.Hub.P = c.P; c.Hub.From = o[0]; o.Add(c.Hub); double turn = Math.Atan2(mid.Y - c.P.Y, mid.X - c.P.X), cos = Math.Cos(turn), sin = Math.Sin(turn); foreach (var s in c.Of) { s.P = new Point(c.P.X + s.P.X * cos - s.P.Y * sin, c.P.Y + s.P.X * sin + s.P.Y * cos); o.Add(s); } } return o;
        }
    }
    /// One group, or whatever you filtered: all of it around one name, as close as it gets.
    public static List<Spot> Crowd(Thing mid, List<KeyValuePair<Thing, double>> all, double w, double h) {
        int n = Math.Min(48, all.Count); double sum = Math.Max(1e-9, all.Take(n).Sum(a => a.Value)), fill = n < 4 ? 0.16 : n < 12 ? 0.34 : 0.50; const double hub = 58; var c = new Point(w / 2, h / 2 + 14); while (true) {
            double k = Math.Sqrt(w * h * fill / Math.PI / sum); var r = all.Take(n).Select(a => Math.Max(17, Math.Min(h * 0.16, k * Math.Sqrt(a.Value)))).ToArray(); var p = new Point[n]; for (int i = 0; i < n; i++) { double a = i * 2.399963, d = hub + 40 + 18 * Math.Sqrt(i); p[i] = new Point(c.X + Math.Cos(a) * d * 1.5, c.Y + Math.Sin(a) * d); }
            for (int t = 0; t < 420; t++) { double pull = 0.05 * (1 - t / 460.0); for (int i = 0; i < n; i++) { p[i].X += (c.X - p[i].X) * pull * h / w; p[i].Y += (c.Y - p[i].Y) * pull; }
                for (int s = 0; s < 3; s++) { for (int a = 0; a < n; a++) { var v = p[a] - c; double d = Math.Max(1, v.Length), need = hub + r[a] + 14; if (d < need) p[a] += v / d * (need - d); for (int b = a + 1; b < n; b++) { v = p[b] - p[a]; d = v.Length; need = r[a] + r[b] + 6; if (d >= need) continue; if (d < 0.01) { v = new Vector(0.1 * (a + 1), 0.1); d = v.Length; } double m = r[a] * r[a] / (r[a] * r[a] + r[b] * r[b]); var q = v / d * (need - d); p[a] -= q * (1 - m); p[b] += q * m; } } for (int i = 0; i < n; i++) { p[i].X = Math.Max(r[i] + 10, Math.Min(w - r[i] - 10, p[i].X)); p[i].Y = Math.Max(r[i] + 50, Math.Min(h - r[i] - 10, p[i].Y)); } } }
            double over = 0; for (int a = 0; a < n; a++) { over = Math.Max(over, hub + r[a] + 4 - (p[a] - c).Length); for (int b = a + 1; b < n; b++) over = Math.Max(over, r[a] + r[b] - (p[a] - p[b]).Length); } if (over > 1.5 && fill > 0.05) { fill *= 0.85; continue; }
            var o = new List<Spot> { new Spot { G = mid, R = hub, P = c } }; for (int i = 0; i < n; i++) o.Add(new Spot { G = all[i].Key, R = r[i], P = p[i], Small = true, Lone = true, Plain = true }); return o;
        }
    }
    public static double Overlap(IList<Spot> o) { double x = 0; for (int a = 0; a < o.Count; a++) for (int b = a + 1; b < o.Count; b++) x = Math.Max(x, o[a].R + o[b].R - (o[a].P - o[b].P).Length); return x; }
}

// What happened when: the processor as a line, and on it, all in one row, what came at that moment. What is too close shares a bubble with a number.
sealed class Lane {
    public sealed class Heap { public List<Thing> Of = new List<Thing>(); public double X, R; public Spot S; }
    public List<Heap> Heaps = new List<Heap>(); public List<Thing> All = new List<Thing>(); public List<Spot> Spots = new List<Spot>(); public PointCollection Line = new PointCollection(); public long T0, T1; public const double L = 34, Row = 262, Top = 330, Bottom = 540;
    public static Lane Make(string data, double hours, string part, double w, Func<Event, Thing> thing) {
        var l = new Lane { T1 = Out.Now }; l.T0 = l.T1 - (long)(hours * 3600); Func<long, double> X = t => L + (w - 2 * L) * (t - l.T0) / Math.Max(1.0, l.T1 - l.T0);
        var pts = new SortedDictionary<int, List<double>>(); try { using (var r = new StreamReader(new FileStream(Path.Combine(data, "load.txt"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))) { string s; while ((s = r.ReadLine()) != null) { var f = s.Split(' '); long t; double v; if (f.Length < 2 || !long.TryParse(f[0], out t) || t < l.T0 || !double.TryParse(f[1], NumberStyles.Float, CultureInfo.InvariantCulture, out v)) continue; int k = (int)((X(t) - L) / 3.5); if (!pts.ContainsKey(k)) pts[k] = new List<double>(); pts[k].Add(v); } } } catch { }
        int before = -9; foreach (var p in pts) { double x = L + p.Key * 3.5, y = Bottom - (Bottom - Top) * Math.Min(1, p.Value.Average() / 100 * 1.15); if (p.Key - before > 6 && before >= 0) { l.Line.Add(new Point(L + before * 3.5 + 2, Bottom)); l.Line.Add(new Point(x - 2, Bottom)); } else if (before < 0) { l.Line.Add(new Point(L, Bottom)); l.Line.Add(new Point(x, Bottom)); } l.Line.Add(new Point(x, y)); before = p.Key; } if (l.Line.Count == 0) { l.Line.Add(new Point(L, Bottom)); l.Line.Add(new Point(w - L, Bottom)); } l.Line.Freeze();
        Func<string, bool> want = k => part == "starts" ? k == "start" || k == "new" : part == "new" ? k == "new" || k == "install" || k == "update" || k == "remove" || k == "auto" : part == "uses" ? k == "microphone" || k == "camera" || k == "location" : part == "net" ? k == "net" || k == "cut" || k == "join" : part == "warn" ? k == "warn" || k == "end" || k == "block" || k == "allow" || k == "auto" : k != "start";
        foreach (var e in Diary.Read(data, l.T0)) if (want(e.Kind)) l.All.Add(thing(e)); foreach (var t in l.All.Skip(Math.Max(0, l.All.Count - 400))) { var h = new Heap { X = X(t.Event.At), R = 17 }; h.Of.Add(t); l.Heaps.Add(h); }
        while (true) { int at = -1; double least = 0; for (int i = 0; i + 1 < l.Heaps.Count; i++) { double gap = l.Heaps[i + 1].X - l.Heaps[i].X - l.Heaps[i].R - l.Heaps[i + 1].R - 7; if (gap < least) { least = gap; at = i; } } if (at < 0) break; var a = l.Heaps[at]; var b = l.Heaps[at + 1]; a.X = (a.X * a.Of.Count + b.X * b.Of.Count) / (a.Of.Count + b.Of.Count); a.Of.AddRange(b.Of); a.R = 19; l.Heaps.RemoveAt(at + 1); }
        foreach (var h in l.Heaps) {
            h.X = Math.Max(12 + h.R, Math.Min(w - 12 - h.R, h.X)); double y = Bottom; foreach (var p in l.Line) if (p.X <= h.X + 0.5) y = p.Y; bool bad = h.Of.Any(t => t.Event.Kind == "warn"); var g = h.Of.Count == 1 ? h.Of[0] : new Thing { Key = "many" + h.Of[0].Key, Special = "many", Number = h.Of.Count.ToString(), Title = h.Of.Count + " things", Tone = bad ? 5 : -1 };
            var dot = new Spot { G = new Thing { Key = "dot" + h.Of[0].Key, Special = "dot" }, R = 3.5, P = new Point(h.X, y), Dot = true }; h.S = new Spot { G = g, R = h.R, P = new Point(h.X, Row), From = dot, Small = true }; l.Spots.Add(dot); l.Spots.Add(h.S);
        }
        return l;
    }
    /// The bubbles of an opened heap, in rows above it, and the plate they lie on.
    public static Rect Tray(Heap h, double w, List<Spot> to) {
        const double cell = 74, tall = 58; var l = h.Of.Count <= 30 ? h.Of : h.Of.OrderByDescending(t => t.Event.Kind == "warn").ThenByDescending(t => t.Event.At).Take(30).OrderBy(t => t.Event.At).ToList(); int n = l.Count, per = n <= 5 ? n : n <= 10 ? (n + 1) / 2 : 10, rows = (n + per - 1) / per; double wide = per * cell + 18, high = rows * tall + 14, x = Math.Max(10, Math.Min(w - 10 - wide, h.X - wide / 2)), y = Math.Max(52, Row - h.R - 10 - high);
        for (int i = 0; i < n; i++) { int row = i / per, inRow = Math.Min(per, n - row * per); to.Add(new Spot { G = l[i], R = 16, P = new Point(x + wide / 2 + (i % per - (inRow - 1) / 2.0) * cell, y + 7 + row * tall + 24), Small = true, Lone = true }); } return new Rect(x, y, wide, high);
    }
}

// The window. in: front, fenn|dark|accent|glass     out: look|..., acted|kind|b64 name, closed
sealed class Map : Pane {
    const double W = 1200, H = 776, SideW = 330, Left0 = 26, FieldW = W - SideW, PanelW = FieldW - Left0 - 20, FieldY = 104, FieldH = 618; public static Map Self; readonly string data;
    readonly Canvas root = new Canvas(), field = new Canvas(), side = new Canvas(), listView = new Canvas(), infoView = new Canvas(), lines = new Canvas(), frame_ = new Canvas(), sheet = new Canvas(), under = new Canvas(), over = new Canvas { IsHitTestVisible = false }, sideGlow = new Canvas { IsHitTestVisible = false }, sideBar = new Canvas(), lookView = new Canvas(), laneView = new Canvas { IsHitTestVisible = false }, ways = new Canvas(), amounts = new Canvas();
    TextBlock head, sub, status, wait; readonly StackPanel topChips = new StackPanel { Orientation = Orientation.Horizontal }, midChips = new StackPanel { Orientation = Orientation.Horizontal }; readonly List<Bubble> bubbles = new List<Bubble>(); readonly Stopwatch clock = Stopwatch.StartNew(); double last; bool moving, looking, timed; Bubble chosen, center, tagged; Color warm, good; List<Spot> laid; Lane lane;
    readonly Spring info = new Spring(0, 0.34, 1), sheetOn = new Spring(0, 0.26, 1), toastOn = new Spring(0, 0.30, 1), veilOn = new Spring(0, 0.42, 1), lookOn = new Spring(0, 0.34, 1), laneOn = new Spring(0, 0.40, 1), plateOn = new Spring(0, 0.26, 1), tagOn = new Spring(0, 0.18, 1), roll = new Spring(0, 0.26, 1) { Scale = 40 }; double full; readonly TranslateTransform rollBy = new TranslateTransform(); Border card_, toast; double toastTill = -1;
    readonly Image veil = new Image { IsHitTestVisible = false, Stretch = Stretch.Fill, Width = W, Height = H, Opacity = 0, Visibility = Visibility.Collapsed }; readonly Border tag = new Border { CornerRadius = new CornerRadius(11), Padding = new Thickness(11, 5, 11, 6), IsHitTestVisible = false, Opacity = 0 }, plate = new Border { CornerRadius = new CornerRadius(22), BorderThickness = new Thickness(1), Opacity = 0, Visibility = Visibility.Collapsed };
    Lane.Heap tray; Rect trayAt; double awaySince = -1; readonly List<Bubble> loose = new List<Bubble>();
    List<App> apps; string filter = "all", part = "all", laidAs = "", find = ""; int zoom = -1; bool byLoad; double hours = 24; readonly TextBox box = new TextBox(); readonly Dictionary<string, Thing> things = new Dictionary<string, Thing>(StringComparer.OrdinalIgnoreCase); readonly Dictionary<string, double> smooth = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase); double laidAt = -99; App shown; Thing shownEvent; volatile bool ended;

    public Map(string data) : base("Watchtower", W, H) {
        Self = this; this.data = data; Content = root; field.Width = PanelW; field.Height = FieldH; field.Background = Brushes.Transparent; field.Clip = new RectangleGeometry(new Rect(0, 0, PanelW, FieldH), 26, 26); field.MouseLeftButtonDown += (s, e) => { if (tray != null) Shut(); Choose(null); }; field.MouseMove += (s, e) => Near(e.GetPosition(field)); field.MouseLeave += (s, e) => { if (tray != null && awaySince < 0) { awaySince = clock.Elapsed.TotalSeconds; Wake(); } }; lines.IsHitTestVisible = false; Panel.SetZIndex(laneView, -2); Panel.SetZIndex(lines, -1); Panel.SetZIndex(plate, 3); Panel.SetZIndex(tag, 5);
        side.Width = SideW; side.Height = H; side.ClipToBounds = true; foreach (var v in new[] { sideGlow, listView, infoView, lookView, sideBar }) { v.Width = SideW; v.Height = v == sideBar ? 50 : H; side.Children.Add(v); }
        toast = new Border { CornerRadius = new CornerRadius(20), Padding = new Thickness(18, 10, 18, 11), Opacity = 0, Visibility = Visibility.Collapsed }; sheet.Width = W; sheet.Height = H; sheet.Background = UI.Brush(Color.FromArgb(0x99, 0, 0, 0)); sheet.Opacity = 0; sheet.Visibility = Visibility.Collapsed; sheet.MouseLeftButtonDown += (s, e) => { e.Handled = true; };
        foreach (var v in new FrameworkElement[] { under, frame_, field, midChips, ways, over, side }) root.Children.Add(v); foreach (UIElement v in new UIElement[] { toast, sheet, veil }) root.Children.Add(v); UI.Put(root, frame_, Left0, FieldY); UI.Put(root, field, Left0, FieldY); UI.Put(root, side, FieldW, 0); UI.Put(root, ways, Left0 + PanelW - 214, FieldY + 13);
        box.BorderThickness = new Thickness(0); box.Background = Brushes.Transparent; box.FontFamily = UI.Font; box.FontSize = 13.5; box.Width = SideW - 96; box.TextChanged += (s, e) => { find = box.Text.Trim(); roll.Jump(0); Rows(); }; box.MouseLeftButtonDown += (s, e) => e.Handled = true;
        PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape) { if (sheetOn.To > 0) Unask(); else if (looking) Looking(false); else if (box.IsKeyboardFocused && find != "") box.Text = ""; else if (chosen != null || shown != null || shownEvent != null) Choose(null); else if (timed) Timed(false); else if (zoom >= 0 || filter != "all") Go("all", -1); else Close(); e.Handled = true; } else if (e.Key == Key.Delete && !box.IsKeyboardFocused && shown != null && sheetOn.To == 0 && Act.MayEnd(shown)) { AskEnd(shown); e.Handled = true; } else if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control) { box.Focus(); e.Handled = true; } };
        Dress(); LookPanel(); Closed += (s, e) => { ended = true; Out.Say("closed"); Application.Current.Shutdown(); };
        var t = new Thread(() => { Signs.Open(data); Act.Refresh(); int n = 0; while (!ended) { try { Tower.Read(data); var l = Tower.Now(data, true); if (n++ % 15 == 14) Act.Refresh(); foreach (var a in l) { a.Stopped = Act.Blocked(a.Path); a.Offline = Act.IsCut(a.Path); } Dispatcher.BeginInvoke(new Action(() => Got(l))); } catch (Exception e) { Out.Say("error|look " + e.GetType().Name + " " + e.Message.Replace('\n', ' ')); } for (int i = 0; i < 20 && !ended && !hurry; i++) Thread.Sleep(n == 1 ? 40 : 100); hurry = false; } }) { IsBackground = true, Priority = ThreadPriority.BelowNormal }; t.Start();
    }
    volatile bool hurry;

    void Dress() {
        Colour(); warm = dark ? UI.Hex("#FF9F6B") : UI.Hex("#C84E16"); good = dark ? UI.Hex("#5FDD8E") : UI.Hex("#1C8A48"); root.Background = UI.Brush(back); under.Children.Clear(); over.Children.Clear(); UI.Put(under, topChips, 0, 34);
        var logo = new Grid { Width = 46, Height = 46 }; logo.Children.Add(new Ellipse { Fill = new RadialGradientBrush(Theme.Mix(Theme.Deep, Theme.Light, 0.55), Theme.Deep) { GradientOrigin = new Point(0.4, 0.28) }, Stroke = UI.Brush(Theme.Light), StrokeThickness = 1.5 }); var lg = UI.Text("\uEA18", 20, FontWeights.Normal, Colors.White); lg.FontFamily = UI.Glyphs; lg.HorizontalAlignment = HorizontalAlignment.Center; lg.VerticalAlignment = VerticalAlignment.Center; logo.Children.Add(lg); UI.Put(under, logo, Left0, 26);
        head = UI.Text("", 27, FontWeights.Bold, ink); head.FontFamily = UI.Big; UI.Put(under, head, Left0 + 60, 21); sub = UI.Text("", 14, FontWeights.SemiBold, soft); UI.Put(under, sub, Left0 + 61, 57); wait = Say("Looking at every program\u2026", 14.5, FontWeights.SemiBold, soft, 460, TextAlignment.Center); UI.Put(over, wait, Left0 + (PanelW - 460) / 2, FieldY + FieldH / 2 - 10); status = UI.Text("", 12, FontWeights.Normal, soft); UI.Put(under, status, Left0 + 4, H - 38);
        Backdrop(); tag.Background = UI.Brush(dark ? Theme.Mix(UI.Hex("#2C2C34"), Theme.Deep, 0.22) : Theme.Mix(UI.Hex("#24242C"), Theme.Deep, 0.25)); toast.Background = UI.Brush(dark ? UI.Hex("#3A3A40") : UI.Hex("#26262B")); side.Background = UI.Brush(card); SideGlow(); Bar(); Chips(); box.Foreground = UI.Brush(ink); box.CaretBrush = UI.Brush(ink); box.SelectionBrush = UI.Brush(Theme.Deep);
        field.Children.Clear(); lines.Children.Clear(); field.Children.Add(laneView); field.Children.Add(lines); field.Children.Add(plate); field.Children.Add(tag); Ways(); DrawLane(); var a = shown; var ev = shownEvent; if (laid != null) Fill(laid); Head(); Rows(); if (a != null) { shown = a; Info(a); } else if (ev != null) { shownEvent = ev; Info(ev); }
    }

    // ---- what is shown
    Thing Of(string key, Action<Thing> make) { Thing t; if (!things.TryGetValue(key, out t)) things[key] = t = new Thing { Key = key }; make(t); return t; }
    static readonly string[] groupGlyph = { "\uE770", "\uECAA", "\uE90F", "\uE897", "\uE7BA", "\uE814" };
    Thing Of(App a) { return Of("a:" + a.Key, t => { t.App = a; t.Title = a.Name; t.Group = a.Group; t.Tone = a.Group; t.Icon = a.Path; t.Glyph = a.Path == "" ? "\uE770" : "\uECAA"; t.Sub = Value(a); }); }
    string Value(App a) { return byLoad ? a.Load.ToString(a.Load < 9.95 ? "0.0" : "0", CultureInfo.InvariantCulture) + " %" : Size(a.Mem); }
    static string Size(long n) { double g = n / 1073741824.0; return g >= 0.995 ? g.ToString("0.0", CultureInfo.InvariantCulture) + " GB" : Math.Max(1, Math.Round(n / 1048576.0)).ToString("0", CultureInfo.InvariantCulture) + " MB"; }
    double Weight(App a) { double v; string k = a.Key; double now = byLoad ? a.Load + 0.15 : Math.Max(4, a.Mem / 1048576.0); smooth[k] = v = smooth.TryGetValue(k, out v) ? v * 0.7 + now * 0.3 : now; return v; }
    static readonly string[] filters = { "all", "online", "uses", "new", "blocked" };
    IEnumerable<App> Filtered() { var l = apps ?? new List<App>(); if (filter == "online") return l.Where(a => a.Online); if (filter == "uses") return l.Where(a => a.Using != ""); if (filter == "new") return l.Where(a => a.First > Out.Now - 86400); if (filter == "blocked") return l.Where(a => a.Stopped || a.Offline).Concat(Gone(l)); return zoom >= 0 ? l.Where(a => a.Group == zoom) : l; }
    /// What is blocked and therefore isn't running.
    List<App> Gone(List<App> l) { var o = new List<App>(); try { foreach (var f in File.ReadLines(Path.Combine(data, "rules.txt")).Select(x => x.Split('\t')).Where(f => f.Length > 1).GroupBy(f => f[0], StringComparer.OrdinalIgnoreCase).Select(g => g.Last())) { bool b = Act.Blocked(f[0]), c = Act.IsCut(f[0]); if (!b && !c || l.Any(a => a.Path.Equals(f[0], StringComparison.OrdinalIgnoreCase))) continue; var s = Signs.Of(f[0]); o.Add(new App { Key = f[0], Path = f[0], Name = f[1], Sign = s, By = s.By, Group = s.State == "good" || s.State == "package" ? 1 : 3, Stopped = b, Offline = c }); } } catch { } return o; }
    void Go(string f, int g) { filter = f; zoom = g; laidAs = ""; Choose(null); Chips(); if (timed) Timed(false); else { Arrange(true); Rows(); } }
    void Got(List<App> l) {
        if (ended) return; apps = l; Head(); if (!timed) Arrange(false); if (chosen == null || shown == null) Rows(); Wanted(); if (shown != null) { var now = l.FirstOrDefault(a => a.Key == shown.Key); if (now != null) { shown = now; Info(now); } else if (!shown.Stopped && !shown.Offline) { Toast(shown.Name + " has ended.", null, null); Choose(null); } }
    }
    void Head() {
        if (apps == null) { head.Text = "Watchtower"; return; } int bad = apps.Count(a => a.Group == 5), odd = apps.Count(a => a.Group == 4); head.Text = bad > 0 ? bad == 1 ? "1 program looks like malware" : bad + " programs look like malware" : odd > 0 ? odd == 1 ? "1 program to look at" : odd + " programs to look at" : "Nothing suspicious"; head.Foreground = UI.Brush(bad > 0 ? UI.Hex(dark ? "#FF7480" : "#C81E34") : odd > 0 ? warm : ink);
        sub.Text = apps.Count + " programs" + (timed ? "" : ", " + apps.Sum(a => a.Procs.Count) + " processes") + "  \u00b7  Processor " + Tower.Load.ToString("0", CultureInfo.InvariantCulture) + " %  \u00b7  Memory " + Size(Tower.Mem); if (!timed) status.Text = zoom >= 0 || filter != "all" ? "Click the middle to go back." : "The bigger a bubble, the more " + (byLoad ? "of the processor" : "memory") + " it uses. Click one for everything about it.";
    }
    Thing Pc() { int bad = apps.Count(a => a.Group >= 4); return Of("pc", t => { t.Title = bad == 0 ? "All good" : bad + " to look at"; t.Tone = bad == 0 ? 7 : apps.Any(a => a.Group == 5) ? 5 : 4; t.Glyph = bad == 0 ? "\uEA18" : "\uE7BA"; }); }
    HashSet<string> knownAll = new HashSet<string>(); Dictionary<string, int> shownNow = new Dictionary<string, int>();
    /// The map stays as it is until something on it ends, something new matters, or, once a minute, the order has really changed.
    bool Moved(List<KeyValuePair<Thing, List<KeyValuePair<Thing, double>>>> g, double t) {
        foreach (var k in shownNow) { var a = apps.FirstOrDefault(q => q.Key == k.Key); if (a == null || a.Group != k.Value) return true; } int off = 0; foreach (var x in g) { int n = x.Value.Count(q => shownNow.ContainsKey(q.Key.App.Key)); if (n == 0) return true; double least = x.Value.Where(q => shownNow.ContainsKey(q.Key.App.Key)).Min(q => q.Value); foreach (var q in x.Value.Where(q => !shownNow.ContainsKey(q.Key.App.Key))) if (!knownAll.Contains(q.Key.App.Key) && (x.Key.Group >= 3 || q.Value > least)) return true; off += x.Value.Take(n).Count(q => !shownNow.ContainsKey(q.Key.App.Key)); } return t - laidAt > 60 && off >= 2;
    }
    void Arrange(bool now) {
        if (apps == null) return; string words; List<Spot> spots = null; Func<string> key; double t = clock.Elapsed.TotalSeconds; if (zoom < 0 && filter == "all") {
            var g = new List<KeyValuePair<Thing, List<KeyValuePair<Thing, double>>>>(); for (int i = 0; i < 6; i++) { int k = i; var l = apps.Where(a => a.Group == k).OrderByDescending(a => a.Score * (k >= 4 ? 1e6 : 0) + Weight(a)).ToList(); if (l.Count == 0) continue; var hub = Of("g" + k, x => { x.Title = Tower.Groups[k]; x.Group = k; x.Tone = k; x.Glyph = groupGlyph[k]; x.Special = "group"; x.Number = l.Count.ToString(); }); var m = l.Select(a => new KeyValuePair<Thing, double>(Of(a), Weight(a))).ToList(); g.Add(new KeyValuePair<Thing, List<KeyValuePair<Thing, double>>>(hub, m)); }
            if (now || laid == null || !laidAs.StartsWith("groups") || t - laidAt > 4 && Moved(g, t)) { laidAs = "groups"; laidAt = t; spots = Plan.Clusters(Pc(), g, (k, n) => Of("more" + k, x => { x.Special = "more"; x.Number = "+" + n; x.Title = n + " more"; x.Tone = k; x.Group = k; }), PanelW, FieldH); knownAll = new HashSet<string>(apps.Select(a => a.Key)); shownNow = new Dictionary<string, int>(); foreach (var q in spots) if (q.G.App != null) shownNow[q.G.App.Key] = q.G.Group; } else { Pc(); foreach (var x in g) { int n = x.Value.Count(q => !shownNow.ContainsKey(q.Key.App.Key)); Thing more; if (things.TryGetValue("more" + x.Key.Group, out more) && n > 0) { more.Number = "+" + n; more.Title = n + " more"; } } }
        } else {
            var l = Filtered().OrderByDescending(Weight).ToList(); string name = zoom >= 0 ? Tower.Groups[zoom] : filter == "online" ? "Online now" : filter == "uses" ? "In use" : filter == "new" ? "New today" : "Blocked"; var hub = Of("g" + (zoom >= 0 ? zoom.ToString() : filter), x => { x.Title = name; x.Group = zoom; x.Tone = zoom >= 0 ? zoom : -1; x.Glyph = zoom >= 0 ? groupGlyph[zoom] : filter == "online" ? "\uE774" : filter == "uses" ? "\uE720" : filter == "new" ? "\uE735" : "\uE72E"; x.Special = "group"; x.Number = l.Count.ToString(); });
            string as_ = hub.Key + ":" + string.Join(",", l.Take(48).Select(a => a.Key).OrderBy(q => q)); if (as_ != laidAs && (now || t - laidAt > 5)) { laidAs = as_; laidAt = t; spots = Plan.Crowd(hub, l.Select(a => new KeyValuePair<Thing, double>(Of(a), Math.Max(0.1, Weight(a)))).ToList(), PanelW, FieldH); } else foreach (var a in l) Of(a);
        }
        if (spots != null) { laid = spots; Fill(spots); } else foreach (var b in bubbles) if (!b.Gone && !b.Hub) { b.Words(Under(b.G)); if (b.G.Special == "more") b.Count(b.G.Number); } if (center != null) { center.Words(Under(center.G)); center.Rename(center.G.Title); } wait.Text = bubbles.Any(b => !b.Gone && !b.Hub) ? "" : filter == "uses" ? "Nothing uses the microphone, camera or location right now." : filter == "new" ? "Nothing ran for the first time today." : filter == "blocked" ? "Nothing is blocked." : ""; Canvas.SetTop(wait, FieldY + FieldH / 2 + 92);
    }
    string Under(Thing g) { return g.Special == "group" ? g.Number + (g.Number == "1" ? " program" : " programs") : g.Key == "pc" ? apps.Sum(a => a.Procs.Count) + " processes" : g.Special != "" ? "" : g.App != null ? Value(g.App) : g.Event != null ? "" : g.Sub; }
    void Fill(List<Spot> spots) {
        var old = bubbles.Where(b => !b.Gone).ToList(); var made = new Dictionary<Spot, Bubble>(); int n = 0; if (tray != null) Shut(); old = bubbles.Where(b => !b.Gone).ToList();
        foreach (var s in spots) {
            Bubble from = s.From == null ? null : made[s.From]; bool mid = s.From == null && !s.Dot && !s.Lone; var b = old.FirstOrDefault(q => q.G.Key == s.G.Key); var x = new Bubble(s, s.Dot ? "" : Under(s.G), dark, s.Quiet ? null : from, lines); made[s] = x;
            if (b != null) { old.Remove(b); x.X.Jump(b.X.X); x.Y.Jump(b.Y.X); x.R.Jump(b.R.X); x.Op.Jump(1); x.Glow.Jump(b.Glow.X); if (b.Hub == x.Hub && b.Lone == x.Lone) x.Ink.Jump(b.Ink.X); b.Remove(field, lines); bubbles.Remove(b); } else { var o = from == null ? center != null && !mid ? new Point(center.X.X, center.Y.X) : s.P : new Point(from.X.X, from.Y.X); x.X.Jump(o.X + (s.P.X - o.X) * 0.35); x.Y.Jump(o.Y + (s.P.Y - o.Y) * 0.35); x.Wait = mid ? 0 : 0.03 + 0.007 * Math.Min(60, n++) + (s.Small ? 0.05 : 0); x.Root.Opacity = 0; }
            x.X.To = s.P.X; x.Y.To = s.P.Y; x.R.To = s.R; x.Op.To = 1; x.Ink.To = 1; if (mid) center = x; bubbles.Add(x); field.Children.Add(x.Root); Panel.SetZIndex(x.Root, x.Hub ? 1 : 0); if (shown != null && s.G.App != null && s.G.App.Key == shown.Key) { chosen = x; x.Chosen = true; }
        }
        if (timed) center = null; foreach (var b in old) Leave(b); Wake();
    }
    public void Press(Bubble b, int clicks) {
        if (b.Gone) return; var g = b.G; if (g.Special == "many") { Spread(b); return; } if (b.Hub) { if (zoom >= 0 || filter != "all") Go("all", -1); else Choose(null); return; } if (g.Special == "group" || g.Special == "more") { Go("all", g.Group); return; } Choose(chosen == b ? null : b);
    }
    void Choose(Bubble b) { if (chosen != null) chosen.Chosen = false; chosen = b; shown = null; shownEvent = null; if (b != null) { b.Chosen = true; if (b.G.Event != null) { shownEvent = b.G; Info(b.G); } else { shown = b.G.App; Info(b.G.App); } if (looking) Looking(false); } info.To = b == null ? 0 : 1; Wake(); }
    string wanted = "";
    /// Asked from the island: the page of this program, as soon as it is found.
    public void Reveal(string path) { wanted = path; if (apps != null) Wanted(); }
    void Wanted() { if (wanted == "") return; string p = wanted; wanted = ""; var a = apps.FirstOrDefault(q => q.Path.Equals(p, StringComparison.OrdinalIgnoreCase) || q.Procs.Any(x => x.Path.Equals(p, StringComparison.OrdinalIgnoreCase))); if (a == null) { Toast("It isn\u2019t running any more. The timeline has it.", null, null); return; } if (timed) Timed(false); Pick(a); }
    void Pick(App a) { var b = bubbles.FirstOrDefault(q => !q.Gone && q.G.App != null && q.G.App.Key == a.Key); if (chosen != null) chosen.Chosen = false; chosen = b; shownEvent = null; shown = a; if (b != null) b.Chosen = true; Info(a); if (looking) Looking(false); info.To = 1; Wake(); }

    // ---- chips
    static readonly double[] spans = { 1, 6, 24, 168, 720 }; static readonly string[] spanNames = { "1 hour", "6 hours", "24 hours", "7 days", "30 days" }, parts = { "all", "new", "uses", "net", "warn", "starts" }, partNames = { "All", "New", "Mic, camera, location", "Internet", "Warnings", "Starts" };
    void Chips() {
        topChips.Children.Clear(); midChips.Children.Clear(); if (timed) { for (int i = 0; i < spans.Length; i++) { double h = spans[i]; topChips.Children.Add(Chip(spanNames[i], hours == h, () => { hours = h; Chips(); ShowLane(); })); } for (int i = 0; i < parts.Length; i++) { string k = parts[i]; midChips.Children.Add(Chip(partNames[i], part == k, () => { part = k; Chips(); ShowLane(); })); } }
        else { topChips.Children.Add(Chip("Memory", !byLoad, () => Measure_(false))); topChips.Children.Add(Chip("Processor", byLoad, () => Measure_(true))); string[] names = { "All", "Online", "Mic, camera, location", "New today", "Blocked" }; for (int i = 0; i < filters.Length; i++) { string f = filters[i]; midChips.Children.Add(Chip(names[i], filter == f && zoom < 0, () => Go(f, -1))); } }
        topChips.Measure(new Size(900, 40)); Canvas.SetLeft(topChips, FieldW - 17 - topChips.DesiredSize.Width); Canvas.SetLeft(midChips, Left0 + 14); Canvas.SetTop(midChips, FieldY + 15);
    }
    void Measure_(bool load) { if (byLoad == load) return; byLoad = load; smooth.Clear(); laidAs = ""; Chips(); Head(); Arrange(true); Rows(); }
    void Ways() {
        ways.Children.Clear(); double x = 0; var b0 = new Border { Width = 200, Height = 32, CornerRadius = new CornerRadius(16), Background = UI.Brush(dark ? Color.FromArgb(0x8C, 0x20, 0x20, 0x28) : Color.FromArgb(0xB4, 255, 255, 255)) }; UI.Put(ways, b0, x, 0);
        foreach (bool t in new[] { false, true }) { bool k = t, on = timed == t; var w = UI.Text(t ? "Timeline" : "Map", 12.5, FontWeights.SemiBold, on ? Colors.White : ink); w.HorizontalAlignment = HorizontalAlignment.Center; w.VerticalAlignment = VerticalAlignment.Center; w.Margin = new Thickness(0, 0, 0, 1); var b = new Border { Width = t ? 108 : 86, Height = 26, CornerRadius = new CornerRadius(13), Child = w, Cursor = Cursors.Hand, Background = on ? (Brush)new LinearGradientBrush(Theme.Top, Theme.Deep, 90) : Brushes.Transparent }; b.MouseLeftButtonDown += (s, e) => e.Handled = true; b.MouseLeftButtonUp += (s, e) => { e.Handled = true; Timed(k); }; UI.Put(ways, b, x + 3, 3); x += t ? 108 : 86; }
    }

    // ---- the timeline
    static readonly Dictionary<string, string[]> kinds = new Dictionary<string, string[]> { { "new", new[] { "\uE735", "8", "ran for the first time" } }, { "start", new[] { "\uE768", "1", "started" } }, { "install", new[] { "\uE896", "7", "was installed" } }, { "update", new[] { "\uE895", "7", "was installed or updated" } }, { "remove", new[] { "\uE74D", "0", "was removed" } }, { "microphone", new[] { "\uE720", "9", "used the microphone" } }, { "camera", new[] { "\uE722", "9", "used the camera" } }, { "location", new[] { "\uE707", "9", "used your location" } }, { "net", new[] { "\uE774", "1", "went online for the first time" } }, { "auto", new[] { "\uE7E8", "3", "now starts with Windows" } }, { "warn", new[] { "\uE7BA", "5", "looked suspicious" } }, { "end", new[] { "\uE711", "4", "was ended by you" } }, { "block", new[] { "\uE72E", "4", "was blocked by you" } }, { "allow", new[] { "\uE785", "7", "was allowed again" } }, { "cut", new[] { "\uE72E", "4", "was cut from the internet by you" } }, { "join", new[] { "\uE774", "7", "may go online again" } } };
    static string[] Kind(string k) { string[] v; return kinds.TryGetValue(k, out v) ? v : new[] { "\uE946", "6", k }; }
    Thing Of(Event e) { return new Thing { Key = "e" + e.At + e.Kind + e.Name + e.Path, Event = e, Title = e.Name, Glyph = Kind(e.Kind)[0], Tone = int.Parse(Kind(e.Kind)[1]), Icon = e.Kind == "new" || e.Kind == "start" ? e.Path : "", Sub = "" }; }
    int laying;
    void Timed(bool on) { if (timed == on) return; if (tray != null) Shut(); timed = on; Choose(null); Ways(); Chips(); Head(); laneOn.To = on ? 1 : 0; roll.Jump(0); if (on) ShowLane(); else { laidAs = ""; Head(); Arrange(true); Rows(); } Wake(); }
    void ShowLane() { int me = ++laying; string p = part; double h = hours; ThreadPool.QueueUserWorkItem(x => { Lane l = null; try { l = Lane.Make(data, h, p, PanelW, Of); } catch (Exception e) { Out.Say("error|timeline " + e.GetType().Name + " " + e.Message); } Dispatcher.BeginInvoke(new Action(() => { if (me != laying || !timed || l == null) return; lane = l; laid = l.Spots; DrawLane(); Fill(laid); Rows(); wait.Text = l.All.Count == 0 ? "Nothing of that kind in this time." : ""; Canvas.SetTop(wait, FieldY + 250); status.Text = "The line is the processor. Each bubble sits at its moment; a number holds several, point at it to open it."; })); }); }
    void DrawLane() {
        laneView.Children.Clear(); amounts.Children.Clear(); if (lane == null) return; laneView.Children.Add(amounts); var l = lane; double w = PanelW, a = Lane.L, bot = Lane.Bottom, days = (l.T1 - l.T0) / 86400.0; var tone = dark ? Theme.Mix(Theme.Deep, Theme.Light, 0.72) : Theme.Deep; var en = CultureInfo.GetCultureInfo("en-GB"); double step = days < 0.05 ? 10 / 1440.0 : days < 0.3 ? 1 / 24.0 : days <= 1.1 ? 4 / 24.0 : days <= 8 ? 1 : 5;
        var t0 = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(l.T0).ToLocalTime(); for (var t = t0.Date.AddDays(Math.Floor(t0.TimeOfDay.TotalDays / step) * step); t < t0.AddDays(days); t = t.AddDays(step)) { double x = a + (w - 2 * a) * (t - t0).TotalDays / days; if (x < a + 4 || x > w - a - 16) continue; UI.Put(laneView, new Rectangle { Width = 1, Height = bot - 70, Fill = UI.Brush(dark ? Color.FromArgb(0x12, 255, 255, 255) : Color.FromArgb(0x12, 0, 0, 0)) }, x, 74); var tr = t.AddSeconds(20); var n = UI.Text(days <= 1.1 && tr.TimeOfDay.TotalMinutes >= 1 ? tr.ToString("HH:mm", en) : days <= 8 ? tr.ToString("ddd d", en) : tr.ToString("d MMM", en), 11, FontWeights.Normal, soft); n.Width = 60; n.TextAlignment = TextAlignment.Center; UI.Put(laneView, n, x - 30, bot + 14); }
        double end = l.Line.Count == 0 ? w - a : l.Line[l.Line.Count - 1].X; var area = new PointCollection(l.Line) { new Point(end, bot + 8), new Point(l.Line[0].X, bot + 8) }; laneView.Children.Add(new Polygon { Points = area, Fill = new LinearGradientBrush(Color.FromArgb(0x5C, Theme.Deep.R, Theme.Deep.G, Theme.Deep.B), Color.FromArgb(0x06, Theme.Deep.R, Theme.Deep.G, Theme.Deep.B), 90) }); laneView.Children.Add(new Polyline { Points = l.Line, Stroke = UI.Brush(tone), StrokeThickness = 2, StrokeLineJoin = PenLineJoin.Round }); UI.Put(laneView, UI.Text("Processor", 11.5, FontWeights.SemiBold, soft), a, bot + 32);
        for (int i = 0; i < l.Heaps.Count; i++) { var h = l.Heaps[i]; if (h.Of.Count > 1) continue; double left = i == 0 ? 99 : h.X - l.Heaps[i - 1].X, right = i + 1 == l.Heaps.Count ? 99 : l.Heaps[i + 1].X - h.X; if (Math.Min(left, right) < 92) continue; var v = UI.Text(h.Of[0].Title, 11, FontWeights.SemiBold, ink); v.Width = 88; v.TextAlignment = TextAlignment.Center; v.TextTrimming = TextTrimming.CharacterEllipsis; UI.Put(amounts, v, Math.Max(4, Math.Min(w - 92, h.X - 44)), Lane.Row - h.R - 21); }
    }
    void Spread(Bubble b) {
        var h = lane == null ? null : lane.Heaps.FirstOrDefault(q => q.S.G == b.G); if (h == null || h.Of.Count < 2) return; awaySince = -1; if (tray == h) return; Shut(); tray = h; var spots = new List<Spot>(); trayAt = Lane.Tray(h, PanelW, spots); var bg = Theme.Mix(Theme.Field, Theme.Deep, dark ? 0.12 : 0.05);
        plate.Width = trayAt.Width; plate.Height = trayAt.Height; Canvas.SetLeft(plate, trayAt.X); Canvas.SetTop(plate, trayAt.Y); plate.Background = UI.Brush(Color.FromArgb(0xF2, bg.R, bg.G, bg.B)); plate.BorderBrush = UI.Brush(Color.FromArgb(0x5C, Theme.Light.R, Theme.Light.G, Theme.Light.B)); plate.Visibility = Visibility.Visible; plateOn.To = 1; int n = 0;
        foreach (var s in spots) { string t = s.G.Title; while (t.Length > 3 && UI.Width(t, 10.5, FontWeights.Normal) > 66) t = t.TrimEnd('\u2026').Substring(0, t.TrimEnd('\u2026').Length - 1).TrimEnd() + "\u2026"; var x = new Bubble(s, t, dark, null, lines); x.X.Jump(b.X.X + (s.P.X - b.X.X) * 0.25); x.Y.Jump(b.Y.X + (s.P.Y - b.Y.X) * 0.25); x.X.Set(0.34, 1); x.Y.Set(0.34, 1); x.R.Set(0.36, 0.80); x.X.To = s.P.X; x.Y.To = s.P.Y; x.R.To = s.R; x.Op.To = 1; x.Ink.To = 1; x.Wait = 0.010 * n++; x.Root.Opacity = 0; bubbles.Add(x); loose.Add(x); field.Children.Add(x.Root); Panel.SetZIndex(x.Root, 4); if (shownEvent != null && shownEvent == s.G) { chosen = x; x.Chosen = true; } } Wake();
    }

    // ---- shared with Space Tracker
    void Bar() {
        sideBar.Children.Clear();
        double x = SideW - 118; foreach (var k in new[] { "\uE790", "\uE921", "\uE8BB" }) { var g = UI.Text(k, 10.5, FontWeights.Normal, ink); g.FontFamily = UI.Glyphs; if (k == "\uE790") { g.FontSize = 14; g.Foreground = UI.Brush(looking ? blue : ink); } g.HorizontalAlignment = HorizontalAlignment.Center; g.VerticalAlignment = VerticalAlignment.Center; bool close = k == "\uE8BB"; var b = new Border { Width = 34, Height = 30, CornerRadius = new CornerRadius(9), Background = Brushes.Transparent, Child = g, Cursor = Cursors.Hand }; b.MouseEnter += (s, e) => b.Background = UI.Brush(close ? UI.Hex("#E5403A") : line); b.MouseLeave += (s, e) => b.Background = Brushes.Transparent; b.MouseLeftButtonDown += (s, e) => e.Handled = true; b.MouseLeftButtonUp += (s, e) => { if (k == "\uE790") Looking(!looking); else if (close) Close(); else WindowState = WindowState.Minimized; }; UI.Put(sideBar, b, x, 12); x += 36; }
    }
    void Redress(bool softly) {
        if (softly && ActualWidth > 0) { double z = 1.25; try { z = PresentationSource.FromVisual(this).CompositionTarget.TransformToDevice.M11; } catch { } veil.Visibility = Visibility.Collapsed; var b = new RenderTargetBitmap((int)(W * z), (int)(H * z), 96 * z, 96 * z, PixelFormats.Pbgra32); b.Render(root); veil.Source = b; veil.Visibility = Visibility.Visible; veilOn.Jump(1); veilOn.To = 0; veil.Opacity = 1; }
        Theme.Make(); Dress(); PaintLook(); foreach (var b in bubbles) b.Step(0); Wake();
    }
    public void FromFenn(string[] f) { bool d = f[1] == "1"; if (d == Theme.FennDark && f[2] == Theme.Accent && f[3] == Theme.FennBack) return; Theme.Fenn(d, f[2], f[3]); Redress(true); }
    Border Chip(string t, bool on, Action a) {
        var x = UI.Text(t, 12.5, FontWeights.SemiBold, on ? Colors.White : ink); var b = new Border { Height = 28, CornerRadius = new CornerRadius(14), Padding = new Thickness(13, 5, 13, 0), Margin = new Thickness(3, 0, 3, 0), Cursor = Cursors.Hand, Child = x, Background = on ? (Brush)new LinearGradientBrush(Theme.Top, Theme.Deep, 90) : UI.Brush(dark ? Color.FromArgb(0x1A, 255, 255, 255) : Color.FromArgb(0x0F, 0, 0, 0)) };
        b.MouseEnter += (s, e) => b.Opacity = 0.85; b.MouseLeave += (s, e) => b.Opacity = 1; b.MouseLeftButtonDown += (s, e) => e.Handled = true; b.MouseLeftButtonUp += (s, e) => { e.Handled = true; a(); }; return b;
    }
    static string When(long t) { var d = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(t).ToLocalTime(); int days = (DateTime.Now.Date - d.Date).Days; var en = CultureInfo.GetCultureInfo("en-GB"); return (days == 0 ? "today" : days == 1 ? "yesterday" : days < 7 ? d.ToString("dddd", en) : d.ToString("d MMM", en)) + " " + d.ToString("HH:mm", en); }
    static Ellipse Haze(Color x, double a, double w, double h) { Func<double, Color> A = k => Color.FromArgb((byte)(255 * Math.Min(1, a) * k), x.R, x.G, x.B); return new Ellipse { Width = w, Height = h, IsHitTestVisible = false, Fill = new RadialGradientBrush(new GradientStopCollection { new GradientStop(A(1), 0), new GradientStop(A(0.62), 0.35), new GradientStop(A(0.2), 0.7), new GradientStop(A(0), 1) }) }; }
    void Backdrop() {
        frame_.Children.Clear(); frame_.Width = PanelW; frame_.Height = FieldH; frame_.IsHitTestVisible = false; var c = new Canvas { Width = PanelW, Height = FieldH, Background = UI.Brush(Theme.Field), Clip = new RectangleGeometry(new Rect(0, 0, PanelW, FieldH), 26, 26) }; double k = (dark ? 1 : 0.42) * Theme.Glow / 0.7; var hz = Theme.Haze;
        UI.Put(c, Haze(hz[0], 0.62 * k, 620, 460), -230, -210); UI.Put(c, Haze(hz[1], 0.50 * k, 420, 320), PanelW - 230, -170); UI.Put(c, Haze(hz[2], 0.50 * k, 560, 520), PanelW - 330, 70); UI.Put(c, Haze(hz[3], 0.46 * k, 520, 420), -200, FieldH - 210); UI.Put(c, Haze(hz[4], 0.22 * k, 620, 300), 180, FieldH - 130);
        double[] at = { 34, 60, 13, 58, 92, 7, 26, 118, 6, PanelW - 46, 64, 12, PanelW - 70, 92, 7, PanelW - 38, FieldH - 60, 17, PanelW - 74, FieldH - 40, 9, 44, FieldH - 52, 12, 78, FieldH - 34, 6, PanelW / 2 - 250, FieldH - 26, 7, PanelW / 2 + 210, 22, 6 };
        for (int i = 0; i + 2 < at.Length; i += 3) { var t = Theme.Dots[i / 3 % 5]; double d = at[i + 2] * 2; UI.Put(c, new Ellipse { Width = d, Height = d, StrokeThickness = 1, Stroke = UI.Brush(Color.FromArgb(dark ? (byte)0x8C : (byte)0x9C, t.R, t.G, t.B)), Fill = new RadialGradientBrush(Color.FromArgb(0x10, t.R, t.G, t.B), Color.FromArgb(dark ? (byte)0x4A : (byte)0x58, t.R, t.G, t.B)) }, at[i] - d / 2, at[i + 1] - d / 2); }
        frame_.Children.Add(c); frame_.Children.Add(new Border { Width = PanelW, Height = FieldH, CornerRadius = new CornerRadius(26), BorderThickness = new Thickness(1), BorderBrush = new LinearGradientBrush(Color.FromArgb(dark ? (byte)0x5C : (byte)0x40, dark ? Theme.Light.R : Theme.Deep.R, dark ? Theme.Light.G : Theme.Deep.G, dark ? Theme.Light.B : Theme.Deep.B), dark ? Color.FromArgb(0x24, 255, 255, 255) : Color.FromArgb(0x1C, 0, 0, 0), 60) });
    }
    void SideGlow() { sideGlow.Children.Clear(); double k = (dark ? 1 : 0.34) * Theme.Glow / 0.7; UI.Put(sideGlow, Haze(Theme.Haze[0], 0.44 * k, 460, 420), SideW - 250, -190); UI.Put(sideGlow, Haze(Theme.Haze[3], 0.24 * k, 460, 400), -260, H - 260); UI.Put(sideGlow, new Rectangle { Width = 1, Height = H, Fill = UI.Brush(line) }, 0, 0); }
    void Shut() { tray = null; awaySince = -1; plateOn.To = 0; foreach (var b in loose) if (!b.Gone) { b.Gone = true; b.Wait = 0; b.R.Set(0.20, 1); b.R.To = 0; b.Op.Set(0.14, 1); b.Op.To = 0; b.Ink.Set(0.10, 1); b.Ink.To = 0; b.Root.IsHitTestVisible = false; } loose.Clear(); Wake(); }
    void Near(Point p) { if (tray == null) return; var all = trayAt; all.Inflate(10, 8); bool on = all.Contains(p) || (p - tray.S.P).Length < tray.R + 10 || p.Y > trayAt.Bottom - 2 && p.Y < Lane.Row && Math.Abs(p.X - tray.X) < 34; if (on) awaySince = -1; else if (awaySince < 0) { awaySince = clock.Elapsed.TotalSeconds; Wake(); } }
    void Leave(Bubble b) { b.Gone = true; b.Wait = 0; b.R.Set(0.30, 1); b.R.To = 0; b.Op.To = 0; b.Ink.Set(0.12, 1); b.Ink.To = 0; b.Root.IsHitTestVisible = false; foreach (var q in bubbles) if (q.From == b && !q.Gone) Leave(q); }
    static string Short(string p) { string me = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); if (p.StartsWith(me + "\\", StringComparison.OrdinalIgnoreCase)) p = "~" + p.Substring(me.Length); return (p.Length > 96 ? p.Substring(0, 40) + " \u2026 " + p.Substring(p.Length - 48) : p).Replace("\\", "\\\u200B"); }
    static void Start(string what, string with) { if (Program.Testing) { Out.Say("would|start|" + what + "|" + with); return; } try { Process.Start(new ProcessStartInfo(what, with) { UseShellExecute = true }); } catch { Self.Toast("Windows couldn\u2019t open that.", null, null); } }
    void Sheet(string title, string words, string yes, Action act) {
        sheet.Children.Clear(); var c = new Canvas(); double w = 430; var t = Say(title, 19, FontWeights.Bold, ink, w - 56, TextAlignment.Left); t.LineHeight = 26; t.Measure(new Size(w - 56, 200)); var x = Say(words, 13.5, FontWeights.Normal, soft, w - 56, TextAlignment.Left); x.Measure(new Size(w - 56, 400)); double h = 26 + t.DesiredSize.Height + 8 + x.DesiredSize.Height + 24 + 36 + 26;
        UI.Put(c, t, 28, 26); UI.Put(c, x, 28, 34 + t.DesiredSize.Height); card_ = new Border { Width = w, Height = h, CornerRadius = new CornerRadius(24), Background = UI.Brush(dark ? UI.Hex("#2E2E33") : Colors.White), Child = c, RenderTransformOrigin = new Point(0.5, 0.5), RenderTransform = new ScaleTransform(1, 1) }; UI.Put(sheet, card_, (W - w) / 2, (H - h) / 2);
        var ok = Button(yes, true, () => { Unask(); act(); }); ok.Background = UI.Brush(UI.Hex("#E0453E")); ok.Measure(new Size(400, 60)); UI.Put(c, ok, w - 28 - ok.DesiredSize.Width, h - 62); var no = Button("Cancel", false, Unask); no.Measure(new Size(400, 60)); UI.Put(c, no, w - 28 - ok.DesiredSize.Width - 10 - no.DesiredSize.Width, h - 62);
        sheet.Visibility = Visibility.Visible; sheet.IsHitTestVisible = true; sheetOn.To = 1; Wake();
    }
    void Unask() { sheetOn.To = 0; sheet.IsHitTestVisible = false; Wake(); }
    void Toast(string words, string button, Action act) {
        var p = new StackPanel { Orientation = Orientation.Horizontal }; p.Children.Add(UI.Text(words, 13, FontWeights.SemiBold, Colors.White)); if (button != null) { var l = Link(button, () => { toastTill = 0; act(); Wake(); }); l.Foreground = UI.Brush(Theme.Light); l.FontWeight = FontWeights.SemiBold; l.Margin = new Thickness(16, 0, 0, 0); p.Children.Add(l); }
        toast.Child = p; toast.Visibility = Visibility.Visible; toast.Measure(new Size(900, 80)); Canvas.SetLeft(toast, (FieldW - toast.DesiredSize.Width) / 2); toastOn.To = 1; toastTill = clock.Elapsed.TotalSeconds + (button != null ? 9 : 4); Wake();
    }
    public void Looking(bool on) { looking = on; lookOn.To = on ? 1 : 0; Bar(); Wake(); }
    void Changed(bool softly, bool done) { Redress(softly); if (done) Out.Say("look|" + Theme.Line); }
    TextBlock Words(string t, double size, FontWeight w, bool quiet, double x, double y) { var b = UI.Text(t, size, w, ink); if (size > 17) b.FontFamily = UI.Big; repaint.Add(() => b.Foreground = UI.Brush(quiet ? soft : ink)); UI.Put(lookView, b, x, y); return b; }
    void Row(double y, string[] names, Func<int> which, Action<int> pick) {
        double x = 24; for (int i = 0; i < names.Length; i++) {
            int k = i; var t = UI.Text(names[i], 12.5, FontWeights.SemiBold, ink); var b = new Border { Height = 28, CornerRadius = new CornerRadius(14), Padding = new Thickness(12, 5, 12, 0), Cursor = Cursors.Hand, Child = t }; b.Measure(new Size(300, 40)); UI.Put(lookView, b, x, y); x += b.DesiredSize.Width + 6;
            repaint.Add(() => { bool on = which() == k; b.Background = on ? (Brush)new LinearGradientBrush(Theme.Top, Theme.Deep, 90) : UI.Brush(dark ? Color.FromArgb(0x1A, 255, 255, 255) : Color.FromArgb(0x0F, 0, 0, 0)); t.Foreground = UI.Brush(on ? Colors.White : ink); });
            b.MouseEnter += (s, e) => b.Opacity = 0.85; b.MouseLeave += (s, e) => b.Opacity = 1; b.MouseLeftButtonDown += (s, e) => e.Handled = true; b.MouseLeftButtonUp += (s, e) => { e.Handled = true; pick(k); };
        }
    }
    void Slide(double y, Func<Brush> track, Func<Color> knob, Func<double> value, Action<double, bool> set) {
        double w = SideW - 48; var c = new Canvas { Width = w, Height = 28, Background = Brushes.Transparent, Cursor = Cursors.Hand }; var bar = new Border { Width = w, Height = 10, CornerRadius = new CornerRadius(5) }; var k = new Ellipse { Width = 22, Height = 22, StrokeThickness = 3, Stroke = Brushes.White, IsHitTestVisible = false, Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 6, ShadowDepth = 1, Opacity = 0.35, Direction = 270 } }; UI.Put(c, bar, 0, 9); UI.Put(c, k, 0, 3); UI.Put(lookView, c, 24, y); bool held = false;
        repaint.Add(() => { bar.Background = track(); k.Fill = UI.Brush(knob()); Canvas.SetLeft(k, (w - 22) * Math.Max(0, Math.Min(1, value()))); });
        Action<double, bool> at = (x, done) => set(Math.Max(0, Math.Min(1, (x - 11) / (w - 22))), done);
        c.MouseLeftButtonDown += (s, e) => { e.Handled = true; held = true; c.CaptureMouse(); at(e.GetPosition(c).X, false); }; c.MouseMove += (s, e) => { if (held) at(e.GetPosition(c).X, false); }; c.MouseLeftButtonUp += (s, e) => { e.Handled = true; if (!held) return; held = false; c.ReleaseMouseCapture(); at(e.GetPosition(c).X, true); };
    }
    public void Wake() { if (moving) return; moving = true; last = clock.Elapsed.TotalSeconds; CompositionTarget.Rendering += Frame; }
    void Frame(object s, EventArgs e) { if (Program.Testing) beats.Add(clock.Elapsed.TotalMilliseconds); double t = clock.Elapsed.TotalSeconds, dt = Math.Min(0.034, t - last); last = t; if (!Tick(dt, t)) { if (Program.Testing) beats.Add(-1); moving = false; CompositionTarget.Rendering -= Frame; } }
    readonly List<Action> repaint = new List<Action>(); void PaintLook() { foreach (var a in repaint) a(); }
    readonly List<double> beats = new List<double>();
    void LookPanel() {
        double y = 58; Words("Look", 22, FontWeights.Bold, false, 24, y); var done = Link("\u2039  Done", () => Looking(false)); repaint.Add(() => done.Foreground = UI.Brush(blue)); UI.Put(lookView, done, 24, 20); y += 42;
        double cell = (SideW - 48) / 4.0; for (int i = 0; i < Theme.All.Length; i++) {
            var one = Theme.All[i]; var c = new Canvas { Width = cell, Height = 88, Background = Brushes.Transparent, Cursor = Cursors.Hand }; var halo = new Ellipse { Width = 58, Height = 58, StrokeThickness = 2.2 }; var ball = new Ellipse { Width = 46, Height = 46, StrokeThickness = 1.6 }; var small = new Ellipse { Width = 15, Height = 15, StrokeThickness = 1.2 }; var n = UI.Text(one.Name, 11.5, FontWeights.SemiBold, ink); n.Width = cell + 8; n.TextAlignment = TextAlignment.Center;
            UI.Put(c, halo, cell / 2 - 29, 2); UI.Put(c, ball, cell / 2 - 23, 8); UI.Put(c, small, cell / 2 + 10, 6); UI.Put(c, n, -4, 65); UI.Put(lookView, c, 24 + i % 4 * cell, y + i / 4 * 94);
            repaint.Add(() => { Color l, d; var hz = new Color[5]; Theme.Paint(one, out l, out d, hz); bool on = Theme.Id == one.Id; ball.Fill = new RadialGradientBrush(new GradientStopCollection { new GradientStop(Theme.Mix(d, l, 0.55), 0), new GradientStop(d, 0.75), new GradientStop(Theme.Mix(d, l, 0.3), 1) }) { GradientOrigin = new Point(0.4, 0.26) }; ball.Stroke = UI.Brush(l); small.Fill = UI.Brush(Theme.Mix(hz[2], l, 0.35)); small.Stroke = UI.Brush(l); halo.Stroke = UI.Brush(on ? blue : Colors.Transparent); n.Foreground = UI.Brush(on ? ink : soft); });
            c.MouseEnter += (s, e) => c.Opacity = 0.85; c.MouseLeave += (s, e) => c.Opacity = 1; c.MouseLeftButtonDown += (s, e) => e.Handled = true; c.MouseLeftButtonUp += (s, e) => { e.Handled = true; if (Theme.Id == one.Id) return; Theme.Id = one.Id; Changed(true, true); };
        }
        y += 200; Words("Your own colour", 13.5, FontWeights.SemiBold, false, 24, y); y += 24;
        Func<double[]> own = () => { double h, s, l; Theme.Hsl(UI.Hex(Theme.Own), out h, out s, out l); return new[] { h, s, l }; }; Action<double, double, bool> dye = (h, s, end) => { var c = Theme.From(h, s, 0.60); Theme.Own = string.Format("#{0:X2}{1:X2}{2:X2}", c.R, c.G, c.B); Theme.Id = "own"; Changed(false, end); }; double hue = own()[0], sat = own()[1];
        Slide(y, () => { var g = new GradientStopCollection(); for (int i = 0; i <= 12; i++) g.Add(new GradientStop(Theme.From(Math.Min(359.9, i * 30), 0.85, 0.60), i / 12.0)); return new LinearGradientBrush(g, 0); }, () => Theme.From(hue, 0.85, 0.60), () => hue / 359, (v, end) => { hue = v * 359; if (sat < 0.05) sat = 0.8; dye(hue, sat, end); }); y += 32;
        Slide(y, () => new LinearGradientBrush(Theme.From(hue, 0.04, 0.60), Theme.From(hue, 1, 0.60), 0), () => Theme.From(hue, sat, 0.60), () => sat, (v, end) => { sat = Math.Max(0.02, v); dye(hue, sat, end); }); y += 46;
        Words("Background", 13.5, FontWeights.SemiBold, false, 24, y); y += 25; string[] bases = { "auto", "dark", "light", "black" }; Row(y, new[] { "Like Fenn", "Dark", "Light", "Black" }, () => Array.IndexOf(bases, Theme.Base), i => { if (Theme.Base == bases[i]) return; Theme.Base = bases[i]; Changed(true, true); }); y += 46;
        Words("Glow", 13.5, FontWeights.SemiBold, false, 24, y); y += 24; Slide(y, () => new LinearGradientBrush(Theme.Mix(card, Theme.Deep, 0.18), Theme.Mix(Theme.Deep, Theme.Light, 0.5), 0), () => Theme.Mix(Theme.Deep, Theme.Light, 0.35), () => Theme.Glow, (v, end) => { Theme.Glow = v; Changed(false, end); }); y += 44;
        var note = Say("Like Fenn follows the accent colour and the dark or light look you choose in Fenn\u2019s settings, also when you change them.", 12, FontWeights.Normal, soft, SideW - 48, TextAlignment.Left); repaint.Add(() => note.Foreground = UI.Brush(soft)); UI.Put(lookView, note, 24, y); PaintLook();
    }

    public void Hover(Bubble b) { if (b != null && timed && b.G.Special == "many") Spread(b); if (b != null) Panel.SetZIndex(b.Root, b.Lone && timed ? 4 : 2); foreach (var q in bubbles) if (q != b) Panel.SetZIndex(q.Root, q.Lone && timed ? 4 : q.Hub ? 1 : 0); foreach (var q in rows) q.Key.Background = b != null && q.Value == b.G ? UI.Brush(line) : Brushes.Transparent; Tag(b); Wake(); }
    void Tag(Bubble b) {
        if (b == null || !(b.Nameless || b.Lone && timed) || b.G.Special == "dot") { tagOn.To = 0; return; } tagged = b; var p = new StackPanel { Orientation = Orientation.Horizontal }; p.Children.Add(UI.Text(b.G.Title, 12.5, FontWeights.SemiBold, Colors.White)); string more = b.G.Event != null ? Kind(b.G.Event.Kind)[2] + ", " + When(b.G.Event.At) : b.G.App != null ? Value(b.G.App) : b.G.Special == "group" ? Under(b.G) : ""; if (more != "") { var v = UI.Text(more, 12.5, FontWeights.Normal, Color.FromArgb(0xB8, 255, 255, 255)); v.Margin = new Thickness(8, 0, 0, 0); p.Children.Add(v); } tag.Child = p; tag.Measure(new Size(600, 60)); tagOn.To = 1; Wake();
    }

    // ---- the side: a list with a search, newest or biggest first
    readonly List<KeyValuePair<Border, Thing>> rows = new List<KeyValuePair<Border, Thing>>();
    void Rows() {
        listView.Children.Clear(); rows.Clear(); var parent = box.Parent as Canvas; if (parent != null) parent.Children.Remove(box); var h = UI.Text(timed ? "What happened" : zoom >= 0 ? Tower.Groups[zoom] : filter == "all" ? "Running now" : filter == "online" ? "Online now" : filter == "uses" ? "In use" : filter == "new" ? "New today" : "Blocked", 17, FontWeights.Bold, ink); h.FontFamily = UI.Big; UI.Put(listView, h, 24, 58);
        UI.Put(listView, new Border { Width = SideW - 48, Height = 34, CornerRadius = new CornerRadius(17), Background = UI.Brush(dark ? Color.FromArgb(0x16, 255, 255, 255) : Color.FromArgb(0x0D, 0, 0, 0)) }, 24, 90); var lens = UI.Text("\uE721", 13, FontWeights.Normal, soft); lens.FontFamily = UI.Glyphs; UI.Put(listView, lens, 38, 100.5); if (box.Text == "") UI.Put(listView, UI.Text("Search", 13.5, FontWeights.Normal, soft), 63, 97.5); bool had = box.IsKeyboardFocused; UI.Put(listView, box, 58, 97); if (had) box.Focus();
        var inner = new Canvas { RenderTransform = rollBy }; var window = new Canvas { Width = SideW, Height = H - 140, ClipToBounds = true, Background = Brushes.Transparent }; window.Children.Add(inner); UI.Put(listView, window, 0, 134); window.MouseWheel += (s, e) => { roll.To = Math.Max(0, Math.Min(full - window.Height, roll.To - e.Delta * 0.6)); Wake(); }; double y = 0;
        if (timed) { if (lane != null) { string day = ""; foreach (var t in lane.All.AsEnumerable().Reverse().Where(t => find == "" || t.Title.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0).Take(150)) { string when = When(t.Event.At), d = when.Substring(0, when.LastIndexOf(' ')); if (d != day) { day = d; if (y > 0) y += 6; UI.Put(inner, UI.Text(char.ToUpperInvariant(d[0]) + d.Substring(1), 12, FontWeights.SemiBold, soft), 24, y); y += 21; } y = Row(inner, t, y, when.Substring(when.LastIndexOf(' ') + 1), Kind(t.Event.Kind)[2]); } } }
        else if (apps != null) foreach (var a in (find != "" ? apps.Where(a => a.Name.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0 || a.By.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0 || a.Path.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0 || a.Procs.Any(p => p.Name.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0 || p.Pid.ToString() == find)) : Filtered()).OrderByDescending(a => a.Group >= 4 ? a.Score : 0).ThenByDescending(a => smooth.ContainsKey(a.Key) ? smooth[a.Key] : byLoad ? a.Load : a.Mem / 1048576.0)) y = Row(inner, Of(a), y, Value(a), a.Stopped ? "Blocked" : a.Offline ? "Cut from the internet" : a.Using != "" ? "Uses the " + a.Using : a.Procs.Count > 1 ? a.Procs.Count + " processes" : a.By);
        full = Math.Max(H - 140, y + 16); roll.To = Math.Min(roll.To, full - (H - 140)); if (y == 0 && apps != null) UI.Put(listView, Say(find != "" ? "Nothing with that name." : "Nothing here.", 13, FontWeights.Normal, soft, SideW - 48, TextAlignment.Left), 24, 142);
    }
    double Row(Canvas to, Thing g, double y, string right, string under_) {
        var tone = Bubble.Tone(g); var c = new Canvas(); var b = new Border { Width = SideW - 28, Height = 42, CornerRadius = new CornerRadius(12), Background = Brushes.Transparent, Child = c, Cursor = Cursors.Hand }; rows.Add(new KeyValuePair<Border, Thing>(b, g)); UI.Put(c, new Ellipse { Width = 28, Height = 28, Fill = UI.Brush(Color.FromArgb(0x50, tone[1].R, tone[1].G, tone[1].B)), Stroke = UI.Brush(tone[0]), StrokeThickness = 1.2 }, 8, 7);
        var sign = UI.Text(g.Glyph, 12.5, FontWeights.Normal, dark ? Colors.White : tone[1]); sign.FontFamily = UI.Glyphs; sign.Width = 28; sign.TextAlignment = TextAlignment.Center; UI.Put(c, sign, 8, 14.5); if (g.Icon != "") Pics.Get(g, p => { sign.Visibility = Visibility.Collapsed; var im = new Image { Source = p, Width = 17, Height = 17, IsHitTestVisible = false }; RenderOptions.SetBitmapScalingMode(im, BitmapScalingMode.HighQuality); UI.Put(c, im, 13.5, 12.5); });
        bool bad = g.App != null && g.App.Group >= 4; var v = UI.Text(right, 12.5, FontWeights.SemiBold, bad ? warm : ink); v.Measure(new Size(200, 40)); UI.Put(c, v, SideW - 28 - 12 - v.DesiredSize.Width, 6); var n = UI.Text(g.Title, 13, FontWeights.SemiBold, ink); n.Width = Math.Max(20, SideW - 28 - 46 - v.DesiredSize.Width - 22); n.TextTrimming = TextTrimming.CharacterEllipsis; UI.Put(c, n, 46, 5); var u = UI.Text(under_, 11.5, FontWeights.Normal, bad ? warm : soft); u.Width = SideW - 28 - 60; u.TextTrimming = TextTrimming.CharacterEllipsis; UI.Put(c, u, 46, 22);
        b.MouseEnter += (s, e) => { var z = bubbles.FirstOrDefault(q => q.G == g && !q.Gone); if (z != null) z.Over = true; Hover(z); b.Background = UI.Brush(line); }; b.MouseLeave += (s, e) => { foreach (var q in bubbles) if (q.G == g) q.Over = false; Hover(null); };
        b.MouseLeftButtonDown += (s, e) => { e.Handled = true; foreach (var q in bubbles) q.Over = false; if (g.App != null) Pick(g.App); else { var z = bubbles.FirstOrDefault(q => q.G == g && !q.Gone); if (z == null && lane != null) { var heap = lane.Heaps.FirstOrDefault(q => q.Of.Contains(g)); var hb = heap == null ? null : bubbles.FirstOrDefault(q => q.G == heap.S.G && !q.Gone); if (hb != null) { Spread(hb); z = bubbles.FirstOrDefault(q => q.G == g && !q.Gone); } } if (z != null) Choose(z); else { Choose(null); shownEvent = g; Info(g); info.To = 1; Wake(); } } }; UI.Put(to, b, 14, y); return y + 43;
    }

    // ---- everything about one of them
    double Head_(Thing g, string title, string line2, Color c2) {
        infoView.Children.Clear(); double w = SideW - 48, y = 56, mid = SideW / 2; var tone = Bubble.Tone(g); UI.Put(infoView, Link("\u2039  List", () => Choose(null)), 24, 20); UI.Put(infoView, Haze(tone[1], (dark ? 0.75 : 0.45) * Theme.Glow / 0.7, 190, 190), mid - 95, y - 58); UI.Put(infoView, new Ellipse { Width = 74, Height = 74, Fill = new RadialGradientBrush(Color.FromArgb(0xD0, tone[1].R, tone[1].G, tone[1].B), tone[1]), Stroke = UI.Brush(tone[0]), StrokeThickness = 1.6 }, mid - 37, y); UI.Put(infoView, new Ellipse { Width = 48, Height = 48, Fill = UI.Brush(Color.FromArgb(0x55, 8, 8, 16)) }, mid - 24, y + 13);
        var sign = UI.Text(g.Glyph, 22, FontWeights.Normal, Colors.White); sign.FontFamily = UI.Glyphs; sign.Width = 48; sign.TextAlignment = TextAlignment.Center; UI.Put(infoView, sign, mid - 24, y + 25); Pics.Get(g, b => { sign.Visibility = Visibility.Collapsed; var im = new Image { Source = b, Width = 34, Height = 34, IsHitTestVisible = false }; RenderOptions.SetBitmapScalingMode(im, BitmapScalingMode.HighQuality); UI.Put(infoView, im, mid - 17, y + 20); });
        double z = y + 84; var t = Say(title, 18, FontWeights.Bold, ink, w, TextAlignment.Center); t.MaxHeight = 50; t.TextTrimming = TextTrimming.CharacterEllipsis; t.LineHeight = 24; t.Measure(new Size(w, 60)); UI.Put(infoView, t, 24, z); z += Math.Min(50, t.DesiredSize.Height) + 2; var s = Say(line2, 12.5, FontWeights.SemiBold, c2, w, TextAlignment.Center); s.Measure(new Size(w, 60)); UI.Put(infoView, s, 24, z); return z + s.DesiredSize.Height + 10;
    }
    double low = H - 160;
    double Fact(double y, string a, string b, Color? c = null) { if (y > low - 20) return y; UI.Put(infoView, UI.Text(a, 12.5, FontWeights.Normal, soft), 24, y); var v = UI.Text(b, 12.5, FontWeights.SemiBold, c ?? ink); v.TextTrimming = TextTrimming.CharacterEllipsis; v.MaxWidth = SideW - 150; v.Measure(new Size(300, 40)); UI.Put(infoView, v, SideW - 24 - v.DesiredSize.Width, y); return y + 22; }
    void Buttons(List<KeyValuePair<string, Action>> l, string red) { double w = (SideW - 48 - 8) / 2, y = H - 22; int n = l.Count, top = (n + 1) / 2; y -= top * 41; for (int i = 0; i < n; i++) { bool wide = n % 2 == 1 && i == n - 1; var b = Button(l[i].Key, false, l[i].Value); b.MinWidth = 0; b.Padding = new Thickness(4, 0, 4, 1); b.Width = wide ? w * 2 + 8 : w; b.Height = 34; b.CornerRadius = new CornerRadius(17); ((TextBlock)b.Child).FontSize = 12.5; if (red.Contains("|" + l[i].Key + "|")) ((TextBlock)b.Child).Foreground = UI.Brush(dark ? UI.Hex("#FF8A84") : UI.Hex("#C8312B")); UI.Put(infoView, b, 24 + (i % 2) * (w + 8), y + i / 2 * 41); } }
    void Info(App a) {
        var g = Of(a); var s = a.Sign; bool ok = s.State == "good" || s.State == "package"; string by = ok ? "\u2713  Signed by " + (a.By == "" ? "a known company" : a.By) : s.State == "broken" ? "The signature is broken" : s.State == "untrusted" ? "Signed, but not trusted" : s.State == "unread" ? a.Group == 0 ? "Part of Windows" : "The file can\u2019t be read" : "Not signed"; double y = Head_(g, a.Name, by, ok || a.Group == 0 && s.State == "unread" ? good : s.State == "broken" ? UI.Hex(dark ? "#FF7480" : "#C81E34") : warm);
        var l = new List<KeyValuePair<string, Action>>(); Action<string, Action> add = (n, d) => l.Add(new KeyValuePair<string, Action>(n, d)); if (Act.MayEnd(a)) add("End\u2026", () => AskEnd(a)); if (a.Path != "") add("Show its file", () => { if (!File.Exists(a.Path)) Toast("The file isn\u2019t there any more.", null, null); else Start("explorer.exe", "/select,\"" + a.Path + "\""); }); if (a.Stopped) add("Let it start again", () => Rule("allow", a)); else if (Act.MayBlock(a)) add("Block starting\u2026", () => AskRule("block", a)); if (a.Offline) add("Let it online again", () => Rule("join", a)); else if (Act.MayBlock(a)) add("Cut its internet\u2026", () => AskRule("cut", a)); if (a.Path != "") add("Scan with Defender", () => Scan(a)); if (a.Trusted) add("Don\u2019t trust it", () => Trust(a, false)); else if (a.Path != "" && a.Score >= 20) add("I trust it", () => Trust(a, true)); if (a.Path != "" && (!ok || a.Group >= 4)) add("Look it up", () => LookUp(a)); low = H - 22 - (l.Count + 1) / 2 * 41 - 12;
        if (a.Whys.Count > 0 && !(a.Trusted && a.Score < 45)) { var p = new StackPanel(); p.Children.Add(UI.Text(a.Trusted ? "You trust it. Otherwise:" : a.Group >= 4 ? "Why it stands out" : "Worth knowing", 12.5, FontWeights.SemiBold, a.Group >= 4 ? warm : ink)); foreach (var w in a.Whys.OrderByDescending(w => w.Weight).Take(5)) { var t = Say("\u2022  " + w.Text, 12, FontWeights.Normal, ink, SideW - 74, TextAlignment.Left); t.Margin = new Thickness(0, 4, 0, 0); p.Children.Add(t); } var tone = Bubble.Tone(g)[1]; var b = new Border { Width = SideW - 48, CornerRadius = new CornerRadius(14), Background = UI.Brush(a.Group >= 4 ? Color.FromArgb(0x30, tone.R, tone.G, tone.B) : dark ? Color.FromArgb(0x12, 255, 255, 255) : Color.FromArgb(0x0A, 0, 0, 0)), Padding = new Thickness(13, 9, 13, 11), Child = p }; b.Measure(new Size(SideW - 48, 400)); UI.Put(infoView, b, 24, y); y += b.DesiredSize.Height + 12; }
        y = Fact(y, "Group", Tower.Groups[a.Group] + (a.Owner != "" ? ": " + a.Owner : "")); if (a.Procs.Count > 0) { y = Fact(y, "Processor", a.Load.ToString("0.0", CultureInfo.InvariantCulture) + " %"); y = Fact(y, "Memory", Size(a.Mem)); y = Fact(y, "Processes", a.Procs.Count.ToString()); if (a.Start > 0) y = Fact(y, "Running since", When(a.Start)); } if (a.First > 0) y = Fact(y, "First seen here", When(a.First)); if (a.Using != "") y = Fact(y, "Uses now", a.Using, warm);
        var far = a.Procs.SelectMany(p => p.Links).Where(k => !k.Listens && Look.Outside(k.To)).GroupBy(k => k.To).OrderByDescending(k => k.Count()).ToList(); y = Fact(y, "Internet", a.Offline ? "cut" : far.Count == 0 ? "not connected" : far.Count == 1 ? "1 address" : far.Count + " addresses", a.Offline ? warm : (Color?)null); foreach (var k in far.Take(a.Whys.Count > 2 ? 1 : 3)) y = Fact(y, "", k.Key + " : " + k.First().Port, soft); if (a.Stopped) y = Fact(y, "Starting", "blocked", warm);
        if (a.Path != "" && y < low - 20) { var p = Say(Short(a.Path), 11.5, FontWeights.Normal, soft, SideW - 48, TextAlignment.Left); p.ToolTip = a.Path; p.IsHitTestVisible = true; p.Background = Brushes.Transparent; p.MaxHeight = 48; UI.Put(infoView, p, 24, y + 4); } Buttons(l, "|End\u2026|Block starting\u2026|Cut its internet\u2026|");
    }
    void Info(Thing g) {
        low = H - 100; var e = g.Event; var k = Kind(e.Kind); double y = Head_(g, e.Name, char.ToUpperInvariant(k[2][0]) + k[2].Substring(1), e.Kind == "warn" ? warm : soft); y = Fact(y, "When", When(e.At)); if (e.Kind == "microphone" || e.Kind == "camera" || e.Kind == "location") { if (e.More != "") y = Fact(y, "For", e.More); } else if (e.Kind == "warn") { var m = Regex.Match(e.More, @"^\d+ (.*)$"); var t = Say(m.Success ? m.Groups[1].Value + "." : e.More, 12.5, FontWeights.Normal, ink, SideW - 48, TextAlignment.Left); t.Measure(new Size(SideW - 48, 300)); UI.Put(infoView, t, 24, y + 4); y += t.DesiredSize.Height + 12; } else if (e.Kind == "net") { foreach (var ip in e.More.Split(',').Select(x => x.Trim()).Where(x => x != "")) y = Fact(y, "", ip, soft); } else if (e.More != "") y = Fact(y, e.Kind == "auto" ? "Starts" : "From", e.More);
        if (e.Path.Contains("\\")) { var p = Say(Short(e.Path), 11.5, FontWeights.Normal, soft, SideW - 48, TextAlignment.Left); p.ToolTip = e.Path; p.IsHitTestVisible = true; p.Background = Brushes.Transparent; p.MaxHeight = 48; UI.Put(infoView, p, 24, y + 4); }
        var l = new List<KeyValuePair<string, Action>>(); var run = apps == null || e.Path == "" ? null : apps.FirstOrDefault(a => a.Path.Equals(e.Path, StringComparison.OrdinalIgnoreCase) || a.Procs.Any(p => p.Path.Equals(e.Path, StringComparison.OrdinalIgnoreCase))); if (run != null) l.Add(new KeyValuePair<string, Action>("Show the program", () => { Timed(false); Pick(run); })); if (e.Path.Contains("\\") && File.Exists(e.Path)) l.Add(new KeyValuePair<string, Action>("Show its file", () => Start("explorer.exe", "/select,\"" + e.Path + "\""))); Buttons(l, "");
    }

    // ---- doing something, with your yes
    void AskEnd(App a) { string own = a.Group == 0 ? "This belongs to Windows. Windows usually starts it again, but something may stop working until then. " : ""; Sheet("End \u201C" + a.Name + "\u201D?", own + (a.Procs.Count == 1 ? "It closes at once. " : "All " + a.Procs.Count + " of its processes close at once. ") + "What isn\u2019t saved in it is lost.", "End it", () => End(a)); }
    void End(App a) {
        ThreadPool.QueueUserWorkItem(x => { var left = Act.End(a); Dispatcher.BeginInvoke(new Action(() => { hurry = true; if (left.Count == 0) { Did("end", a); Toast(a.Name + " has ended.", null, null); } else Toast("It belongs to an administrator.", "End it as administrator", () => ThreadPool.QueueUserWorkItem(z => { bool ok = Act.EndAsAdmin(left); Dispatcher.BeginInvoke(new Action(() => { hurry = true; if (ok) Did("end", a); Toast(ok ? a.Name + " has ended." : "It wasn\u2019t ended.", null, null); })); })); })); });
    }
    void AskRule(string what, App a) { if (what == "block") Sheet("Never let \u201C" + a.Name + "\u201D start?", "Windows won\u2019t start this file again, until you allow it here. What runs now keeps running, end it as well if you like. Windows asks for an administrator.", "Block it", () => Rule(what, a)); else Sheet("Cut \u201C" + a.Name + "\u201D from the internet?", "A rule in Windows\u2019 firewall stops everything this file sends, until you allow it here. The program goes on without it. Windows asks for an administrator.", "Cut it", () => Rule(what, a)); }
    void Rule(string what, App a) {
        ThreadPool.QueueUserWorkItem(x => { bool ok = what == "block" ? Act.Block(a.Path) : what == "allow" ? Act.Allow(a.Path) : what == "cut" ? Act.Cut(a.Path) : Act.Join(a.Path); if (ok && !Program.Testing) Act.Refresh(); if (ok) try { File.AppendAllLines(Path.Combine(data, "rules.txt"), new[] { a.Path + "\t" + a.Name }); } catch { } Dispatcher.BeginInvoke(new Action(() => { hurry = true; if (ok) { Did(what, a); if (!Program.Testing) { a.Stopped = Act.Blocked(a.Path); a.Offline = Act.IsCut(a.Path); } if (shown != null && shown.Key == a.Key) Info(a); } Toast(ok ? what == "block" ? a.Name + " can\u2019t start any more." : what == "allow" ? a.Name + " may start again." : what == "cut" ? a.Name + " is cut from the internet." : a.Name + " may go online again." : "Nothing was changed.", null, null); })); });
    }
    void Did(string kind, App a) { Diary.Write(data, kind, a.Path, a.Name, ""); Out.Say("acted|" + kind + "|" + Out.E64(a.Name)); }
    void Trust(App a, bool yes) { string f = Path.Combine(data, "trust.txt"), m = Tower.TrustMark(a); try { var l = File.Exists(f) ? File.ReadAllLines(f).Where(x => !x.Equals(m, StringComparison.OrdinalIgnoreCase)).ToList() : new List<string>(); if (yes) l.Add(m); File.WriteAllLines(f, l); } catch { } Toast(yes ? "It counts as fine now, as long as the file stays the same." : "It is judged again.", null, null); laidAt = -99; hurry = true; }
    void Scan(App a) { Toast("Windows Defender is looking at it\u2026", null, null); string p = a.Path, n = a.Name; ThreadPool.QueueUserWorkItem(x => { int r = Act.Scan(p); Dispatcher.BeginInvoke(new Action(() => Toast(r == 0 ? "Windows Defender found nothing in " + n + "." : r == 2 ? "Windows Defender found something in " + n + "!" : "Windows Defender couldn\u2019t check it.", r == 2 ? "Open Windows Security" : null, () => Start("windowsdefender://threat", "")))); }); }
    void LookUp(App a) { Sheet("Look this file up on VirusTotal?", "Your browser opens virustotal.com with the fingerprint of the file, a long number. The file itself stays here. Many virus scanners may already know it.", "Look it up", () => ThreadPool.QueueUserWorkItem(x => { string h = Act.Hash(a.Path); if (h != "") Dispatcher.BeginInvoke(new Action(() => Start("https://www.virustotal.com/gui/file/" + h, ""))); })); }

    bool Tick(double dt, double t) {
        foreach (var b in bubbles) b.Step(dt); foreach (var b in bubbles.Where(b => b.Gone && b.Op.X < 0.02).ToList()) { bubbles.Remove(b); b.Remove(field, lines); }
        tagOn.Step(dt); tag.Opacity = Math.Max(0, Math.Min(1, tagOn.X)); if (tagged != null) { double tw = tag.DesiredSize.Width, ty = tagged.Y.X - tagged.R.X - 38; Canvas.SetLeft(tag, Math.Max(8, Math.Min(PanelW - tw - 8, tagged.X.X - tw / 2))); Canvas.SetTop(tag, ty < 6 ? tagged.Y.X + tagged.R.X + 10 : ty); }
        if (toastTill >= 0 && t > toastTill) { toastOn.To = 0; toastTill = -1; } foreach (var q in new[] { info, sheetOn, toastOn, lookOn, veilOn, laneOn, plateOn, roll }) q.Step(dt); rollBy.Y = -roll.X; if (awaySince >= 0 && t - awaySince > 0.22) Shut(); plate.Opacity = Math.Max(0, Math.Min(1, plateOn.X)); amounts.Opacity = 1 - plate.Opacity; if (plateOn.X < 0.01 && plateOn.To == 0) plate.Visibility = Visibility.Collapsed; laneView.Opacity = Math.Max(0, Math.Min(1, laneOn.X)); veil.Opacity = Math.Max(0, Math.Min(1, veilOn.X)); if (veilOn.X < 0.01 && veil.Visibility == Visibility.Visible) { veil.Visibility = Visibility.Collapsed; veil.Source = null; }
        double lk = lookOn.X, rest = Math.Max(0, 1 - lk * 1.8); lookView.Opacity = Math.Max(0, lk * 1.8 - 0.8); Canvas.SetLeft(lookView, 26 * (1 - lk)); lookView.IsHitTestVisible = looking; listView.Opacity = Math.Max(0, 1 - info.X * 1.8) * rest; infoView.Opacity = Math.Max(0, info.X * 1.8 - 0.8) * rest; Canvas.SetLeft(listView, -26 * info.X); Canvas.SetLeft(infoView, 26 * (1 - info.X)); listView.IsHitTestVisible = info.To == 0 && !looking; infoView.IsHitTestVisible = info.To == 1 && !looking; foreach (var v in new[] { lookView, listView, infoView }) v.Visibility = v.Opacity > 0.005 ? Visibility.Visible : Visibility.Collapsed;
        sheet.Opacity = Math.Max(0, Math.Min(1, sheetOn.X)); if (sheetOn.X < 0.01 && sheetOn.To == 0) sheet.Visibility = Visibility.Collapsed; if (card_ != null) { var z = (ScaleTransform)card_.RenderTransform; z.ScaleX = z.ScaleY = 0.96 + 0.04 * sheetOn.X; } toast.Opacity = Math.Max(0, Math.Min(1, toastOn.X)); Canvas.SetTop(toast, FieldY + FieldH - 60 + 12 * (1 - toastOn.X)); if (toastOn.X < 0.01 && toastOn.To == 0) toast.Visibility = Visibility.Collapsed;
        return bubbles.Any(b => !b.Calm) || new[] { info, sheetOn, toastOn, lookOn, veilOn, laneOn, plateOn, roll, tagOn }.Any(q => !q.Calm) || awaySince >= 0 || toastTill >= 0;
    }
    public void Test(string[] f) {
        if (f[0] == "press") Press(Out.D64(f[1])); else if (f[0] == "pick") { string n = Out.D64(f[1]); var a = apps.FirstOrDefault(q => q.Name == n) ?? Filtered().FirstOrDefault(q => q.Name == n); if (a == null) Out.Say("no app|" + f[1]); else Pick(a); } else if (f[0] == "find") box.Text = Out.D64(f[1]); else if (f[0] == "looking") Looking(f[1] == "1"); else if (f[0] == "away") Near(new Point(-50, -50)); else if (f[0] == "beats") { Out.Say("state|" + string.Join(",", beats.Select(b => b.ToString("0.0", CultureInfo.InvariantCulture)))); beats.Clear(); }
        else if (f[0] == "bubble") { var b = bubbles.FirstOrDefault(q => !q.Gone && q.G.Title == Out.D64(f[1])); if (b == null) Out.Say("no bubble|" + f[1]); else Press(b, 1); } else if (f[0] == "spread") { var h = lane == null ? null : lane.Heaps.Where(q => q.Of.Count > 1).OrderByDescending(q => q.Of.Count).FirstOrDefault(); if (h != null) Spread(bubbles.First(q => q.G == h.S.G && !q.Gone)); }
        else if (f[0] == "state") Out.Say("state|" + head.Text + "|" + string.Join(";", bubbles.Where(b => !b.Gone && b.G.Special != "dot").Select(b => b.G.Title)) + "|chosen=" + (shown == null ? shownEvent == null ? "" : shownEvent.Title : shown.Name) + "|sheet=" + sheetOn.To + "|rows=" + rows.Count + "|moving=" + moving + "|overlap=" + Plan.Overlap(bubbles.Where(b => !b.Gone && !b.Dot).Select(b => new Spot { P = new Point(b.X.To, b.Y.To), R = b.Full }).ToList()).ToString("0.0", CultureInfo.InvariantCulture));
        else if (f[0] == "cross") { var o = new List<string>(); foreach (var b in bubbles.Where(b => !b.Gone && b.From != null)) foreach (var q in bubbles) if (q != b && q != b.From && !q.Gone && !q.Dot && q.G.Special != "dot") { var p = new Point(b.From.X.X, b.From.Y.X); var v = new Point(b.X.X, b.Y.X) - p; var u = new Point(q.X.X, q.Y.X) - p; double k = Math.Max(0, Math.Min(1, (u * v) / v.LengthSquared)); if ((u - v * k).Length < q.Full) o.Add(b.G.Title + " over " + q.G.Title); } Out.Say("state|" + o.Count + "|" + string.Join(";", o)); } else if (f[0] == "lane") Out.Say("state|" + (lane == null ? "" : string.Join("|", lane.Heaps.Select(h => h.Of.Count + "@" + h.X.ToString("0") + ":" + string.Join(";", h.Of.Select(e => e.Event.Kind + "=" + e.Title)))))); else if (f[0] == "shown") Out.Say("state|" + string.Join(" / ", infoView.Children.OfType<FrameworkElement>().SelectMany(x => x is Border ? ((Border)x).Child is StackPanel ? ((StackPanel)((Border)x).Child).Children.OfType<TextBlock>() : new[] { ((Border)x).Child as TextBlock } : new[] { x as TextBlock }).Where(x => x != null).Select(x => x.Text)));
        else if (f[0] == "shot") { double z = 1.25; root.UpdateLayout(); var b = new RenderTargetBitmap((int)(W * z), (int)(H * z), 96 * z, 96 * z, PixelFormats.Pbgra32); b.Render(root); var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(b)); using (var s = File.Create(Out.D64(f[1]))) e.Save(s); Out.Say("shot|" + f[1]); }
    }
}

// Ending and blocking. Only what you clicked, only after your yes, and never a part Windows needs. What needs an administrator
// is done by Windows' own tools (taskkill, reg, netsh), so it is Windows that asks you, and nothing of ours runs with those rights.
static class Act {
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint c);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    const string Ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
    static string Sys { get { return Know.Win + "\\system32\\"; } }

    /// May it be ended, may it be blocked? Not what Windows needs to live, not Fenn, not this.
    public static bool MayEnd(App a) { if (a.Procs.Count == 0) return false; return !a.Procs.Any(p => Know.Never.Contains(p.Name.ToLowerInvariant()) && (p.Path == "" || p.Path.StartsWith(Know.Win, StringComparison.OrdinalIgnoreCase) || a.Sign.Microsoft)) && !a.Procs.Any(p => p.Pid == 4 || p.Pid == Process.GetCurrentProcess().Id); }
    public static bool MayBlock(App a) { return a.Path.Length > 3 && a.Path[1] == ':' && a.Path.IndexOfAny(new[] { '"', '%', '^', '!', '\n', '\r' }) < 0 && !(a.Path.StartsWith(Know.Win + "\\", StringComparison.OrdinalIgnoreCase) && a.Sign.Microsoft) && a.Path.IndexOf("\\windows defender\\", StringComparison.OrdinalIgnoreCase) < 0 && !Regex.IsMatch(a.Name, "^(Fenn|Watchtower)$") && a.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase); }
    /// The ones that couldn't be ended because they belong to an administrator.
    public static List<int> End(App a) { var left = new List<int>(); foreach (var p in a.Procs.OrderBy(p => p.Start)) { if (Program.Testing && Environment.GetEnvironmentVariable("FENN_TOWER_MAY") != p.Pid.ToString()) { Out.Say("would|end|" + p.Pid + "|" + p.Name); continue; } var now = Look.Now().FirstOrDefault(q => q.Pid == p.Pid && q.Start == p.Start); if (now == null) continue; IntPtr h = OpenProcess(1, false, p.Pid); if (h == IntPtr.Zero) { left.Add(p.Pid); continue; } if (!TerminateProcess(h, 1)) left.Add(p.Pid); CloseHandle(h); } return left; }
    /// Runs one of Windows' own tools as administrator. Windows asks; false when you said no.
    static bool Admin(string tool, string args) {
        if (Program.Testing) { Out.Say("would|" + tool + "|" + args); return true; }
        try { using (var p = Process.Start(new ProcessStartInfo(Sys + tool, args) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden })) { p.WaitForExit(20000); return p.HasExited && p.ExitCode == 0; } } catch { return false; }
    }
    public static bool EndAsAdmin(List<int> pids) { return Admin("taskkill.exe", "/F " + string.Join(" ", pids.Select(p => "/PID " + p))); }
    static string Id(string path) { return "Watchtower-" + BitConverter.ToString(MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(path.ToLowerInvariant()))).Replace("-", "").Substring(0, 10); }
    /// Windows looks at this list before it starts a program. For exactly this file it then starts systray.exe instead, which does nothing and ends.
    public static bool Block(string path) { string k = "\"HKLM\\" + Ifeo + Path.GetFileName(path) + "\"", s = "\"HKLM\\" + Ifeo + Path.GetFileName(path) + "\\" + Id(path) + "\""; return Admin("cmd.exe", "/d /c \"reg add " + k + " /v UseFilter /t REG_DWORD /d 1 /f && reg add " + s + " /v FilterFullPath /t REG_SZ /d \"" + path + "\" /f && reg add " + s + " /v Debugger /t REG_SZ /d \"" + Sys + "systray.exe\" /f\""); }
    public static bool Allow(string path) { string k = Ifeo + Path.GetFileName(path); bool alone = true; try { using (var r = Registry.LocalMachine.OpenSubKey(k)) alone = r == null || r.GetSubKeyNames().All(n => n == Id(path)); } catch { alone = false; } return Admin("cmd.exe", "/d /c \"reg delete \"HKLM\\" + k + "\\" + Id(path) + "\" /f" + (alone ? " && reg delete \"HKLM\\" + k + "\" /v UseFilter /f" : "") + "\""); }
    public static bool Blocked(string path) { if (path == "") return false; try { using (var r = Registry.LocalMachine.OpenSubKey(Ifeo + Path.GetFileName(path) + "\\" + Id(path))) return r != null && string.Equals(Convert.ToString(r.GetValue("FilterFullPath")), path, StringComparison.OrdinalIgnoreCase); } catch { return false; } }
    /// A rule in Windows' firewall: nothing from this file gets out.
    public static bool Cut(string path) { return Admin("netsh.exe", "advfirewall firewall add rule name=\"" + Id(path) + "\" dir=out action=block program=\"" + path + "\" enable=yes profile=any"); }
    public static bool Join(string path) { return Admin("netsh.exe", "advfirewall firewall delete rule name=\"" + Id(path) + "\""); }
    static HashSet<string> cuts = new HashSet<string>(); public static bool IsCut(string path) { return path != "" && cuts.Contains(Id(path)); }
    /// The firewall is asked now and then; there are hundreds of rules.
    public static void Refresh() { try { dynamic fw = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")); var h = new HashSet<string>(); foreach (dynamic r in fw.Rules) { string n = r.Name; if (n != null && n.StartsWith("Watchtower-") && r.Enabled) h.Add(n); } cuts = h; } catch { } }
    /// Windows Defender looks at one file. 0 nothing found, 2 something found, others: it couldn't.
    public static int Scan(string path) { string exe = Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? "", "Windows Defender\\MpCmdRun.exe"); if (!File.Exists(exe)) return -1; try { using (var p = Process.Start(new ProcessStartInfo(exe, "-Scan -ScanType 3 -File \"" + path + "\" -DisableRemediation") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) { p.StandardOutput.ReadToEnd(); p.WaitForExit(); return p.ExitCode; } } catch { return -1; } }
    public static string Hash(string path) { try { using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) using (var s = SHA256.Create()) return BitConverter.ToString(s.ComputeHash(f)).Replace("-", "").ToLowerInvariant(); } catch { return ""; } }
}

// A word from the island: a small black pill grows out of it, says what was noticed, and goes back. A click opens the window there.
sealed class Nudge : Window {
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern int SetWindowLong(IntPtr h, int i, int v);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int w, int hh, uint f);
    const double Full = 372, Tall = 66; readonly Canvas root = new Canvas(), words = new Canvas(); readonly Border pill = new Border { Background = Brushes.Black, Cursor = Cursors.Hand }; readonly System.Windows.Shapes.Path notch = new System.Windows.Shapes.Path { Fill = Brushes.Black, Cursor = Cursors.Hand };
    readonly Spring w = new Spring(140, 0.46, 0.68) { Scale = 60 }, h = new Spring(34, 0.42, 0.72) { Scale = 60 }, ink = new Spring(0, 0.30, 1), op = new Spring(1, 0.12, 1); readonly Stopwatch clock = Stopwatch.StartNew(); double last, till = 7.5; bool leaving; readonly bool hangs; readonly string side; IntPtr me; double raised;
    /// nudge|side|monitor|margin|notch|b64 words|b64 more|look|tone|glyph
    public Nudge(string[] f) {
        side = f[1]; double margin; double.TryParse(f[3], NumberStyles.Float, CultureInfo.InvariantCulture, out margin); hangs = f[4] == "1"; if (hangs) margin = 0;
        WindowStyle = WindowStyle.None; AllowsTransparency = true; Background = Brushes.Transparent; Topmost = true; ShowInTaskbar = false; ShowActivated = false; ResizeMode = ResizeMode.NoResize; Width = Full + 80; Height = Tall + 60; Title = "Watchtower says";
        var all = System.Windows.Forms.Screen.AllScreens; var s = f[2] == "cursor" ? System.Windows.Forms.Screen.FromPoint(System.Windows.Forms.Cursor.Position) : f[2] == "secondary" ? all.FirstOrDefault(x => !x.Primary) ?? System.Windows.Forms.Screen.PrimaryScreen : System.Windows.Forms.Screen.PrimaryScreen;
        double k = System.Windows.Forms.Screen.PrimaryScreen.Bounds.Width / SystemParameters.PrimaryScreenWidth; var a = s.WorkingArea; Top = a.Top / k + margin; Left = side == "left" ? a.Left / k + margin - 40 : side == "right" ? a.Right / k - margin - Full - 40 : (a.Left + a.Width / 2.0) / k - Full / 2 - 40; if (Program.Testing) Left = -6000;
        Content = root; pill.Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 24, ShadowDepth = 5, Direction = 270, Opacity = 0.4 }; root.Children.Add(hangs ? (UIElement)notch : pill); root.Children.Add(words); words.IsHitTestVisible = false;
        bool bad = f.Length > 8 && f[8] == "warn"; if (bad) till = 14; var ball = new Ellipse { Width = 38, Height = 38, Fill = new RadialGradientBrush(bad ? UI.Hex("#FF8A7A") : Theme.Mix(Theme.Deep, Theme.Light, 0.55), bad ? UI.Hex("#DD2F45") : Theme.Deep) { GradientOrigin = new Point(0.36, 0.24), RadiusX = 0.7, RadiusY = 0.7 } }; UI.Put(words, ball, 15, 14); var g = UI.Text(f.Length > 9 && f[9] != "" ? ((char)Convert.ToInt32(f[9], 16)).ToString() : "\uEA18", 17, FontWeights.Normal, Colors.White); g.FontFamily = UI.Glyphs; UI.Put(words, g, 25.5, 24.5);
        var t = UI.Text(Out.D64(f[5]), 14.5, FontWeights.SemiBold, Colors.White); t.Width = Full - 80; t.TextTrimming = TextTrimming.CharacterEllipsis; UI.Put(words, t, 65, 13); var m = UI.Text(Out.D64(f[6]), 13, FontWeights.Normal, UI.Dim); m.Width = Full - 80; m.TextTrimming = TextTrimming.CharacterEllipsis; UI.Put(words, m, 65, 34);
        SourceInitialized += (o, e) => { me = new WindowInteropHelper(this).Handle; SetWindowLong(me, -20, GetWindowLong(me, -20) | 0x08000000 | 0x80); };
        MouseLeftButtonUp += (o, e) => { Out.Say("clicked"); Leave(); }; w.To = Full; h.To = Tall; CompositionTarget.Rendering += (o, e) => { double t1 = clock.Elapsed.TotalSeconds, dt = Math.Min(0.034, t1 - last); last = t1; Tick(dt, t1); };
    }
    void Leave() { if (leaving) return; leaving = true; w.Set(0.34, 1); h.Set(0.34, 1); ink.Set(0.12, 1); w.To = 140; h.To = 34; ink.To = 0; }
    void Tick(double dt, double t) {
        if (t > 0.13 && !leaving) ink.To = 1; if (t > till && !IsMouseOver) Leave(); foreach (var q in new[] { w, h, ink, op }) q.Step(dt); if (leaving && Math.Abs(w.X - 140) < 1.5) op.To = 0; if (leaving && op.X < 0.03) { Out.Say("closed"); Application.Current.Shutdown(); return; }
        if (t - raised > 0.1) { raised = t; SetWindowPos(me, new IntPtr(-1), 0, 0, 0, 0, 0x0013); }       // Fenn puts itself in front once a second
        double x = 40 + (side == "left" ? 0 : side == "right" ? Full - w.X : (Full - w.X) / 2), r = Math.Min(h.X / 2, 24); root.Opacity = Math.Max(0, Math.Min(1, op.X));
        if (hangs) { double e = 11, b = h.X, l = x, q = x + w.X, c = Math.Min((b - e) / 2 + 4, 24); var g = new StreamGeometry(); using (var p = g.Open()) { p.BeginFigure(new Point(l - e, 0), true, true); p.ArcTo(new Point(l, e), new Size(e, e), 0, false, SweepDirection.Clockwise, true, true); p.LineTo(new Point(l, b - c), true, true); p.ArcTo(new Point(l + c, b), new Size(c, c), 0, false, SweepDirection.Counterclockwise, true, true); p.LineTo(new Point(q - c, b), true, true); p.ArcTo(new Point(q, b - c), new Size(c, c), 0, false, SweepDirection.Counterclockwise, true, true); p.LineTo(new Point(q, e), true, true); p.ArcTo(new Point(q + e, 0), new Size(e, e), 0, false, SweepDirection.Clockwise, true, true); } notch.Data = g; }
        else { pill.Width = Math.Max(1, w.X); pill.Height = Math.Max(1, h.X); pill.CornerRadius = new CornerRadius(r); Canvas.SetLeft(pill, x); }
        words.Opacity = Math.Max(0, Math.Min(1, ink.X)); Canvas.SetLeft(words, side == "right" ? 40 : side == "left" ? 40 : 40); 
    }
    public void Shot(string file) { root.Background = Brushes.SteelBlue; root.Width = Width; root.Height = Height; root.UpdateLayout(); var b = new RenderTargetBitmap((int)(Width * 2), (int)(Height * 2), 192, 192, PixelFormats.Pbgra32); b.Render(root); var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(b)); using (var s = File.Create(file)) e.Save(s); root.Background = null; Out.Say("shot|"); }
}

static class Program {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)] static extern void SetCurrentProcessExplicitAppUserModelID(string id);
    static void Listen(Application app, Action<string> got) { new Thread(() => { var r = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)); string l; while ((l = r.ReadLine()) != null) { string x = l.Trim(); if (x != "") app.Dispatcher.BeginInvoke(new Action(() => got(x))); } }) { IsBackground = true }.Start(); }
    public static bool Testing { get { return testing; } } static readonly bool testing = Environment.GetEnvironmentVariable("FENN_TOWER_TEST") != null;
    static object Line(App a) { return new Dictionary<string, object> { { "name", a.Name }, { "path", a.Path }, { "by", a.By }, { "group", a.Group }, { "owner", a.Owner }, { "sign", a.Sign.State }, { "n", a.Procs.Count }, { "mem", a.Mem }, { "load", Math.Round(a.Load, 1) }, { "online", a.Online }, { "using", a.Using }, { "score", a.Score }, { "why", a.Whys.Select(w => w.Weight + " " + w.Text).ToArray() } }; }
    [STAThread] static int Main(string[] a) {
        if (a.Length > 1 && a[0] == "list") { Signs.Open(a[1]); Tower.Read(a[1]); Tower.Now(a[1], true); Thread.Sleep(500); var w = Stopwatch.StartNew(); var l = Tower.Now(a[1], true); long ms = w.ElapsedMilliseconds; Out.Say(new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = 32 << 20 }.Serialize(new Dictionary<string, object> { { "ms", ms }, { "load", Tower.Load }, { "mem", Tower.Mem }, { "apps", l.OrderBy(x => x.Group).ThenByDescending(x => x.Mem).Select(Line).ToArray() } })); return 0; }
        if (a.Length > 1 && a[0] == "watch") { bool first; using (new Mutex(true, "FennWatchtower" + BitConverter.ToString(MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(a[1].ToLowerInvariant()))).Replace("-", "").Substring(0, 12), out first)) { if (!first) return 3; new Thread(() => { try { while (Console.In.ReadLine() != null) { } } catch { } Environment.Exit(0); }) { IsBackground = true }.Start(); new Watch(a[1]).Run(); } return 0; }
        if (a.Length > 2 && a[0] == "window") {
            try { SetCurrentProcessExplicitAppUserModelID("Lujlap.Watchtower"); } catch { }
            SetProcessDPIAware(); var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown }; app.DispatcherUnhandledException += (x, e) => { Out.Say("error|" + e.Exception.ToString().Replace('\n', ' ').Replace('\r', ' ')); e.Handled = true; };
            Theme.Set(a.Length > 3 ? a[3] : "", a[2] == "1"); var m = new Map(a[1]); m.Show(); m.Forward(); Listen(app, l => { if (l == "front") m.Forward(); else if (l.StartsWith("show|")) m.Reveal(Out.D64(l.Substring(5))); else if (l.StartsWith("fenn|") && l.Split('|').Length > 3) m.FromFenn(l.Split('|')); else if (Testing) m.Test(l.Split('|')); }); app.Run(); return 0;
        }
        if (Testing && a.Length > 0 && a[0] == "judge") {      // invented programs, only for the tests: name, path, state, by, company, command line, parent, address:port, seconds since first seen, helper
            var r = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)); string l; while ((l = r.ReadLine()) != null) { var f = l.Split('\t'); if (f.Length < 10) continue; var s = new Sign { State = f[2], By = f[3], Microsoft = f[3].StartsWith("Microsoft"), Company = f[4], About = f[4] }; var p = new Proc { Pid = 9, Name = f[0], Path = f[1], Line = f[5], Session = 1 }; if (f[7] != "") p.Links.Add(new Link { To = f[7].Split(':')[0], Port = int.Parse(f[7].Split(':')[1]) }); bool ok = s.State == "good"; var x = new App { Name = f[0], Path = f[1], Sign = s, Group = f[9] == "1" ? 2 : ok ? s.Microsoft ? 0 : 1 : 3, Helper = f[9] == "1", First = f[8] == "" ? 0 : Out.Now - int.Parse(f[8]) }; x.Procs.Add(p); Warn.File(x); Warn.Doing(x, p, f[6] == "" ? null : new Proc { Name = f[6], Path = "" }, null); Warn.Judge(x); Out.Say(x.Group + "|" + x.Score + "|" + string.Join("; ", x.Whys.Select(y => y.Text))); } return 0;
        }
        if (a.Length > 6 && a[0] == "nudge") {
            SetProcessDPIAware(); Theme.Set(a.Length > 7 ? a[7] : "", true); var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown }; var n = new Nudge(a); n.Show(); Listen(app, l => { var f = l.Split('|'); if (Testing && f[0] == "shot") n.Shot(Out.D64(f[1])); }); app.Run(); return 0;
        }
        return 1;
    }
}
}

