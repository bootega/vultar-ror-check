function Get-PreloadedType {
    param([string[]]$Names)
    $found = @()
    foreach ($name in $Names) {
        $known = $null -ne ($name -as [type])
        if (-not $known) { foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) { if ($assembly.GetType($name, $false)) { $known = $true; break } } }
        if ($known) { $found += $name }
    }
    return $found
}

function Test-CleanStart {
    param([string[]]$Arguments,[string]$ScriptPath)
    $noProfile = $false
    for ($i = 1; $i -lt $Arguments.Count; $i++) {
        $word = $Arguments[$i]
        if ($word -match '^(?i)[-/]nop(r|ro|rof|rofi|rofil|rofile)?$') { $noProfile = $true }
        elseif ($word -match '^(?i)[-/](c|co\w*|e|ec|en\w*)$') { return $false }
        elseif ($word -match '^(?i)[-/]f(i|il|ile)?$') {
            if (-not $ScriptPath -or $i + 1 -ge $Arguments.Count) { return $false }
            try { return ($noProfile -and [IO.Path]::GetFullPath($Arguments[$i + 1]) -ieq $ScriptPath) } catch { return $false }
        }
    }
    return $false
}

function Get-EnvironmentChange {
    param([System.Collections.IDictionary]$Expected,[System.Collections.IDictionary]$Actual)
    foreach ($name in @($Expected.Keys)) {
        $real = [string]$Expected[$name]; $given = [string]$Actual[$name]
        if ($real -and $real.TrimEnd('\') -ine $given.TrimEnd('\')) { "$name|$real|$given" }
    }
}

function Initialize-TrustedEnvironment {
    if ([string][Environment]::OSVersion.Platform -ne 'Win32NT') { return }
    $folders = @{ SystemRoot = 'Windows'; windir = 'Windows'; ProgramFiles = 'ProgramFiles'; ProgramData = 'CommonApplicationData'
        LOCALAPPDATA = 'LocalApplicationData'; APPDATA = 'ApplicationData'; USERPROFILE = 'UserProfile' }
    if ([Environment]::Is64BitOperatingSystem) { $folders['ProgramFiles(x86)'] = 'ProgramFilesX86' }
    $real = @{ COMPUTERNAME = [Environment]::MachineName; USERNAME = [Environment]::UserName }
    foreach ($name in $folders.Keys) { $real[$name] = [string][Environment]::GetFolderPath($folders[$name]) }
    if ($real['SystemRoot'] -match '^[A-Za-z]:') { $real['SystemDrive'] = $real['SystemRoot'].Substring(0, 2) }
    $given = @{}
    foreach ($name in $real.Keys) { $given[$name] = [string][Environment]::GetEnvironmentVariable($name) }
    $script:EnvironmentChanges = @(Get-EnvironmentChange -Expected $real -Actual $given)
    foreach ($change in $script:EnvironmentChanges) { $parts = $change.Split('|'); [Environment]::SetEnvironmentVariable($parts[0], $parts[1]) }
    $script:OriginalModulePath = $env:PSModulePath
    $env:PSModulePath = $PSHOME + '\Modules;' + $real['ProgramFiles'] + '\WindowsPowerShell\Modules'
}

$script:EnvironmentChanges = @()
$script:OriginalModulePath = $env:PSModulePath
$script:PreloadedTypes = @(Get-PreloadedType -Names @('RoR.FastEntropy','RoR.RoRConsoleApi','RoRNalCheck','RoR.IntegrityScan','RoR.NativeExportAudit','RoR.ExternalScan','RoR.TournamentExternalScan','RoR.DetachedImage','RoR.FamilyScan','RoR.StealthScan','RoR.Pulse'))
if ($script:PreloadedTypes.Count -gt 0) {
    [Console]::WriteLine('')
    [Console]::WriteLine('  STOPPED: parts of this check were already loaded in this window, so its result could not be trusted.')
    [Console]::WriteLine('  This happens when the check ran here before, or when something else loaded them first.')
    [Console]::WriteLine('  Close this window, open Windows PowerShell with "Run as administrator" and start again with:')
    [Console]::WriteLine('    powershell -NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"')
    [Console]::WriteLine('')
    return
}
$script:CleanStart = Test-CleanStart -Arguments ([Environment]::GetCommandLineArgs()) -ScriptPath $PSCommandPath
Initialize-TrustedEnvironment

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:PreCleanupCommandOverrides = @()
try {
    $names = @('Invoke-WebRequest','Invoke-RestMethod','Invoke-Expression','Test-Path','Get-Item','Get-ChildItem','Get-ItemProperty','Get-ItemPropertyValue','Get-CimInstance','Get-WmiObject','Get-Process','Start-Process','Get-Service','Get-WinEvent','Get-AuthenticodeSignature','Get-Module','New-Item','Remove-Item','Add-Content','Get-Command','Get-Content','Add-Type')
    foreach ($command in @(Microsoft.PowerShell.Core\Get-Command -Name $names -All -ListImported -ErrorAction SilentlyContinue)) {
        if ([string]$command.CommandType -notin @('Alias','Function','Filter','ExternalScript')) { continue }
        $origin='session-defined'
        try { if ($command.Module -and $command.Module.Path) { $origin=[string]$command.Module.Path } elseif ($command.ScriptBlock -and $command.ScriptBlock.File) { $origin=[string]$command.ScriptBlock.File } } catch {}
        $script:PreCleanupCommandOverrides += [pscustomobject]@{Name=[string]$command.Name;CommandType=[string]$command.CommandType;SourcePath=$origin}
    }
} catch {}

Clear-Host

$script:RoRVersion = '1.6.3'
try { $Host.UI.RawUI.WindowTitle = "Vultar & RoR v$($script:RoRVersion) - Recording Check" } catch {}
try {
    if ($Host -and $Host.UI -and $Host.UI.RawUI) {
        $raw = $Host.UI.RawUI
        $buf = $raw.BufferSize
        if ($buf.Height -lt 5000) {
            $raw.BufferSize = New-Object System.Management.Automation.Host.Size($buf.Width, 5000)
        }
    }
} catch {}

$script:DetectedRobloxAccount = $null
$script:LastReportPath = $null
$script:Step1ReportCode = 'not saved'
$script:MonitorEventLog = New-Object System.Collections.Generic.List[string]

try {
    if (-not ('RoR.FastEntropy' -as [type])) {
        Add-Type -Namespace RoR -Name FastEntropy -UsingNamespace System.IO, System.Collections.Generic, System.Diagnostics, System.Text, System.Text.RegularExpressions -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, uint nInBufferSize, IntPtr lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern IntPtr OpenFileById(IntPtr hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);

[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
private static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool CloseHandle(IntPtr hObject);

[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

public static string GetVolumeDevice(string drive) {
    try {
        StringBuilder sb = new StringBuilder(260);
        if (QueryDosDeviceW(drive.TrimEnd('\\'), sb, 260U) > 0U) return sb.ToString();
    } catch {}
    return "";
}

[StructLayout(LayoutKind.Sequential)]
private struct FILE_ID_DESCRIPTOR {
    public uint dwSize;
    public uint Type;
    public ulong FileId;
    public ulong Reserved;
}

public static double Compute(string filePath) {
    if (!System.IO.File.Exists(filePath)) return 0.0;
    try {
        using (var fs = new System.IO.FileStream(filePath, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite)) {
            int toRead = (int)System.Math.Min(fs.Length, 4194304L);
            if (toRead <= 0) return 0.0;
            byte[] buffer = new byte[toRead];
            int read = fs.Read(buffer, 0, toRead);
            if (read <= 0) return 0.0;
            int[] counts = new int[256];
            for (int i = 0; i < read; i++) {
                counts[buffer[i]]++;
            }
            double entropy = 0.0;
            double len = (double)read;
            for (int i = 0; i < 256; i++) {
                if (counts[i] > 0) {
                    double p = counts[i] / len;
                    entropy -= p * System.Math.Log(p, 2);
                }
            }
            return System.Math.Round(entropy, 3);
        }
    } catch {
        return -1.0;
    }
}

private static readonly HashSet<string> SkipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
    "Windows", "Program Files", "Program Files (x86)", "$Recycle.Bin", "System Volume Information",
    "Microsoft", "Packages", "Google", "BraveSoftware", "Mozilla", "Opera Software", "Vivaldi",
    "Discord", "Spotify", "Steam", "EpicGamesLauncher", "UnrealEngine", "NVIDIA", "NVIDIA Corporation",
    "AMD", "Intel", "Package Cache", "node_modules", ".git", ".gemini", ".vscode",
    "Application Data", "Local Settings", "NetHood", "PrintHood", "SendTo", "Start Menu", "Templates",
    "Cookies", "Recent", "OneDrive", "Roblox", "Bloxstrap", "Fishstrap", "CEF", "cache", ".cache", "Code Cache", "CBGames"
};

private const int CfgMaximumBytes = 524288;
private const int CfgMaximumEvents = 1024;
private static readonly Regex CfgFeatureKeyRegex = new Regex(
    "^(?:(?:enable|use|show|draw))?(aimbot|silentaim|ragebot|triggerbot|camlock|boxesp|skeletonesp|traceresp|esp|hitboxes|hitbox|chams|wallhack|norecoil|nospread|spinbot|antiaim|rapidfire|streamproof|streamproofing|recordingmode|obsbypass|capturebypass|screenshotbypass|hidefromcapture|hidefromobs|antiscreenshot|antiscreenshare)(?:(?:enabled|enable|disabled|disable|toggle|active|keybind|key|bind|fov|smoothness|smoothing|smooth|size|scale|expander|expansion|expand|color|colour|distance|range|radius|visible|visibility|teamcheck|wallcheck|team|bone|bones|target|part|parts|type|mode|hold|value|delay|interval|activation|on|off|config|settings|show|draw|offset|multiplier|prediction|strength|thickness|transparency|outline|filled|fill|box|skeleton|tracer|health|name|max|min|head|body))*$",
    RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));
private static readonly Regex CfgBracketKeyRegex = new Regex(
    "\\G\\[[ \\t]*([\"'])([A-Za-z][A-Za-z0-9_. -]{0,127})\\1[ \\t]*\\][ \\t]*[:=]",
    RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

private static string CfgFeatureFromKey(string key) {
    if (string.IsNullOrWhiteSpace(key) || key.Length > 128) return "";
    StringBuilder normalized = new StringBuilder(key.Length);
    foreach (char ch in key.Trim()) {
        if (ch == '_' || ch == '-' || ch == '.' || char.IsWhiteSpace(ch)) continue;
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))) return "";
        normalized.Append(ch);
    }
    try {
        Match match = CfgFeatureKeyRegex.Match(normalized.ToString());
        return match.Success ? match.Groups[1].Value.ToLowerInvariant() : "";
    } catch (RegexMatchTimeoutException) { return ""; }
}

private static void AddCfgFeature(string key, List<string> found, HashSet<string> seen) {
    string feature = CfgFeatureFromKey(key);
    if (feature.Length > 0 && seen.Add(feature)) found.Add(feature);
}

private static string[] ParseCfgContentIndicators(string text) {
    List<string> found = new List<string>();
    HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    bool canStartKey = true;
    bool lineStart = true;
    int structureDepth = 0;
    int i = 0;
    while (i < text.Length) {
        char ch = text[i];
        if (ch == '\r' || ch == '\n') { canStartKey = true; lineStart = true; i++; continue; }
        if (char.IsWhiteSpace(ch)) { i++; continue; }
        if (ch == '#' || ch == ';' ||
            (ch == '/' && i + 1 < text.Length && text[i + 1] == '/') ||
            (ch == '-' && i + 1 < text.Length && text[i + 1] == '-')) {
            while (i < text.Length && text[i] != '\r' && text[i] != '\n') i++;
            continue;
        }
        if (ch == '/' && i + 1 < text.Length && text[i + 1] == '*') {
            int commentEnd = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
            if (commentEnd < 0) break;
            for (int j = i; j < commentEnd + 2; j++) {
                if (text[j] == '\r' || text[j] == '\n') { canStartKey = true; lineStart = true; }
            }
            i = commentEnd + 2; continue;
        }
        if (ch == '<' && i + 3 < text.Length && text.Substring(i, 4) == "<!--") {
            int commentEnd = text.IndexOf("-->", i + 4, StringComparison.Ordinal);
            if (commentEnd < 0) break;
            i = commentEnd + 3; continue;
        }
        if (ch == '"' || ch == '\'') {
            char quote = ch;
            StringBuilder token = new StringBuilder();
            bool closed = false;
            int j = i + 1;
            while (j < text.Length) {
                char current = text[j++];
                if (current == quote) { closed = true; break; }
                if (current == '\\' && j < text.Length) {
                    char escaped = text[j++];
                    if (escaped == 'u' && j + 4 <= text.Length) {
                        int scalar;
                        if (int.TryParse(text.Substring(j, 4), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out scalar)) {
                            if (token.Length <= 128) token.Append((char)scalar);
                            j += 4; continue;
                        }
                    }
                    if (token.Length <= 128) token.Append(escaped);
                } else if (token.Length <= 128) { token.Append(current); }
            }
            if (!closed) break;
            int after = j;
            while (after < text.Length && text[after] != '\r' && text[after] != '\n' && char.IsWhiteSpace(text[after])) after++;
            if (canStartKey && after < text.Length && (text[after] == ':' || text[after] == '=')) {
                AddCfgFeature(token.ToString(), found, seen);
                i = after + 1; canStartKey = false;
            } else { i = j; canStartKey = false; }
            lineStart = false;
            continue;
        }
        if (ch == '[' && canStartKey) {
            try {
                Match bracketKey = CfgBracketKeyRegex.Match(text, i);
                if (bracketKey.Success && bracketKey.Index == i) {
                    AddCfgFeature(bracketKey.Groups[2].Value, found, seen);
                    i += bracketKey.Length; canStartKey = false; lineStart = false; continue;
                }
            } catch (RegexMatchTimeoutException) {}
        }
        if (ch == '[' && lineStart) {
            int close = text.IndexOf(']', i + 1);
            if (close >= 0 && close - i <= 130) {
                string section = text.Substring(i + 1, close - i - 1);
                bool sectionHeader = section.Length > 0;
                foreach (char sectionChar in section) {
                    if (!(char.IsLetterOrDigit(sectionChar) || sectionChar == ' ' || sectionChar == '\t' || sectionChar == '_' || sectionChar == '-' || sectionChar == '.')) { sectionHeader = false; break; }
                }
                if (sectionHeader) {
                    AddCfgFeature(section, found, seen);
                    i = close + 1; canStartKey = false; lineStart = false; continue;
                }
            }
        }
        if (ch == '<') {
            int start = i + 1;
            if (start < text.Length && text[start] == '/') start++;
            int end = start;
            while (end < text.Length && (char.IsLetterOrDigit(text[end]) || text[end] == '_' || text[end] == '-')) end++;
            if (end > start && end - start <= 128 && end < text.Length && (text[end] == '>' || text[end] == '/' || char.IsWhiteSpace(text[end]))) {
                AddCfgFeature(text.Substring(start, end - start), found, seen);
            }
            canStartKey = false; lineStart = false; i++; continue;
        }
        if (ch == '{' || ch == '[') { structureDepth++; canStartKey = true; lineStart = false; i++; continue; }
        if (ch == ',') { canStartKey = structureDepth > 0; lineStart = false; i++; continue; }
        if (ch == '}' || ch == ']') { if (structureDepth > 0) structureDepth--; canStartKey = false; lineStart = false; i++; continue; }
        if (canStartKey && (char.IsLetter(ch) || ch == '_')) {
            int start = i;
            while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_' || text[i] == '-' || text[i] == '.')) i++;
            int after = i;
            while (after < text.Length && text[after] != '\r' && text[after] != '\n' && char.IsWhiteSpace(text[after])) after++;
            if (after < text.Length && (text[after] == ':' || text[after] == '=')) {
                AddCfgFeature(text.Substring(start, i - start), found, seen);
                i = after + 1;
            }
            canStartKey = false; lineStart = false; continue;
        }
        canStartKey = false; lineStart = false; i++;
    }
    return found.ToArray();
}

private static double CfgByteEntropy(byte[] data, int count) {
    int[] frequencies = new int[256];
    for (int i = 0; i < count; i++) frequencies[data[i]]++;
    double entropy = 0;
    foreach (int frequency in frequencies) {
        if (frequency == 0) continue;
        double probability = (double)frequency / count;
        entropy -= probability * Math.Log(probability, 2);
    }
    return entropy;
}

public static string[] GetCfgContentIndicators(string path) {
    return string.IsNullOrEmpty(path) ? new string[0] : KeepCfgIndicators(path, ReadCfgIndicators(path));
}

private static string[] ReadCfgIndicators(string path) {
    if (string.IsNullOrWhiteSpace(path) || !path.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase)) return new string[0];
    try {
        FileInfo info = new FileInfo(path);
        if (!info.Exists || info.Length <= 0 || info.Length > CfgMaximumBytes) return new string[0];
        byte[] buffer = new byte[(int)info.Length + 1];
        int count = 0;
        using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            while (count < buffer.Length) {
                int read = stream.Read(buffer, count, buffer.Length - count);
                if (read == 0) break;
                count += read;
            }
            if (count > CfgMaximumBytes || stream.ReadByte() >= 0 || stream.Length > count) return new string[0];
        }
        if (count == 0) return new string[0];
        Encoding encoding = new UTF8Encoding(false, true);
        int offset = 0;
        if (count >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF) offset = 3;
        else if (count >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE) { encoding = new UnicodeEncoding(false, true, true); offset = 2; }
        else if (count >= 2 && buffer[0] == 0xFE && buffer[1] == 0xFF) { encoding = new UnicodeEncoding(true, true, true); offset = 2; }
        else if (count >= 4 && count % 2 == 0) {
            int pairs = Math.Min(count / 2, 2048), evenZero = 0, oddZero = 0;
            for (int j = 0; j < pairs; j++) { if (buffer[j * 2] == 0) evenZero++; if (buffer[j * 2 + 1] == 0) oddZero++; }
            if (oddZero * 4 >= pairs && evenZero * 10 < pairs) encoding = new UnicodeEncoding(false, false, true);
            else if (evenZero * 4 >= pairs && oddZero * 10 < pairs) encoding = new UnicodeEncoding(true, false, true);
        }
        string text;
        string[] opaque = count >= 1024 && CfgByteEntropy(buffer, count) >= 7.5
            ? new string[] { "high-entropy opaque data" } : new string[0];
        try { text = encoding.GetString(buffer, offset, count - offset); }
        catch (DecoderFallbackException) { return opaque; }
        int controls = 0;
        foreach (char current in text) {
            if (current == '\0') return opaque;
            if (char.IsControl(current) && current != '\r' && current != '\n' && current != '\t') controls++;
        }
        if (controls > Math.Max(2, text.Length / 100)) return opaque;
        List<string> indicators = new List<string>(ParseCfgContentIndicators(text));
        foreach (Match token in Regex.Matches(text, @"[A-Za-z0-9+/_-]{1024,}")) {
            byte[] encoded = Encoding.ASCII.GetBytes(token.Value);
            bool hex = Regex.IsMatch(token.Value, @"\A[0-9A-Fa-f]+\z");
            if (CfgByteEntropy(encoded, encoded.Length) >= (hex ? 3.7 : 5.5)) {
                indicators.Add("long high-entropy encoded payload");
                break;
            }
        }
        return indicators.ToArray();
    } catch { return new string[0]; }
}

private static bool IsIgnoredCfgPath(string fullPath, bool strictRecentFilter) {
    if (string.IsNullOrEmpty(fullPath)) return true;
    return fullPath.IndexOf("\\System Volume Information\\", StringComparison.OrdinalIgnoreCase) == 2;
}

private static readonly string[] AppFolderNames = {
    "windows", "program files", "program files (x86)", "steam", "steamapps", "counter-strike", "valve", "apex", "call of duty", "overwatch", "microsoft", "packages", ".cache",
    "cbgames", "node_modules", ".git", ".gemini", ".vscode", "package cache", "unrealengine", "epicgameslauncher"
};

private static string[] KeepCfgIndicators(string fullPath, string[] found) {
    if (found.Length == 0) return found;
    bool app = false;
    foreach (string part in fullPath.Split('\\')) if (Array.IndexOf(AppFolderNames, part.ToLowerInvariant()) >= 0) { app = true; break; }
    if (!app) return found;
    List<string> features = new List<string>();
    foreach (string f in found) if (f.IndexOf("entropy", StringComparison.Ordinal) < 0) features.Add(f);
    return features.Count >= 2 ? features.ToArray() : new string[0];
}

public static string[] FindSettings(string[] roots, int budgetMilliseconds) {
    Stopwatch clock = Stopwatch.StartNew();
    List<string> output = new List<string>();
    Dictionary<string, FileInfo> files = new Dictionary<string, FileInfo>(StringComparer.OrdinalIgnoreCase);
    foreach (string root in roots) {
        int bar = root.IndexOf('|'), depth;
        if (bar < 1 || !int.TryParse(root.Substring(0, bar), out depth)) continue;
        Queue<KeyValuePair<string, int>> open = new Queue<KeyValuePair<string, int>>();
        open.Enqueue(new KeyValuePair<string, int>(root.Substring(bar + 1), 0));
        while (open.Count > 0 && clock.ElapsedMilliseconds < budgetMilliseconds / 2) {
            KeyValuePair<string, int> dir = open.Dequeue();
            try {
                DirectoryInfo info = new DirectoryInfo(dir.Key);
                foreach (FileInfo f in info.GetFiles()) {
                    if (f.Length < 24 || f.Length > 262144 || ((int)f.Attributes & 0x441000) != 0) continue;
                    string e = f.Extension.ToLowerInvariant();
                    if (e == ".json" || e == ".ini" || e == ".toml" || e == ".yaml" || e == ".yml" || e == ".conf" || e == ".config" || e == ".settings") files[f.FullName] = f;
                }
                if (dir.Value >= depth) continue;
                foreach (DirectoryInfo sub in info.GetDirectories()) {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0 || sub.Name == "node_modules" || sub.Name == ".git" || (info.Parent == null && SkipDirs.Contains(sub.Name))) continue;
                    open.Enqueue(new KeyValuePair<string, int>(sub.FullName, dir.Value + 1));
                }
            } catch (UnauthorizedAccessException) { } catch (IOException) { } catch (System.Security.SecurityException) { }
        }
    }
    List<FileInfo> order = new List<FileInfo>(files.Values);
    order.Sort(delegate(FileInfo x, FileInfo y) { return y.LastWriteTimeUtc.CompareTo(x.LastWriteTimeUtc); });
    foreach (FileInfo f in order) {
        if (clock.ElapsedMilliseconds > budgetMilliseconds) break;
        try {
            string text;
            using (StreamReader reader = new StreamReader(new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8, true)) text = reader.ReadToEnd();
            string[] found = ParseCfgContentIndicators(text);
            if (found.Length >= 3) output.Add(string.Join(", ", found) + "|" + f.FullName);
        } catch (UnauthorizedAccessException) { } catch (IOException) { }
    }
    return output.ToArray();
}

private static bool EndsWithCfgUnmanaged(IntPtr basePtr, int byteOffset, ushort nameLenBytes) {
    if (nameLenBytes < 8) return false;
    int pos = byteOffset + nameLenBytes - 8;
    char c0 = (char)Marshal.ReadInt16(basePtr, pos);
    if (c0 != '.') return false;
    char c1 = (char)Marshal.ReadInt16(basePtr, pos + 2);
    char c2 = (char)Marshal.ReadInt16(basePtr, pos + 4);
    char c3 = (char)Marshal.ReadInt16(basePtr, pos + 6);
    return (c1 == 'c' || c1 == 'C') && (c2 == 'f' || c2 == 'F') && (c3 == 'g' || c3 == 'G');
}

private static int GetUsnTargetExtType(IntPtr basePtr, int byteOffset, ushort nameLenBytes) {
    if (nameLenBytes < 6) return 0;
    if (nameLenBytes >= 8) {
        int pos4 = byteOffset + nameLenBytes - 8;
        if ((char)Marshal.ReadInt16(basePtr, pos4) == '.') {
            char c1 = (char)(Marshal.ReadInt16(basePtr, pos4 + 2) | 0x20);
            char c2 = (char)(Marshal.ReadInt16(basePtr, pos4 + 4) | 0x20);
            char c3 = (char)(Marshal.ReadInt16(basePtr, pos4 + 6) | 0x20);
            if (c1 == 'c' && c2 == 'f' && c3 == 'g') return 1;
            if (c1 == 'e' && c2 == 'x' && c3 == 'e') return 2;
            if (c1 == 'd' && c2 == 'l' && c3 == 'l') return 2;
            if (c1 == 's' && c2 == 'y' && c3 == 's') return 2;
            if ((c1 == 'n' && c2 == 'e' && c3 == 'w') || (c1 == 'o' && c2 == 'l' && c3 == 'd') || (c1 == 't' && c2 == 'm' && c3 == 'p') || (c1 == 'd' && c2 == 'a' && c3 == 't')) return 4;
        }
    }
    int pos3 = byteOffset + nameLenBytes - 6;
    if ((char)Marshal.ReadInt16(basePtr, pos3) == '.') {
        char p1 = (char)(Marshal.ReadInt16(basePtr, pos3 + 2) | 0x20);
        char p2 = (char)(Marshal.ReadInt16(basePtr, pos3 + 4) | 0x20);
        if (p1 == 'p' && p2 == 'f') return 3;
    }
    return 0;
}

private static readonly List<string> _usnRenames = new List<string>();
private static readonly Regex UpdateTraceRegex = new Regex("^(?:(?:sigma|spectre)\\.exe\\.(?:old|new|new\\.tmp)|7B3D4F2A\\.dat)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

public static string[] GetUsnRenameRecords() {
    lock (_usnBinAlerts) { return _usnRenames.ToArray(); }
}

private static void TrackUsnRename(IntPtr hVol, IntPtr record, string name, uint reason, long ticks, string driveRoot, Dictionary<ulong, string> cache, Dictionary<ulong, string> oldNames) {
    ulong frn = (ulong)Marshal.ReadInt64(record, 8);
    bool program = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    string line = null, old;
    if (UpdateTraceRegex.IsMatch(name)) line = "TRACE|" + name + "|" + name;
    if ((reason & 0x00001000U) != 0U) { if (program) oldNames[frn] = name; }
    else if ((reason & 0x00002000U) != 0U && oldNames.TryGetValue(frn, out old)) {
        oldNames.Remove(frn);
        if (program && line == null && !string.Equals(old, name, StringComparison.OrdinalIgnoreCase)) line = "RENAME|" + old + "|" + name;
    }
    if (line == null) return;
    string parent = ResolveFrnPath(hVol, (ulong)Marshal.ReadInt64(record, 16), cache);
    string path = parent.Length > 0 ? Path.Combine(parent, name) : driveRoot + name;
    lock (_usnBinAlerts) { if (_usnRenames.Count < 2000 && _seenUsnBin.Add(line + "|" + path)) _usnRenames.Add(line + "|" + ticks + "|" + path); }
}

private static readonly string[] AppFolders = MakeAppFolders();
private static string[] MakeAppFolders() {
    string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    string shared = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    List<string> l = new List<string>();
    foreach (string f in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Path.GetTempPath().TrimEnd('\\') }) if (!string.IsNullOrEmpty(f)) l.Add(f);
    if (local.Length > 0) foreach (string f in new string[] { "Temp", "Microsoft", "Discord", "Google", "Spotify", "Steam", "Package Cache", "Packages" }) l.Add(local + "\\" + f);
    if (roaming.Length > 0) foreach (string f in new string[] { "Microsoft", "Discord", "Spotify" }) l.Add(roaming + "\\" + f);
    if (shared.Length > 0) foreach (string f in new string[] { "Microsoft", "Package Cache" }) l.Add(shared + "\\" + f);
    for (int i = 0; i < l.Count; i++) l[i] = l[i].ToLowerInvariant() + "\\";
    return l.ToArray();
}
private static bool InAppFolder(string lowerPath) {
    foreach (string f in AppFolders) if (lowerPath.StartsWith(f, StringComparison.Ordinal)) return true;
    return false;
}

private static readonly List<string> _usnBinAlerts = new List<string>();
private static readonly HashSet<string> _seenUsnBin = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

public static string[] GetUsnBinaryAlerts() {
    lock (_usnBinAlerts) {
        return _usnBinAlerts.ToArray();
    }
}

private static string ResolveFrnPath(IntPtr hVol, ulong frn, Dictionary<ulong, string> cache) {
    string cached;
    if (cache.TryGetValue(frn, out cached)) return cached;
    string result = "";
    FILE_ID_DESCRIPTOR fid = new FILE_ID_DESCRIPTOR();
    fid.dwSize = 24;
    fid.Type = 0;
    fid.FileId = frn;
    fid.Reserved = 0;
    IntPtr hDir = OpenFileById(hVol, ref fid, 0U, 7U, IntPtr.Zero, 0x02000000U);
    if (hDir != IntPtr.Zero && hDir != new IntPtr(-1)) {
        try {
            StringBuilder sb = new StringBuilder(1024);
            uint len = GetFinalPathNameByHandleW(hDir, sb, 1024U, 0U);
            if (len > 0 && len < 1024) {
                result = sb.ToString();
                if (result.StartsWith("\\\\?\\")) result = result.Substring(4);
            }
        } finally {
            CloseHandle(hDir);
        }
    }
    cache[frn] = result;
    return result;
}

private static void InspectCfgFile(string file, long sinceTicks, List<string> hits, HashSet<string> seenFiles) {
    if (string.IsNullOrEmpty(file) || IsIgnoredCfgPath(file, false)) return;
    try {
        string[] indicators = GetCfgContentIndicators(file);
        if (indicators.Length == 0 || !seenFiles.Add(file)) return;
        FileInfo info = new FileInfo(file);
        hits.Add("MATCH|" + string.Join(", ", indicators) + "|" + file + "||" + info.LastWriteTime.Ticks);
    } catch {}
}

private static bool ScanMftAndUsnVolume(string driveRoot, string volumeLabel, bool isRemovable, long sinceTicks, List<string> hits, HashSet<string> seenFiles, HashSet<string> seenUsn) {
    if (string.IsNullOrEmpty(driveRoot)) return false;
    string volName = "\\\\.\\" + driveRoot.TrimEnd('\\');
    IntPtr hVol = CreateFileW(volName, 0x80000000U, 3U, IntPtr.Zero, 3U, 0U, IntPtr.Zero);
    if (hVol == IntPtr.Zero || hVol == new IntPtr(-1)) return false;

    string diskTag = string.IsNullOrEmpty(volumeLabel) ? driveRoot.TrimEnd('\\') : (driveRoot.TrimEnd('\\') + " [" + volumeLabel + "]");
    long twoWeeksAgoTicks = DateTime.Now.AddDays(-14).Ticks;
    IntPtr jBuf = Marshal.AllocHGlobal(64);
    IntPtr inBuf = Marshal.AllocHGlobal(64);
    IntPtr outBuf = Marshal.AllocHGlobal(65536);
    Dictionary<ulong, string> dirCache = new Dictionary<ulong, string>();
    Dictionary<ulong, string> usnOldNames = new Dictionary<ulong, string>();
    bool mftSuccess = false;

    try {
        uint bytesRet = 0;
        if (!DeviceIoControl(hVol, 0x000900f4U, IntPtr.Zero, 0U, jBuf, 64U, out bytesRet, IntPtr.Zero)) {
            return false;
        }
        ulong journalId = (ulong)Marshal.ReadInt64(jBuf, 0);
        long firstUsn = Marshal.ReadInt64(jBuf, 8);
        long nextUsn = Marshal.ReadInt64(jBuf, 16);

        long startUsn = Math.Max(firstUsn, nextUsn - 67108864L);
        Marshal.WriteInt64(inBuf, 0, startUsn);
        Marshal.WriteInt32(inBuf, 8, unchecked((int)0xFFFFFFFF));
        Marshal.WriteInt32(inBuf, 12, 0);
        Marshal.WriteInt64(inBuf, 16, 0L);
        Marshal.WriteInt64(inBuf, 24, 0L);
        Marshal.WriteInt64(inBuf, 32, unchecked((long)journalId));

        while (DeviceIoControl(hVol, 0x000900bbU, inBuf, 40U, outBuf, 65536U, out bytesRet, IntPtr.Zero) && bytesRet > 8U) {
            long nextReadUsn = Marshal.ReadInt64(outBuf, 0);
            if (nextReadUsn <= startUsn) break;
            int offset = 8;
            while (offset + 60 <= (int)bytesRet) {
                int recLen = Marshal.ReadInt32(outBuf, offset);
                if (recLen <= 0) break;
                ushort majorVer = (ushort)Marshal.ReadInt16(outBuf, offset + 4);
                if (majorVer == 2) {
                    uint attr = (uint)Marshal.ReadInt32(outBuf, offset + 52);
                    if ((attr & 0x10U) == 0U) {
                        ushort nameLen = (ushort)Marshal.ReadInt16(outBuf, offset + 56);
                        ushort nameOff = (ushort)Marshal.ReadInt16(outBuf, offset + 58);
                        if (offset + nameOff + nameLen <= (int)bytesRet) {
                            int extType = GetUsnTargetExtType(outBuf, offset + nameOff, nameLen);
                            if (extType != 0) {
                                long ftUtc = Marshal.ReadInt64(outBuf, offset + 32);
                                long localTicks = 0L;
                                try { localTicks = DateTime.FromFileTimeUtc(ftUtc).ToLocalTime().Ticks; } catch {}
                                if (localTicks >= twoWeeksAgoTicks) {
                                    uint reason = (uint)Marshal.ReadInt32(outBuf, offset + 40);
                                    if ((extType == 2 && (reason & 0x00003000U) != 0U) || (extType == 4 && nameLen <= 48)) {
                                        TrackUsnRename(hVol, new IntPtr(outBuf.ToInt64() + offset), Marshal.PtrToStringUni(new IntPtr(outBuf.ToInt64() + offset + nameOff), nameLen / 2), reason, localTicks, driveRoot, dirCache, usnOldNames);
                                    }
                                    if (extType == 1 && (reason & 0x00003307U) != 0U) {
                                        ulong parentFrn = (ulong)Marshal.ReadInt64(outBuf, offset + 16);
                                        string fileName = Marshal.PtrToStringUni(new IntPtr(outBuf.ToInt64() + offset + nameOff), nameLen / 2);
                                        string parentDir = ResolveFrnPath(hVol, parentFrn, dirCache);
                                        string fullPath = !string.IsNullOrEmpty(parentDir) ? Path.Combine(parentDir, fileName) : (driveRoot + fileName);
                                        if (!IsIgnoredCfgPath(fullPath, true) && File.Exists(fullPath)) {
                                            InspectCfgFile(fullPath, sinceTicks, hits, seenFiles);
                                        }
                                    } else if ((extType == 2 || extType == 3) && (reason & 0x00001200U) != 0U) {
                                        ulong parentFrn = (ulong)Marshal.ReadInt64(outBuf, offset + 16);
                                        string fileName = Marshal.PtrToStringUni(new IntPtr(outBuf.ToInt64() + offset + nameOff), nameLen / 2);
                                        string parentDir = ResolveFrnPath(hVol, parentFrn, dirCache);
                                        string fullPath = !string.IsNullOrEmpty(parentDir) ? Path.Combine(parentDir, fileName) : (driveRoot + fileName);
                                        string lowerP = fullPath.ToLowerInvariant();
                                        bool isPrefetchDel = (extType == 3 && lowerP.Contains("\\windows\\prefetch\\"));
                                        bool isIgnoredBinDel = InAppFolder(lowerP);
                                        bool isUserOrUsbBinDel = (extType == 2 && (isRemovable || !isIgnoredBinDel));
                                        if (isPrefetchDel || isUserOrUsbBinDel) {
                                            string act = ((reason & 0x00000200U) != 0U) ? "Deleted" : "Renamed";
                                            string bKey = act + "|" + fullPath;
                                            lock (_usnBinAlerts) {
                                                if (_seenUsnBin.Add(bKey)) {
                                                    _usnBinAlerts.Add((isPrefetchDel ? "PREFETCH_DEL|" : "BIN_DEL|") + act + "|" + diskTag + "|" + fullPath + "|" + localTicks);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                offset += recLen;
            }
            startUsn = nextReadUsn;
            Marshal.WriteInt64(inBuf, 0, startUsn);
        }

        Marshal.WriteInt64(inBuf, 0, 0L);
        Marshal.WriteInt64(inBuf, 8, 0L);
        Marshal.WriteInt64(inBuf, 16, nextUsn);
        int mftPages = 0;
        while (DeviceIoControl(hVol, 0x000900b3U, inBuf, 24U, outBuf, 65536U, out bytesRet, IntPtr.Zero) && bytesRet > 8U) {
            mftPages++;
            long nextFrn = Marshal.ReadInt64(outBuf, 0);
            int offset = 8;
            while (offset + 60 <= (int)bytesRet) {
                int recLen = Marshal.ReadInt32(outBuf, offset);
                if (recLen <= 0) break;
                ushort majorVer = (ushort)Marshal.ReadInt16(outBuf, offset + 4);
                if (majorVer == 2) {
                    uint attr = (uint)Marshal.ReadInt32(outBuf, offset + 52);
                    if ((attr & 0x10U) == 0U) {
                        ushort nameLen = (ushort)Marshal.ReadInt16(outBuf, offset + 56);
                        ushort nameOff = (ushort)Marshal.ReadInt16(outBuf, offset + 58);
                        if (offset + nameOff + nameLen <= (int)bytesRet && EndsWithCfgUnmanaged(outBuf, offset + nameOff, nameLen)) {
                            ulong parentFrn = (ulong)Marshal.ReadInt64(outBuf, offset + 16);
                            string parentDir = ResolveFrnPath(hVol, parentFrn, dirCache);
                            if (!string.IsNullOrEmpty(parentDir)) {
                                string fileName = Marshal.PtrToStringUni(new IntPtr(outBuf.ToInt64() + offset + nameOff), nameLen / 2);
                                InspectCfgFile(Path.Combine(parentDir, fileName), sinceTicks, hits, seenFiles);
                            }
                        }
                    }
                }
                offset += recLen;
            }
            Marshal.WriteInt64(inBuf, 0, nextFrn);
        }
        if (mftPages > 0) mftSuccess = true;
    } catch {} finally {
        Marshal.FreeHGlobal(jBuf);
        Marshal.FreeHGlobal(inBuf);
        Marshal.FreeHGlobal(outBuf);
        CloseHandle(hVol);
    }
    return mftSuccess;
}

public static string[] ScanCheatConfigs(string[] extraDirs, long sinceTicks) {
    lock (_usnBinAlerts) {
        _usnBinAlerts.Clear();
        _usnRenames.Clear();
        _seenUsnBin.Clear();
    }
    List<string> hits = new List<string>();
    HashSet<string> visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    HashSet<string> seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    HashSet<string> seenUsn = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    HashSet<string> mftCoveredRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    try {
        foreach (DriveInfo d in DriveInfo.GetDrives()) {
            if (!d.IsReady) continue;
            if (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable) {
                string vLabel = "";
                try { vLabel = d.VolumeLabel; } catch {}
                if (ScanMftAndUsnVolume(d.RootDirectory.FullName, vLabel, d.DriveType == DriveType.Removable, sinceTicks, hits, seenFiles, seenUsn)) {
                    mftCoveredRoots.Add(d.RootDirectory.FullName);
                }
            }
        }
    } catch {}

    string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    string tempPath = Path.GetTempPath();

    if (!mftCoveredRoots.Contains(Path.GetPathRoot(userProfile))) {
        ScanCfgDir(userProfile, 0, 4, sinceTicks, hits, visited, seenFiles);
        ScanCfgDir(appData, 0, 3, sinceTicks, hits, visited, seenFiles);
        ScanCfgDir(localAppData, 0, 3, sinceTicks, hits, visited, seenFiles);
        ScanCfgDir(progData, 0, 3, sinceTicks, hits, visited, seenFiles);
        ScanCfgDir(tempPath, 0, 2, sinceTicks, hits, visited, seenFiles);
    }

    if (extraDirs != null) {
        foreach (string ed in extraDirs) {
            if (!string.IsNullOrEmpty(ed) && Directory.Exists(ed)) {
                ScanCfgDir(ed, 0, 2, sinceTicks, hits, visited, seenFiles);
            }
        }
    }

    try {
        foreach (DriveInfo d in DriveInfo.GetDrives()) {
            if (!d.IsReady) continue;
            if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
            if (mftCoveredRoots.Contains(d.RootDirectory.FullName)) continue;
            ScanCfgDir(d.RootDirectory.FullName, 0, (d.DriveType == DriveType.Removable ? 5 : 3), sinceTicks, hits, visited, seenFiles);
        }
    } catch {}

    return hits.ToArray();
}

private static void ScanCfgDir(string dir, int depth, int maxDepth, long sinceTicks, List<string> hits, HashSet<string> visited, HashSet<string> seenFiles) {
    if (depth > maxDepth || string.IsNullOrEmpty(dir)) return;
    if (!visited.Add(dir)) return;

    try {
        foreach (string file in Directory.GetFiles(dir, "*.cfg")) {
            InspectCfgFile(file, sinceTicks, hits, seenFiles);
        }
    } catch {}

    if (depth == maxDepth) return;

    try {
        foreach (string sub in Directory.GetDirectories(dir)) {
            string name = Path.GetFileName(sub);
            if (SkipDirs.Contains(name) && depth == 0) continue;
            try {
                FileAttributes attr = File.GetAttributes(sub);
                if ((attr & FileAttributes.ReparsePoint) != 0) continue;
            } catch { continue; }
            ScanCfgDir(sub, depth + 1, maxDepth, sinceTicks, hits, visited, seenFiles);
        }
    } catch {}
}

private static readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
private static readonly HashSet<string> _seenCfgEvents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
private static readonly Queue<string> _cfgEventQueue = new Queue<string>();
private static readonly object _sync = new object();
private static bool _started = false;

public static void StartCfgWatcher() {
    lock (_sync) {
        if (_started) return;
        _started = true;
        string[] roots = new string[] {
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Path.GetTempPath()
        };
        HashSet<string> addedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string r in roots) {
            if (!string.IsNullOrEmpty(r) && Directory.Exists(r) && addedRoots.Add(r)) {
                AddWatcher(r);
            }
        }
        try {
            foreach (DriveInfo d in DriveInfo.GetDrives()) {
                if (!d.IsReady) continue;
                if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                string dr = d.RootDirectory.FullName;
                if (addedRoots.Add(dr)) AddWatcher(dr);
            }
        } catch {}
    }
}

private static void AddWatcher(string path) {
    try {
        FileSystemWatcher fsw = new FileSystemWatcher(path, "*.cfg");
        fsw.IncludeSubdirectories = true;
        fsw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.Size;
        FileSystemEventHandler handler = (s, e) => {
            if (e == null || string.IsNullOrEmpty(e.FullPath)) return;
            RecordCfgEvent(e.ChangeType.ToString(), e.FullPath);
        };
        RenamedEventHandler renHandler = (s, e) => {
            if (e == null || string.IsNullOrEmpty(e.FullPath)) return;
            if (e.FullPath.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase) || e.OldFullPath.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase)) {
                RecordCfgEvent("Renamed", e.FullPath);
            }
        };
        fsw.Created += handler;
        fsw.Changed += handler;
        fsw.Deleted += handler;
        fsw.Renamed += renHandler;
        fsw.EnableRaisingEvents = true;
        _watchers.Add(fsw);
    } catch {}
}

private static void RecordCfgEvent(string action, string fullPath) {
    try {
        if (IsIgnoredCfgPath(fullPath, true)) return;
        string[] indicators = GetCfgContentIndicators(fullPath);
        if (indicators.Length == 0) return;
        string key = action + "|" + fullPath + "|" + string.Join(",", indicators);
        string entry = action + "|" + fullPath + "|";
        lock (_sync) {
            if (_seenCfgEvents.Count >= CfgMaximumEvents * 4) _seenCfgEvents.Clear();
            if (_seenCfgEvents.Add(key)) {
                if (_cfgEventQueue.Count >= CfgMaximumEvents) _cfgEventQueue.Dequeue();
                _cfgEventQueue.Enqueue(entry);
            }
        }
    } catch {}
}

public static string FindAssociatedBinary(string cfgPath) {
    try {
        string dir = Path.GetDirectoryName(cfgPath);
        for (int i = 0; i < 3 && !string.IsNullOrEmpty(dir); i++) {
            try {
                foreach (string ext in new string[] { "*.exe", "*.dll" }) {
                    string[] bins = Directory.GetFiles(dir, ext);
                    if (bins.Length > 0) {
                        return Path.GetFileName(bins[0]) + " (" + bins[0] + ")";
                    }
                }
            } catch {}
            dir = Path.GetDirectoryName(dir);
        }
    } catch {}
    return "";
}

public static string[] DrainCfgEvents() {
    lock (_sync) {
        if (_cfgEventQueue.Count == 0) return new string[0];
        string[] arr = _cfgEventQueue.ToArray();
        _cfgEventQueue.Clear();
        return arr;
    }
}
'@ -ErrorAction SilentlyContinue
    }
    if ('RoR.FastEntropy' -as [type]) {
        [RoR.FastEntropy]::StartCfgWatcher()
    }
} catch {}

function Get-FileEntropy {
    param ([string]$FilePath)
    if (-not (Test-Path $FilePath)) { return 0.0 }
    try {
        if ('RoR.FastEntropy' -as [type]) {
            return [RoR.FastEntropy]::Compute($FilePath)
        }
        $bytes = [System.IO.File]::ReadAllBytes($FilePath)
        if ($bytes.Length -eq 0) { return 0.0 }
        $sampleLen = [Math]::Min($bytes.Length, 1048576)
        $byteCounts = @{}
        for ($i = 0; $i -lt $sampleLen; $i++) { $byteCounts[$bytes[$i]]++ }
        $entropy = 0.0
        $len = [double]$sampleLen
        foreach ($count in $byteCounts.Values) {
            $p = $count / $len
            $entropy -= $p * [Math]::Log($p, 2)
        }
        return [Math]::Round($entropy, 3)
    } catch {
        return -1.0
    }
}

$script:CachedVolumeMap = $null
$script:CachedHistoricalVolumeMap = $null

function Get-UnpluggedUsbDrives {
    if ($null -ne $script:CachedUnpluggedUsbDrives) { return $script:CachedUnpluggedUsbDrives }
    $unplugged = @{}
    try {
        $item = Get-Item 'HKLM:\SYSTEM\MountedDevices' -ErrorAction SilentlyContinue
        if ($item) {
            foreach ($p in $item.Property) {
                if ($p -match '^\\DosDevices\\([A-Za-z]:)') {
                    $drv = $matches[1].ToUpperInvariant()
                    $bytes = (Get-ItemProperty 'HKLM:\SYSTEM\MountedDevices').$p
                    $str = [System.Text.Encoding]::Unicode.GetString($bytes)
                    if ($str -match '(?i)USBSTOR|USB#|Removable') {
                        if (-not (Test-Path "$drv\")) {
                            $devName = ''
                            if ($str -match '(?i)Prod_([^\&]+)') { $devName = $matches[1] -replace '_', ' ' }
                            if ($str -match '(?i)Ven_([^\&]+)') { $devName = "$($matches[1]) $devName" }
                            if (-not $devName) { $devName = 'USB Storage Device' }
                            $unplugged[$drv] = [pscustomobject]@{ Drive = $drv; Device = $devName; Raw = $str }
                        }
                    }
                }
            }
        }
    } catch {}
    $script:CachedUnpluggedUsbDrives = $unplugged
    return $unplugged
}

function Get-MountedVolumeMap {
    if ($null -ne $script:CachedVolumeMap) { return $script:CachedVolumeMap }
    $map = @{}
    try {
        if ('RoR.FastEntropy' -as [type]) {
            foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
                $dev = [RoR.FastEntropy]::GetVolumeDevice($d.Name)
                if ($dev) {
                    $lbl = ''
                    try { if ($d.IsReady) { $lbl = [string]$d.VolumeLabel } } catch {}
                    $map[$dev.ToLowerInvariant()] = [pscustomobject]@{
                        Root        = $d.Name
                        DriveType   = [string]$d.DriveType
                        VolumeLabel = $lbl
                    }
                }
            }
        }
    } catch {}
    $script:CachedVolumeMap = $map
    return $map
}

function Get-HistoricalVolumeMap {
    if ($null -ne $script:CachedHistoricalVolumeMap) { return $script:CachedHistoricalVolumeMap }
    $hMap = @{}
    try {
        $item = Get-Item 'HKLM:\SYSTEM\MountedDevices' -ErrorAction SilentlyContinue
        if ($item) {
            foreach ($p in $item.Property) {
                if ($p -match '^\\DosDevices\\([A-Za-z]:)') {
                    $drv = $matches[1].ToUpperInvariant()
                    $bytes = (Get-ItemProperty 'HKLM:\SYSTEM\MountedDevices').$p
                    $str = [System.Text.Encoding]::Unicode.GetString($bytes)
                    if ($str -match '(?i)USBSTOR|USB#|Removable') {
                        $devName = ''
                        if ($str -match '(?i)Prod_([^\&]+)') { $devName = $matches[1] -replace '_', ' ' }
                        if ($str -match '(?i)Ven_([^\&]+)') { $devName = "$($matches[1]) $devName" }
                        if (-not $devName) { $devName = 'USB Storage Device' }
                        $hMap[$drv.ToLowerInvariant()] = "Historical USB storage record: $devName ($drv)"
                    }
                }
            }
        }
        $ntfsEvents = Get-WinEvent -LogName 'Microsoft-Windows-Ntfs/Operational' -MaxEvents 120 -ErrorAction SilentlyContinue
        foreach ($ev in $ntfsEvents) {
            $msg = [string]$ev.Message
            if ($msg -match 'Device name:\s*(\\Device\\HarddiskVolume\d+)') {
                $devKey = $matches[1].ToLowerInvariant()
                if (-not $hMap.ContainsKey($devKey)) {
                    $vName = if ($msg -match 'Volume name:\s*([A-Za-z]:)') { $matches[1] } else { '' }
                    $vLabel = if ($msg -match 'Volume label:\s*([^\r\n]+)') { $matches[1].Trim() } else { '' }
                    $vModel = if ($msg -match 'Device model:\s*([^\r\n]+)') { $matches[1].Trim() } else { '' }
                    $vBus   = if ($msg -match 'Bus type:\s*([^\r\n]+)') { $matches[1].Trim() } else { '' }
                    $descParts = @()
                    if ($vName) { $descParts += $vName }
                    if ($vLabel) { $descParts += "Label: '$vLabel'" }
                    if ($vModel) { $descParts += "Disk: $vModel" }
                    if ($vBus) { $descParts += "Bus: $vBus" }
                    if ($descParts.Count -gt 0) {
                        $hMap[$devKey] = ($descParts -join ', ')
                    }
                }
            }
        }
    } catch {}
    $script:CachedHistoricalVolumeMap = $hMap
    return $hMap
}

function Convert-DevicePathToDosPath {
    param([string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return $null }
    if ($RawPath -match '^[A-Za-z]:\\') { return $RawPath }
    if ($RawPath -match '^(\\Device\\HarddiskVolume\d+)\\(.+)$') {
        $volKey = $matches[1].ToLowerInvariant()
        $rel = $matches[2]
        $vMap = Get-MountedVolumeMap
        if ($vMap.ContainsKey($volKey)) {
            return (Join-Path $vMap[$volKey].Root $rel)
        }
        return $null
    }
    return $null
}

$script:CachedVadSuspectDlls = $null

function Get-VadSuspectDllList {
    if ($null -ne $script:CachedVadSuspectDlls) { return $script:CachedVadSuspectDlls }
    $list = New-Object 'System.Collections.Generic.List[object]'
    if (-not (Initialize-ExternalScanApi)) {
        $script:CachedVadSuspectDlls = $list
        return $list
    }
    try {
        $shmPid = 0
        if (Initialize-RoRIntegrityApi) {
            try { $shmPid = [RoR.IntegrityScan]::GetSharedMemoryBypassPid() } catch {}
        }
        $checkPids = New-Object 'System.Collections.Generic.List[int]'
        if ($PID -gt 0) { $checkPids.Add($PID) }
        if ($shmPid -gt 0) { $checkPids.Add($shmPid) }
        foreach ($tName in @('spotify', 'obs64', 'Discord', 'RobloxPlayerBeta', 'powershell', 'pwsh')) {
            $tProcs = @(Get-Process -Name $tName -ErrorAction SilentlyContinue)
            foreach ($p in @($tProcs | Where-Object { $_.MainWindowHandle -ne 0 })) {
                if (-not $checkPids.Contains($p.Id)) { $checkPids.Add($p.Id) }
            }
            foreach ($p in @($tProcs | Select-Object -First 3)) {
                if (-not $checkPids.Contains($p.Id)) { $checkPids.Add($p.Id) }
            }
        }
        foreach ($cpid in $checkPids) {
            try {
                $pInfo = Resolve-ProcessIdentity -TargetPid $cpid
                $procDir = if ($pInfo.Path) { [System.IO.Path]::GetDirectoryName($pInfo.Path) } else { '' }
                foreach ($ve in @([RoR.ExternalScan]::ScanProcessVirtualMemory([int]$cpid))) {
                    if ($ve -like 'IMAGE|*') {
                        $vPath = $ve.Substring(6)
                        if ($vPath -match '(?i)\.dll$' -and
                            -not $vPath.StartsWith($env:SystemRoot, [System.StringComparison]::OrdinalIgnoreCase) -and
                            $vPath -notmatch '(?i)\\(Roblox|Bloxstrap|Fishstrap)\\Versions\\' -and
                            $vPath -notlike "$env:ProgramData\Microsoft\Windows Defender\Platform\*") {
                            if ($procDir -and $vPath.StartsWith($procDir, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                            $vDir = [System.IO.Path]::GetDirectoryName($vPath)
                            $vLeaf = [System.IO.Path]::GetFileName($vPath)
                            $list.Add([pscustomobject]@{
                                Pid           = $cpid
                                Proc          = $pInfo.Name
                                Leaf          = $vLeaf
                                Path          = $vPath
                                Dir           = $vDir
                                IsOrphanedUsb = $false
                                IsManualMap   = $false
                            })
                        }
                    } elseif ($ve -like 'ORPHANED_USB_IMAGE|*') {
                        $oParts = $ve -split '\|', 3
                        $addr = if ($oParts.Count -ge 2) { $oParts[1] } else { 'unknown' }
                        $sz = if ($oParts.Count -ge 3) { $oParts[2] } else { 'unknown' }
                        $list.Add([pscustomobject]@{
                            Pid           = $cpid
                            Proc          = $pInfo.Name
                            Leaf          = 'ORPHANED_USB_IMAGE'
                            Path          = "Dismounted image at $addr ($sz bytes)"
                            Dir           = ''
                            IsOrphanedUsb = $true
                            IsManualMap   = $false
                        })
                    } elseif ($ve -like 'PRIVEXEC|*') {
                        $pParts = $ve -split '\|', 5
                        if ($pParts.Count -ge 5 -and $pParts[4] -eq 'MANUAL_MAP_PE') {
                            $list.Add([pscustomobject]@{
                                Pid           = $cpid
                                Proc          = $pInfo.Name
                                Leaf          = 'MANUAL_MAP_PE'
                                Path          = "$($pParts[1]) at $($pParts[2]) ($($pParts[3]) bytes)"
                                Dir           = ''
                                IsOrphanedUsb = $false
                                IsManualMap   = $true
                            })
                        }
                    }
                }
            } catch {}
        }
    } catch {}
    $script:CachedVadSuspectDlls = $list
    return $list
}

function Get-CfgContentFinding {
    param([string]$LiteralPath,[string]$Context='')
    try {
        if ([string]::IsNullOrWhiteSpace($LiteralPath) -or [IO.Path]::GetExtension($LiteralPath) -ine '.cfg') { return $null }
        if (-not ('RoR.FastEntropy' -as [type]) -or -not [RoR.FastEntropy].GetMethod('GetCfgContentIndicators')) { return $null }
        $keys = @([RoR.FastEntropy]::GetCfgContentIndicators($LiteralPath) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        if ($keys.Count -eq 0) { return $null }
        $safePath = $LiteralPath -replace '[\x00-\x1F\x7F-\x9F]', ' '
        $safeKeys = @($keys | ForEach-Object { ([string]$_ -replace '[\x00-\x1F\x7F-\x9F]', ' ') }) -join ', '
        $cheatKeys = @($keys | Where-Object { $_ -notin 'high-entropy opaque data', 'long high-entropy encoded payload' })
        $level = if ($cheatKeys.Count) { 'FAILURE' } else { 'WARNING' }
        return ('{0}: Suspicious .cfg content [{1}] -> {2}' -f $level, $safeKeys, $safePath)
    } catch { return $null }
}

function Get-SuspiciousHighEntropyFileAlerts {
    $alerts = @()
    $reportedCfgFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { [void](Get-NtdllSyscallIntegrityAlerts) } catch {}
    
    $targetFolders = @(Get-UserFolders) + @($env:TEMP, "$env:SystemDrive\")

    $scannedFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    foreach ($folder in $targetFolders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }

        $files = Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -match '(?i)^\.(exe|dll)$' -and $_.Length -gt 50KB -and $_.Length -lt 30MB } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 20

        foreach ($file in $files) {
            if (-not $scannedFiles.Add($file.FullName)) { continue }

            $entropy = Get-FileEntropy -FilePath $file.FullName
            if ($entropy -lt 7.20 -or $entropy -gt 7.95) { continue }

            if (Test-SignedByShippedRoot -Path $file.FullName) { continue }

            $kw = Get-MatchedCheatKeyword -Text $file.Name
            $kwTag = if ($kw) { " [$kw]" } else { "" }
            $alerts += "WARNING: High-entropy packed binary$kwTag [Entropy: $entropy] -> $($file.FullName)"
        }
    }

    $extraCfgDirs = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($item in @(Get-VadSuspectDllList)) {
            if ($item.Dir -and -not $extraCfgDirs.Contains($item.Dir)) {
                $extraCfgDirs.Add($item.Dir)
            }
        }
        foreach ($bam in @(Get-BamEntries)) {
            $bPath = Convert-DevicePathToDosPath -RawPath $bam.Raw
            if ($bPath -and (Test-UserLandProcessPath -ExecutablePath $bPath)) {
                $bd = [System.IO.Path]::GetDirectoryName($bPath)
                if ($bd -and -not $extraCfgDirs.Contains($bd)) { $extraCfgDirs.Add($bd) }
            }
        }
    } catch {}

    try {
        if ('RoR.FastEntropy' -as [type]) {
            if ([RoR.FastEntropy].GetMethod('GetCfgContentIndicators')) {
                $scanCutoff = (Get-Date).AddDays(-14).Ticks
                foreach ($hit in @([RoR.FastEntropy]::ScanCheatConfigs($extraCfgDirs.ToArray(), $scanCutoff))) {
                    $parts = $hit -split '\|',5
                    if ($parts.Count -lt 3 -or $parts[0] -ne 'MATCH') { continue }
                    $cfgFile = [string]$parts[2]
                    $finding = Get-CfgContentFinding -LiteralPath $cfgFile
                    if ($finding -and $reportedCfgFiles.Add($cfgFile.Replace('/','\'))) { $alerts += $finding }
                }
            } else {
                $alerts += 'INFO: Config content inspection unavailable in this PowerShell session; restart the updated script in a fresh window'
            }
            foreach ($ev in @([RoR.FastEntropy]::DrainCfgEvents())) {
                $parts = $ev -split '\|',3
                if ($parts.Count -lt 2) { continue }
                $cfgFile = [string]$parts[1]
                $finding = Get-CfgContentFinding -LiteralPath $cfgFile
                if ($finding -and $reportedCfgFiles.Add($cfgFile.Replace('/','\'))) { $alerts += $finding }
            }
        } else { $alerts += 'INFO: Config content inspection unavailable; no filename-only config verdicts were produced' }
    } catch { $alerts += 'INFO: Config candidate inspection incomplete; no history-only config verdicts were produced' }

    try {
        $recentDir = [Environment]::GetFolderPath('Recent')
        if ($recentDir -and (Test-Path -LiteralPath $recentDir)) {
            $lnkFiles = @()
            $lnkFiles += @(Get-ChildItem -LiteralPath $recentDir -Filter '*.lnk' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge (Get-Date).AddDays(-14) })
            $autoDir = Join-Path $recentDir 'AutomaticDestinations'
            if (Test-Path -LiteralPath $autoDir) {
                $lnkFiles += @(Get-ChildItem -LiteralPath $autoDir -Filter '*.automaticDestinations-ms' -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge (Get-Date).AddDays(-14) })
            }

            foreach ($f in $lnkFiles) {
                try {
                    $b = [System.IO.File]::ReadAllBytes($f.FullName)
                    for ($i = 0; $i -le ($b.Length - 0x60); $i++) {
                        if ($b[$i] -eq 0x4C -and $b[$i+1] -eq 0 -and $b[$i+2] -eq 0 -and $b[$i+3] -eq 0 -and
                            $b[$i+4] -eq 0x01 -and $b[$i+5] -eq 0x14 -and $b[$i+6] -eq 0x02 -and $b[$i+7] -eq 0 -and
                            $b[$i+12] -eq 0xC0 -and $b[$i+19] -eq 0x46) {
                            $flags = [BitConverter]::ToUInt32($b, $i + 0x14)
                            $pos = $i + 0x4C
                            if (($flags -band 1) -ne 0 -and ($pos + 2) -le $b.Length) {
                                $idLen = [BitConverter]::ToUInt16($b, $pos)
                                $pos += 2 + $idLen
                            }
                            if (($flags -band 2) -ne 0 -and ($pos + 0x1C) -le $b.Length) {
                                $liFlags = [BitConverter]::ToUInt32($b, $pos + 8)
                                if (($liFlags -band 1) -ne 0) {
                                    $volOff = [BitConverter]::ToUInt32($b, $pos + 0x0C)
                                    $baseOff = [BitConverter]::ToUInt32($b, $pos + 0x10)
                                    $vPos = $pos + $volOff
                                    if (($vPos + 0x10) -le $b.Length) {
                                        $driveType = [BitConverter]::ToUInt32($b, $vPos + 4)
                                        $bPos = $pos + $baseOff
                                        $bEnd = $bPos
                                        while ($bEnd -lt $b.Length -and $b[$bEnd] -ne 0 -and ($bEnd - $bPos) -lt 260) { $bEnd++ }
                                        $localPath = if ($bEnd -gt $bPos) { [System.Text.Encoding]::Default.GetString($b, $bPos, $bEnd - $bPos) } else { '' }
                                        if ($localPath -match '(?i)\.cfg$') {
                                            $finding = Get-CfgContentFinding -LiteralPath $localPath
                                            if ($finding -and $reportedCfgFiles.Add($localPath.Replace('/','\'))) { $alerts += $finding }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch {}
            }
        }
    } catch {}

    try {
        $cfgMru = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\cfg' -ErrorAction SilentlyContinue
        if ($cfgMru) {
            foreach ($p in $cfgMru.PSObject.Properties) {
                if ($p.Name -match '^\d+$' -and $p.Value -is [byte[]]) {
                    $uStr = [System.Text.Encoding]::Unicode.GetString($p.Value)
                    $aStr = [System.Text.Encoding]::ASCII.GetString($p.Value)
                    $combined = "$uStr $aStr"
                    foreach ($m in [regex]::Matches($combined, '([A-Za-z]:\\[\w\s\\.-]+\.cfg)')) {
                        $fPath = $m.Value
                        $finding = Get-CfgContentFinding -LiteralPath $fPath
                        if ($finding -and $reportedCfgFiles.Add($fPath.Replace('/','\'))) { $alerts += $finding }
                    }
                }
            }
        }
    } catch {}

    if ($alerts.Count -eq 0) {
        $alerts += 'SUCCESS: No matching packed-binary or cheat-feature config indicators observed in inspected files'
    }

    return @($alerts | Select-Object -Unique)
}

$script:MonitorAlertCounts = @{ FAIL = 0; WARN = 0; INFO = 0 }
$script:MonitorStatusShown = $false

function Invoke-ConsoleRefresh {
    try { [Console]::Out.Flush() } catch {}
    try { [Console]::Error.Flush() } catch {}
}

function Clear-MonitorStatusLine {
    if (-not $script:MonitorStatusShown) { return }
    $width = 100
    try {
        if ([Console]::WindowWidth -gt 1) { $width = [Console]::WindowWidth - 1 }
    } catch {}
    Write-Host ("`r" + (' ' * $width) + "`r") -NoNewline
    $script:MonitorStatusShown = $false
}

function Write-MonitorStatusLine {
    param([datetime]$Since)
    $elapsed = (Get-Date) - $Since
    $text = '  Monitoring {0:hh\:mm\:ss}  |  {1} fail  {2} warn  {3} info  |  Ctrl+C to stop' -f `
        $elapsed, $script:MonitorAlertCounts.FAIL, $script:MonitorAlertCounts.WARN, $script:MonitorAlertCounts.INFO
    $health = Get-Variable -Name LiveScanHealth -Scope Script -ErrorAction SilentlyContinue
    if ($health) {
        foreach ($check in @(@('ReadersCapture','Reader/capture'),@('NativeHooks','Hooks'))) {
            if ($health.Value.ContainsKey($check[0])) {
                $state = $health.Value[$check[0]]
                $age = [Math]::Max(0,[int]([DateTime]::UtcNow - $state.LastCompletedUtc).TotalSeconds)
                $suffix = if ($state.Incomplete) { ' partial' } else { '' }
                $text += " | $($check[1]): ${age}s ago$suffix"
            }
        }
    }
    Write-Host ("`r" + $text) -NoNewline -ForegroundColor DarkCyan
    $script:MonitorStatusShown = $true
}

function ConvertTo-LiveMonitorMessage {
    param([string]$Message)
    if ([string]::IsNullOrWhiteSpace($Message)) { return $null }
    if ($Message -like 'INFO: Roblox access-scan coverage:*') { return $null }

    $lines = @($Message -split '\r?\n')
    $first = ([string]$lines[0]).TrimStart()
    $isSignatureSummary = $first -match '^(?:INFO:\s*)?App file signatures:'
    $hasAdverseFileEvidence = $false
    $hasOtherAlert = $false
    $dropSignerDetails = $false
    $result = New-Object 'System.Collections.Generic.List[string]'

    foreach ($line in $lines) {
        if ($line -match '^((?:FAILURE|WARNING|INFO): (?:Roblox memory-read-capable handle observed|Roblox process-access capability observed|Capture-protected window detected|Overlay-style window candidate detected|Composition-style overlay candidate detected|Overlay candidate overlapping Roblox detected): .+? \(PID \d+\)(?: \[\d+/\d+\] signed[^\r\n]*?)?) -> (.*)$') {
            $result.Add($matches[1]); $result.Add("  |-> Path: $($matches[2])"); continue
        }
        if ($line -match '^\s*\|-> (?:Policy context: expected signed executable identity;|Process instance:|Access permissions are observed;|Runtime-generated code can also produce private executable regions\.)') { continue }
        if ($line -match '^\s*\|-> Original granted access: (0x[0-9A-Fa-f]+) \[(.*?)\]; verified handles: (.+)$') {
            $mask=$matches[1]; $handles=$matches[3]
            $rights=$matches[2].Replace('PROCESS_VM_READ','READ').Replace('PROCESS_VM_WRITE','WRITE').Replace('PROCESS_VM_OPERATION','MEMORY OPERATION').Replace('PROCESS_CREATE_THREAD','CREATE THREAD').Replace('PROCESS_DUP_HANDLE','DUPLICATE HANDLE').Replace('PROCESS_QUERY_LIMITED_INFORMATION','LIMITED QUERY').Replace('PROCESS_QUERY_INFORMATION','QUERY')
            $result.Add("  |-> Access: $rights; mask $mask; $handles handle(s)"); continue
        }
        if ($line -match '^\s*(?:(?:INFO|SUCCESS):\s*)?(?:\|->\s*)?(?:Executable signature|Host EXE signature|Signature status):\s*(?:Valid\b|Signed\s*\(\s*Valid\s*\))' -or
            $line -match '^\s*(?:INFO|SUCCESS):\s*[^\r\n]*\bsignature\s+(?:is\s+)?valid\b') {
            $dropSignerDetails = $true
            continue
        }
        if ($dropSignerDetails -and $line -match '^\s*(?:\|->\s*)?(?:Signer|Publisher|Subject|Issuer|Thumbprint):') { continue }
        if (-not [string]::IsNullOrWhiteSpace($line)) { $dropSignerDetails = $false }

        if ($line -match '^\s*(?:\|->\s*)?Signatures refer to current disk backing files;' -or
            $line -match '^\s*(?:\|->\s*)?No file-backed DLLs available for signature inspection\s*$') { continue }

        $counts = [regex]::Match($line,'^(?<lead>\s*(?:\|->\s*)?)DLL signatures(?:\s*\([^\r\n]*\))?:\s*(?:\d{1,10}\s+signed,\s*)?(?<unsigned>\d{1,10})\s+unsigned,\s*(?<invalid>\d{1,10})\s+invalid(?:/untrusted)?,\s*(?<unavailable>\d{1,10})\s+unavailable(?:[^\r\n]*)$',[Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($counts.Success) {
            $unsigned = [long]$counts.Groups['unsigned'].Value
            $invalid = [long]$counts.Groups['invalid'].Value
            $unavailable = [long]$counts.Groups['unavailable'].Value
            if ($unsigned -gt 0 -or $invalid -gt 0 -or $unavailable -gt 0) {
                $hasAdverseFileEvidence = $true
                $result.Add("$($counts.Groups['lead'].Value)DLL signatures: $unsigned unsigned, $invalid invalid/untrusted, $unavailable unavailable")
            }
            continue
        }

        if ($line -match '^\s*(?:\|->\s*)?(?:Unsigned|Invalid|Untrusted|Unavailable)\s+(?:DLL|EXE):' -or
            $line -match '^\s*(?:\|->\s*)?(?:Host EXE signature|Executable signature|Signature status):') {
            $hasAdverseFileEvidence = $true
        }
        if ($isSignatureSummary -and $line -ne $lines[0] -and $line -match '^\s*(?:FAILURE|WARNING):') { $hasOtherAlert = $true }
        $result.Add($line)
    }

    if ($isSignatureSummary -and -not $hasAdverseFileEvidence -and -not $hasOtherAlert) { return $null }
    $formatted = ($result.ToArray() -join "`n").TrimEnd()
    if ([string]::IsNullOrWhiteSpace($formatted)) { return $null }
    return $formatted
}

function Write-ConsoleFindingText {
    param([string]$Text, [string]$Indent, [string]$Color)
    $lines = $Text -split '\r?\n'
    Write-Host $lines[0] -ForegroundColor $Color
    foreach ($detail in ($lines | Select-Object -Skip 1)) {
        if ([string]::IsNullOrWhiteSpace($detail)) { continue }
        Write-Host ($Indent + $detail.TrimStart()) -ForegroundColor Gray
    }
}

$script:MonitorAreaOrder = @('Roblox Integrity','External & Overlay','Hidden Programs','Recorder & Apps','Processes & Files','Drivers','Defender','PowerShell Session','KeyAuth Connections','Evidence Tampering','USB Volumes','Cursor')
$script:MonitorAreas = @{}

function Get-MonitorArea {
    param([string]$Category,[string]$Message)
    switch -Regex ($Category) {
        '^(external|overlay)'                { return 'External & Overlay' }
        '^integrity'                         { return 'Roblox Integrity' }
        '^stealth'                           { return 'Hidden Programs' }
        '^(obstamper|taskmgr)'               { return 'Recorder & Apps' }
        '^driver'                            { return 'Drivers' }
        '^tamper'                            { return 'Evidence Tampering' }
        '^(defender|threats|allowedThreats)' { return 'Defender' }
        '^pshost'                            { return 'PowerShell Session' }
        '^keyauth'                           { return 'KeyAuth Connections' }
        '^(userprog|detacheddrive|maincpl|regtool|windhawk|cfgcontent|memtool)' { return 'Processes & Files' }
    }
    switch -Regex ($Message) {
        'Defender|Exclusion removed'                          { return 'Defender' }
        '\bOBS\b|Recording software'                          { return 'Recorder & Apps' }
        'execution-history|Prefetch|Event log|tamper events'  { return 'Evidence Tampering' }
        'Volume (arrival|removal|insertion)'                  { return 'USB Volumes' }
        '^(WARNING: )?Cursor changed'                         { return 'Cursor' }
        'Started \[|Script/Editor|Cheat folder|Exited'        { return 'Processes & Files' }
    }
    return 'Other'
}

function Get-IntegrityLineCategory {
    param([string]$Line)
    if ($Line -match '^\w+: (Service |USN change journal|Root certificate|System clock|Clock|Time )' -or $Line -match '(?i)clock|system time') { return 'tamper' }
    return 'integrity'
}

function Set-MonitorAreaState {
    param([string]$Area,[string]$State)
    if (-not $script:MonitorAreas.ContainsKey($Area)) { $script:MonitorAreas[$Area] = @{ Ran = 0; Partial = 0; Fail = 0; Warn = 0; Info = 0 } }
    switch ($State) {
        'RAN'     { $script:MonitorAreas[$Area].Ran++ }
        'PARTIAL' { $script:MonitorAreas[$Area].Partial++ }
        'FAIL'    { $script:MonitorAreas[$Area].Fail++ }
        'WARN'    { $script:MonitorAreas[$Area].Warn++ }
        'INFO'    { $script:MonitorAreas[$Area].Info++ }
    }
}

function Get-MonitorAreaStatus {
    param([string]$Area)
    if (-not $script:MonitorAreas.ContainsKey($Area)) { return 'NOT CHECKED' }
    $a = $script:MonitorAreas[$Area]
    if ($a.Fail -gt 0) { return 'FAIL' }
    if ($a.Warn -gt 0) { return 'WARN' }
    if ($a.Ran -eq 0) { return 'NOT CHECKED' }
    if ($a.Partial * 5 -gt $a.Ran) { return 'PARTIAL' }
    return 'PASS'
}

function Write-MonitorAlert {
    param(
        [string]$Message,
        [string]$LogFile,
        [string]$Color = '',
        [ValidateSet('', 'FAIL', 'WARN', 'INFO', 'NOTE')]
        [string]$Level = '',
        [string]$Category = ''
    )

    $Message = ConvertTo-LiveMonitorMessage -Message $Message
    if ([string]::IsNullOrWhiteSpace($Message)) { return }
    $text = $Message
    if ($Message -match '(?s)^(SUCCESS|FAILURE|WARNING|INFO):\s*(.*)$') {
        $text = $matches[2]
        if (-not $Level) {
            switch ($matches[1]) {
                'FAILURE' { $Level = 'FAIL' }
                'WARNING' { $Level = 'WARN' }
                'INFO'    { $Level = 'INFO' }
                'SUCCESS' { $Level = 'INFO' }
            }
        }
    }
    if (-not $Level) { $Level = if ($Color -eq 'Yellow') { 'WARN' } else { 'NOTE' } }
    $tagColor = switch ($Level) { 'FAIL' { 'Red' } 'WARN' { 'Yellow' } 'INFO' { 'DarkGray' } default { 'Cyan' } }
    if ($script:MonitorAlertCounts.ContainsKey($Level)) {
        $script:MonitorAlertCounts[$Level]++
        Set-MonitorAreaState -Area (Get-MonitorArea -Category $Category -Message $text) -State $Level
    }

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Clear-MonitorStatusLine
    Write-Host ''
    Write-Host "  [$(Get-Date -Format 'HH:mm:ss')] " -NoNewline -ForegroundColor DarkGray
    Write-Host "[$Level]" -NoNewline -ForegroundColor $tagColor
    Write-ConsoleFindingText -Text " $text" -Indent '               ' -Color Gray
    Invoke-ConsoleRefresh
    try {
        Add-Content -LiteralPath $LogFile -Value "[$timestamp] [$Level] $text" -ErrorAction Stop
    } catch {
        $fallback = Join-Path $env:TEMP 'vultar_ror_security_events.log'
        try { Add-Content -LiteralPath $fallback -Value "[$timestamp] [$Level] $text" -ErrorAction SilentlyContinue } catch {}
    }
    if ($null -ne $script:MonitorEventLog) {
        $script:MonitorEventLog.Add("[$timestamp] [$Level] $text")
    }
}

$script:MonitorSeenKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

function Get-AlertDedupKey {
    param([string]$Category, [string]$Message)
    $k = $Message -replace '^(SUCCESS|FAILURE|WARNING|INFO):\s*', ''
    if ($Category -notin @('external','overlay','pshost','integrity')) {
        $k = $k -replace '\(PID[s]? [^\)]+\)', '(PID)' -replace '\bPID \d+', 'PID'
    }
    $k = $k -replace '\b\d{1,2}:\d{2}:\d{2}\b', 'TIME'
    $k = $k -replace '\[Entropy: [\d\.\-]+\]', '[Entropy]'
    $k = $k -replace '\s+', ' '
    return "$Category|$($k.Trim())"
}

function Register-MonitorBaseline {
    param([string]$Category, [string[]]$Lines)
    if ($Category -eq 'pshost') { return }
    foreach ($line in @($Lines)) {
        if ($line -match '^INFO: Roblox (memory-read-capable handle observed|process-access capability observed):') { continue }
        if ($line -like 'INFO: App file signatures:*') { continue }
        if ($line -match '^WARNING: (Private executable memory detected in |Possible manually mapped PE image detected in )') { continue }
        if ($line -match '^WARNING: (Roblox process-access capability observed|Overlay candidate overlapping Roblox detected|Roblox memory-read-capable handle observed|Capture-protected window detected|Overlay-style window candidate detected|Composition-style overlay candidate detected|Loaded module remains mapped in Roblox|Roblox mapped image backing file unavailable|Private executable memory detected in Roblox|Possible manually mapped PE image detected in Roblox|Roblox (private-memory scan incomplete|thread-start scan incomplete|thread start address|memory-region))') { continue }
        if ($line -and $line -notlike 'SUCCESS*' -and $line -notlike 'FAILURE*') {
            [void]$script:MonitorSeenKeys.Add((Get-AlertDedupKey -Category $Category -Message $line))
        }
    }
}

function Write-MonitorAlertOnce {
    param(
        [string]$Category,
        [string]$Message,
        [string]$LogFile,
        [string]$Level = '',
        [string]$Color = ''
    )
    $Message = ConvertTo-LiveMonitorMessage -Message $Message
    if ([string]::IsNullOrWhiteSpace($Message) -or $Message -match '^(True|False)$') { return }
    $key = Get-AlertDedupKey -Category $Category -Message $Message
    if (-not $script:MonitorSeenKeys.Add($key)) { return }
    $p = @{ Message = $Message; LogFile = $LogFile; Category = $Category }
    if ($Level) { $p.Level = $Level }
    if ($Color) { $p.Color = $Color }
    Write-MonitorAlert @p
}

function Get-MachineHwid {
    try {
        $mg = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid
        if ($mg) { return [string]$mg }
    } catch {}
    try {
        $cs = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
        if ($cs.UUID) { return [string]$cs.UUID }
    } catch {}
    return '00000000-0000-0000-0000-000000000000'
}

function Get-SilentRobloxAccountInfo {
    if ($null -ne $script:DetectedRobloxAccount) { return $script:DetectedRobloxAccount }
    $info = @{
        Username    = ''
        UserId      = ''
        ActivePlace = ''
    }
    try {
        try {
            $proc = Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($proc) {
                $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue
                if ($cim -and $cim.CommandLine) {
                    if ($cim.CommandLine -match '(?i)placeId%3D(\d+)|placeId=(\d+)') {
                        $info.ActivePlace = if ($matches[1]) { $matches[1] } else { $matches[2] }
                    }
                }
            }
        } catch {}

        $logDirs = @(
            (Join-Path $env:LOCALAPPDATA 'Roblox\logs'),
            (Join-Path $env:LOCALAPPDATA 'Bloxstrap\Logs'),
            (Join-Path $env:LOCALAPPDATA 'Fishstrap\Logs')
        )
        $logFiles = @()
        foreach ($d in $logDirs) {
            if (Test-Path -LiteralPath $d) {
                $logFiles += Get-ChildItem -LiteralPath $d -Filter '*.log' -File -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 8
            }
        }
        $logFiles = @($logFiles | Sort-Object LastWriteTime -Descending)

        $userId = $null
        $username = $null

        foreach ($f in $logFiles) {
            try {
                $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $reader = New-Object System.IO.StreamReader($fs)
                $content = $reader.ReadToEnd()
                $reader.Close()
                $fs.Close()

                if (-not $userId -and $content -match 'userid:(\d{4,12})') {
                    $userId = $matches[1]
                }
                if (-not $username -and $content -match 'Players\.([a-zA-Z0-9_]{3,20})\.(?:PlayerGui|PlayerScripts|Character)') {
                    $username = $matches[1]
                }
                if (-not $username -and $content -match '"userName"\s*:\s*"([a-zA-Z0-9_]{3,20})"') {
                    $username = $matches[1]
                }
                if (-not $info.ActivePlace -and $content -match '(?i)place\s*id[:\s=]+(\d{5,16})|place\s+(\d{5,16})|Joining\s+Game\s*\(([0-9]{5,16})') {
                    $info.ActivePlace = if ($matches[1]) { $matches[1] } elseif ($matches[2]) { $matches[2] } else { $matches[3] }
                }
                if ($userId -and $info.ActivePlace) { break }
            } catch {}
        }

        if ($userId) {
            $info.UserId = [string]$userId
            try {
                $resp = Invoke-RestMethod -Uri "https://users.roblox.com/v1/users/$userId" -Method Get -TimeoutSec 3 -ErrorAction Stop
                if ($resp.name) { $info.Username = [string]$resp.name }
            } catch {}
        }
        if (-not $info.Username -and $username) {
            $info.Username = $username
        }
    } catch {}
    $script:DetectedRobloxAccount = $info
    return $info
}

function Save-RoRStep1Report {
    param(
        [array]$Results,
        [int]$CheckTotal,
        [int]$PassCount,
        [int]$FailCount,
        [int]$WarnCount,
        [int]$SuccessRate,
        [int]$NotCheckedCount
    )

    $script:LastReportPath = $null
    try {
        $acc = Get-SilentRobloxAccountInfo
        $hwid = Get-MachineHwid
        $guid = [guid]::NewGuid().ToString('N')
        $reportFileName = "vultar_ror_system_check_$guid.txt"
        $utcTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        $rbxUserDisplay = if ($acc.Username -and $acc.UserId) {
            "$($acc.Username) (ID: $($acc.UserId))"
        } elseif ($acc.Username) {
            $acc.Username
        } else {
            "Not Detected"
        }
        $rbxPlaceDisplay = if ($acc.ActivePlace) {
            "$($acc.ActivePlace) (https://www.roblox.com/games/$($acc.ActivePlace))"
        } else {
            "None / Not In Game"
        }
        $reportTempPath = Join-Path $env:TEMP $reportFileName
        $downloadsDir = Join-Path $env:USERPROFILE 'Downloads'
        $reportDownloadsPath = if (Test-Path -LiteralPath $downloadsDir) { Join-Path $downloadsDir $reportFileName } else { $null }

        $reportLines = @()
        $reportLines += "================================================================================"
        $reportLines += "            Vultar & RoR v$($script:RoRVersion) - Step 1 System Check"
        $reportLines += "================================================================================"
        $reportLines += "Timestamp:    $utcTime UTC"
        $reportLines += "Host:         $env:COMPUTERNAME ($env:USERNAME)"
        $reportLines += "Machine HWID: $hwid"
        $reportLines += "Roblox User:  $rbxUserDisplay"
        $reportLines += "Active Place: $rbxPlaceDisplay"
        $reportLines += "Script code:  $(Get-ScriptCode)"
        $reportLines += "Summary:      $SuccessRate% Pass Rate ($PassCount clean, $FailCount fail, $WarnCount warn, $NotCheckedCount not checked, $CheckTotal sections)"
        $reportLines += "================================================================================"
        $reportLines += ""
        $reportLines += "--- SUMMARY ---"
        $reportLines += "--------------------------------------------------------------------------------"
        foreach ($r in $Results) {
            $s = $r.Summary
            $counts = @()
            if ($s.Fail -gt 0) { $counts += "$($s.Fail) fail" }
            if ($s.Warn -gt 0) { $counts += "$($s.Warn) warn" }
            if ($s.Info -gt 0) { $counts += "$($s.Info) info" }
            $countText = ''
            if ($counts.Count -gt 0) { $countText = '  (' + ($counts -join ', ') + ')' }
            $namePad = ('{0,-33}' -f $r.Name)
            $reportLines += "$namePad [$($s.Status)]$countText"
        }
        $reportLines += "--------------------------------------------------------------------------------"
        $reportLines += ""
        $reportLines += "--- DETAILS ---"
        $reportLines += "--------------------------------------------------------------------------------"
        $reportLines += ""
        foreach ($r in $Results) {
            if ($r.Summary.Status -eq 'PASS' -and $r.Summary.Info -eq 0) { continue }
            $reportLines += "$($r.Name) [$($r.Summary.Status)]"
            foreach ($l in @($r.Lines)) {
                $tag = 'NOTE'; $t = $l
                if ($l -match '(?s)^(SUCCESS|FAILURE|WARNING|INFO):\s*(.*)$') {
                    $t = $matches[2]
                    switch ($matches[1]) {
                        'SUCCESS' { $tag = 'PASS' }
                        'FAILURE' { $tag = 'FAIL' }
                        'WARNING' { $tag = 'WARN' }
                        'INFO'    { $tag = 'INFO' }
                    }
                }
                $reportLines += "  [$tag] $t"
            }
            $reportLines += ""
        }
        $reportLines += "================================================================================"
        $reportLines += "End of Step 1 System Check"
        $reportLines += "================================================================================"

        $fullReportText = $reportLines -join "`r`n"
        [System.IO.File]::WriteAllText($reportTempPath, $fullReportText, [System.Text.Encoding]::UTF8)
        $script:LastReportPath = $reportTempPath
        if ($reportDownloadsPath) {
            try { [System.IO.File]::WriteAllText($reportDownloadsPath, $fullReportText, [System.Text.Encoding]::UTF8); $script:LastReportPath = $reportDownloadsPath } catch {}
        }
    } catch { Write-Host "  [WARN] The report could not be written: $($_.Exception.Message)" -ForegroundColor Yellow }
    Show-ReportCode -Path $script:LastReportPath
    if ($script:LastReportPath) { $script:Step1ReportCode = Get-ReportCode -Path $script:LastReportPath }
}

function Save-RoRStep3Report {
    param(
        [TimeSpan]$Duration,
        [int]$FailCount,
        [int]$WarnCount,
        [int]$InfoCount,
        [string]$LogFile
    )

    $script:LastReportPath = $null
    try {
        $acc = Get-SilentRobloxAccountInfo
        $durStr = '{0:hh\:mm\:ss}' -f $Duration
        $hwid = Get-MachineHwid
        $guid3 = [guid]::NewGuid().ToString('N')
        $monFileName = "vultar_ror_live_monitor_$guid3.txt"
        $utcTime3 = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        $rbxUserDisplay3 = if ($acc.Username -and $acc.UserId) {
            "$($acc.Username) (ID: $($acc.UserId))"
        } elseif ($acc.Username) {
            $acc.Username
        } else {
            "Not Detected"
        }
        $rbxPlaceDisplay3 = if ($acc.ActivePlace) {
            "$($acc.ActivePlace) (https://www.roblox.com/games/$($acc.ActivePlace))"
        } else {
            "None / Not In Game"
        }
        $monTempPath = Join-Path $env:TEMP $monFileName
        $downloadsDir = Join-Path $env:USERPROFILE 'Downloads'
        $monDownloadsPath = if (Test-Path -LiteralPath $downloadsDir) { Join-Path $downloadsDir $monFileName } else { $null }

        $monLines = @()
        $monLines += "================================================================================"
        $monLines += "            Vultar & RoR v$($script:RoRVersion) - Step 3 Live Monitor"
        $monLines += "================================================================================"
        $monLines += "Timestamp:    $utcTime3 UTC"
        $monLines += "Host:         $env:COMPUTERNAME ($env:USERNAME)"
        $monLines += "Machine HWID: $hwid"
        $monLines += "Roblox User:  $rbxUserDisplay3"
        $monLines += "Active Place: $rbxPlaceDisplay3"
        $monLines += "Script code:  $(Get-ScriptCode)"
        $monLines += "Roblox open:  $('{0:hh\:mm\:ss}' -f [TimeSpan]::FromMilliseconds($script:RobloxSeenMilliseconds)) of $durStr"
        $monLines += "Step 1 code:  $script:Step1ReportCode"
        $monLines += "Summary:      Duration $durStr ($FailCount Fail, $WarnCount Warn, $InfoCount Info)"
        $monLines += "================================================================================"
        $monLines += ""
        $monLines += "--- SUMMARY ---"
        $monLines += "--------------------------------------------------------------------------------"
        foreach ($area in $script:MonitorAreaOrder) {
            $monLines += ('{0,-33} [{1}]' -f $area, (Get-MonitorAreaStatus -Area $area))
        }
        if ($script:MonitorAreas.ContainsKey('Other') -and ($script:MonitorAreas['Other'].Fail + $script:MonitorAreas['Other'].Warn) -gt 0) { $monLines += ('{0,-33} [{1}]' -f 'Other', (Get-MonitorAreaStatus -Area 'Other')) }
        $monLines += ''
        $monLines += 'PASS = checked, nothing found. PARTIAL = some checks did not finish. NOT CHECKED = never ran.'
        $monLines += 'Warnings already listed in Step 1 are not repeated here.'
        $monLines += "--------------------------------------------------------------------------------"
        $monLines += ""
        $monLines += "--- DETAILS ---"
        $monLines += "--------------------------------------------------------------------------------"
        $monLines += ""
        if ($null -ne $script:MonitorEventLog -and $script:MonitorEventLog.Count -gt 0) {
            foreach ($entry in $script:MonitorEventLog) {
                $monLines += "  $entry"
            }
        } elseif (Test-Path -LiteralPath $LogFile) {
            try {
                $fileContent = Get-Content -LiteralPath $LogFile -ErrorAction SilentlyContinue
                foreach ($entry in $fileContent) { $monLines += "  $entry" }
            } catch {}
        } else {
            $monLines += "  No events recorded."
        }
        $monLines += ""
        $monLines += "================================================================================"
        $monLines += "End of Step 3 Live Monitor"
        $monLines += "================================================================================"

        $fullMonText = $monLines -join "`r`n"
        [System.IO.File]::WriteAllText($monTempPath, $fullMonText, [System.Text.Encoding]::UTF8)
        $script:LastReportPath = $monTempPath
        if ($monDownloadsPath) {
            try { [System.IO.File]::WriteAllText($monDownloadsPath, $fullMonText, [System.Text.Encoding]::UTF8); $script:LastReportPath = $monDownloadsPath } catch {}
        }
    } catch { Write-Host "  [WARN] The report could not be written: $($_.Exception.Message)" -ForegroundColor Yellow }
    Show-ReportCode -Path $script:LastReportPath
}

function Disable-ConsoleQuickEdit {
    try {
        if (-not ('RoR.RoRConsoleApi' -as [type])) {
            Add-Type -Namespace RoR -Name RoRConsoleApi -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@ -ErrorAction Stop
        }

        $stdin = [RoR.RoRConsoleApi]::GetStdHandle(-10)
        [uint32]$mode = 0
        if (-not [RoR.RoRConsoleApi]::GetConsoleMode($stdin, [ref]$mode)) { return }

        $mode = ($mode -bor 0x0080) -band (-bnot 0x0040) -band (-bnot 0x0020) -band (-bnot 0x0010)
        [void][RoR.RoRConsoleApi]::SetConsoleMode($stdin, $mode)
    } catch {}
}

Disable-ConsoleQuickEdit
Invoke-ConsoleRefresh

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Open-LocalMachineRegistryKey {
    param([string]$SubKeyPath)

    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64
        )
        if ([string]::IsNullOrWhiteSpace($SubKeyPath)) { return $base }
        return $base.OpenSubKey($SubKeyPath)
    } catch {
        return $null
    }
}

function Add-RegistryKeyFingerprint {
    param(
        [Microsoft.Win32.RegistryKey]$Key,
        [string]$Prefix,
        [System.Collections.Generic.List[string]]$Parts
    )

    foreach ($name in $Key.GetValueNames()) {
        $raw = $Key.GetValue($name)
        if ($null -eq $raw) {
            $Parts.Add("$Prefix|$name=")
        } elseif ($raw -is [byte[]]) {
            $Parts.Add("$Prefix|$name=0x$([BitConverter]::ToString($raw).Replace('-', ''))")
        } else {
            $Parts.Add("$Prefix|$name=$raw")
        }
    }

    foreach ($subName in $Key.GetSubKeyNames()) {
        $subKey = $Key.OpenSubKey($subName)
        if ($subKey) {
            Add-RegistryKeyFingerprint -Key $subKey -Prefix "$Prefix\$subName" -Parts $Parts
            $subKey.Close()
        } else {
            $Parts.Add("$Prefix\$subName=<missing>")
        }
    }
}

Write-Host ''
Write-Host '  ==========================================' -ForegroundColor Cyan
Write-Host '       Vultar & RoR Recording Check   ' -ForegroundColor Cyan
Write-Host '  ==========================================' -ForegroundColor Cyan
Write-Host ''
Write-Host "   Vultar & RoR v$($script:RoRVersion)" -ForegroundColor White
Write-Host '   1. System check   2. Process Explorer   3. Live monitor' -ForegroundColor DarkGray
Write-Host ''
if (-not (Test-Admin)) {
    Write-Host '  [FAIL] Not running as Administrator. The result will be incomplete and marked as failed.' -ForegroundColor Red
    Write-Host '         Close this window, open Windows PowerShell with "Run as administrator" and start again.' -ForegroundColor Yellow
    Write-Host ''
}

function Invoke-ToolDownload {
    param(
        [string]$Url,
        [string]$ZipPath,
        [string]$DestDir
    )

    if (-not $Url -or -not $ZipPath -or -not $DestDir) { return $false }

    try {
        $zipParent = Split-Path $ZipPath -Parent
        if ($zipParent -and -not (Test-Path $zipParent)) {
            New-Item -ItemType Directory -Path $zipParent -Force | Out-Null
        }
        if (-not (Test-Path $DestDir)) {
            New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
        }

        if (Test-Path -LiteralPath $ZipPath) {
            Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue
        }

        $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
        } catch {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }

        $downloaded = $false
        try {
            foreach ($attempt in 1..2) {
                try {
                    Microsoft.PowerShell.Utility\Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing -TimeoutSec 15 `
                        -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' | Out-Null
                    if ((Test-Path -LiteralPath $ZipPath) -and ((Get-Item -LiteralPath $ZipPath).Length -gt 1024)) {
                        $downloaded = $true
                        break
                    }
                } catch {
                    try {
                        $wc = New-Object System.Net.WebClient
                        $wc.Headers.Add('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
                        $wc.DownloadFile($Url, $ZipPath)
                        if ((Test-Path -LiteralPath $ZipPath) -and ((Get-Item -LiteralPath $ZipPath).Length -gt 1024)) {
                            $downloaded = $true
                            break
                        }
                    } catch {}
                    if ($attempt -eq 2) { break }
                    Start-Sleep -Seconds 1
                }
            }
        } finally {
            [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
        }

        if (-not $downloaded) { return $false }

        Expand-Archive -Path $ZipPath -DestinationPath $DestDir -Force
        return $true
    } catch {
        return $false
    }
}

function Resolve-ToolExecutable {
    param(
        [string]$DestDir,
        [string]$ExeName,
        [string[]]$FallbackNames = @()
    )

    foreach ($name in @($ExeName) + @($FallbackNames)) {
        $direct = Join-Path $DestDir $name
        if (Test-Path -LiteralPath $direct) { return $direct }
    }

    foreach ($name in @($ExeName) + @($FallbackNames)) {
        $found = Get-ChildItem -Path $DestDir -Filter $name -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { return $found.FullName }
    }

    return $null
}

function Start-RoRExternalTool {
    param(
        [string]$Name,
        [string]$Url,
        [string]$ZipPath,
        [string]$DestDir,
        [string]$ExeName,
        [string[]]$FallbackExeNames = @(),
        [string[]]$StartArguments = @(),
        [string[]]$KillProcessNames = @(),
        [switch]$Wait,
        [switch]$RandomName,
        [ValidateSet('Normal', 'Maximized')]
        [string]$WindowStyle = 'Normal'
    )

    $exe = $null
    $persistentToolsDir = Join-Path $env:LOCALAPPDATA 'Spetzware\Tools'
    if (-not (Test-Path $persistentToolsDir)) {
        try { New-Item -ItemType Directory -Path $persistentToolsDir -Force | Out-Null } catch {}
    }

    foreach ($candidate in @($ExeName) + @($FallbackExeNames)) {
        $cachedPath = Join-Path $persistentToolsDir $candidate
        if (Test-Path -LiteralPath $cachedPath) {
            if (Test-SignedMicrosoftFile -Path $cachedPath) {
                $exe = $cachedPath
                break
            }
        }
    }

    if (-not $exe) {
        $localSearchPaths = @(
            $DestDir,
            $env:TEMP,
            (Join-Path $HOME 'Downloads'),
            (Join-Path $HOME 'Desktop'),
            "$env:SystemRoot\System32"
        )
        foreach ($dir in $localSearchPaths) {
            if (-not (Test-Path $dir)) { continue }
            foreach ($candidate in @($ExeName) + @($FallbackExeNames)) {
                $found = Join-Path $dir $candidate
                if (Test-Path -LiteralPath $found) {
                    if (Test-SignedMicrosoftFile -Path $found) {
                        $exe = $found
                        try { Copy-Item -LiteralPath $found -Destination (Join-Path $persistentToolsDir $candidate) -Force } catch {}
                        break
                    }
                }
            }
            if ($exe) { break }
        }
    }

    if (-not $exe) {
        Write-Host "  Preparing $Name..." -ForegroundColor DarkGray
        if (Invoke-ToolDownload -Url $Url -ZipPath $ZipPath -DestDir $DestDir) {
            $downloadedExe = Resolve-ToolExecutable -DestDir $DestDir -ExeName $ExeName -FallbackNames $FallbackExeNames
            if ($downloadedExe -and (Test-SignedMicrosoftFile -Path $downloadedExe)) {
                $exe = $downloadedExe
                try { Copy-Item -LiteralPath $exe -Destination (Join-Path $persistentToolsDir (Split-Path -Leaf $exe)) -Force } catch {}
            } elseif ($downloadedExe) {
                Write-Host "  WARNING: $Name was not launched because its Microsoft signature could not be verified." -ForegroundColor Yellow
                return $false
            }
        }
    }

    if (-not $exe) {
        Write-Host "  INFO: $Name unavailable (network blocked or offline). Skipping to Step 3..." -ForegroundColor Yellow
        return $false
    }

    if ($RandomName) {
        if ((Split-Path -Leaf $exe) -inotmatch '64') { Write-Host "  WARNING: Only the 32-bit $Name was found. It starts procexp64.exe, which a cheat can hide from." -ForegroundColor Yellow }
        try {
            $plainName = [Guid]::NewGuid().ToString('N').Substring(0, 10) + '.exe'
            [void][IO.Directory]::CreateDirectory($DestDir)
            $renamed = Join-Path $DestDir $plainName
            [IO.File]::Copy($exe, $renamed, $true)
            if (-not (Test-SignedMicrosoftFile -Path $renamed)) { throw 'the copy could not be verified' }
            $exe = $renamed
            $script:OwnViewerNames = @($script:OwnViewerNames) + $plainName
            Write-Host "  $Name runs under the random name $plainName, so a cheat cannot recognise it and hide." -ForegroundColor Gray
        } catch {
            Write-Host "  WARNING: $Name could not be renamed ($($_.Exception.Message)). Programs that hide from it may be missing in the list." -ForegroundColor Yellow
        }
    }

    try {
        $startParams = @{
            FilePath    = $exe
            WindowStyle = $WindowStyle
            PassThru    = $true
            ErrorAction = 'Stop'
        }
        if ($StartArguments.Count -gt 0) { $startParams['ArgumentList'] = $StartArguments }

        $proc = Start-Process @startParams
        return $true
    } catch {
        Write-Host "  WARNING: $Name failed to start: $($_.Exception.Message)" -ForegroundColor Yellow
        return $false
    }
}

$script:RoRModuleState = @{}
$script:DefenderAvailable = $false

function Initialize-RoRModules {
    $results = @()

    $moduleSpecs = @(
        @{ Name = 'Microsoft.PowerShell.Management'; Required = $true;  Label = 'PowerShell Management' },
        @{ Name = 'Microsoft.PowerShell.Utility';    Required = $true;  Label = 'PowerShell Utility' },
        @{ Name = 'Microsoft.PowerShell.Security';   Required = $true;  Label = 'PowerShell Security' },
        @{ Name = 'CimCmdlets';                      Required = $true;  Label = 'CIM cmdlets' },
        @{ Name = 'ScheduledTasks';                  Required = $true;  Label = 'Scheduled Tasks' },
        @{ Name = 'Defender';                        Required = $true;  Label = 'Windows Defender' },
        @{ Name = 'Microsoft.PowerShell.Operation.Validation'; Required = $false; Label = 'Operation.Validation' },
        @{ Name = 'PackageManagement';               Required = $false; Label = 'PackageManagement' },
        @{ Name = 'PowerShellGet';                   Required = $false; Label = 'PowerShellGet' },
        @{ Name = 'PSReadLine';                      Required = $false; Label = 'PSReadLine' },
        @{ Name = 'Pester';                          Required = $false; Label = 'Pester' }
    )

    foreach ($spec in $moduleSpecs) {
        $name = $spec.Name
        $required = [bool]$spec.Required
        $label = $spec.Label
        $available = @()

        try {
            $available = @(Microsoft.PowerShell.Core\Get-Module -ListAvailable -Name $name -ErrorAction SilentlyContinue)
        } catch {}

        if ($available.Count -eq 0) {
            $script:RoRModuleState[$name] = $false
            if ($required) {
                $results += "FAILURE: Required module unavailable -> $label ($name)"
            } else {
                $results += "INFO: Optional module not installed -> $label ($name)"
            }
            continue
        }

        try {
            Microsoft.PowerShell.Core\Import-Module -Name $name -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
        } catch {
            $script:RoRModuleState[$name] = $false
            if ($required) {
                $results += "FAILURE: Required module could not be imported -> $label ($name)"
            } else {
                $results += "WARNING: Optional module could not be imported -> $label ($name)"
            }
            continue
        }

        if (Microsoft.PowerShell.Core\Get-Module -Name $name -ErrorAction SilentlyContinue) {
            $script:RoRModuleState[$name] = $true
            $results += "SUCCESS: Module available -> $label"
        } else {
            $script:RoRModuleState[$name] = $false
            if ($required) {
                $results += "FAILURE: Required module did not load -> $label ($name)"
            } else {
                $results += "WARNING: Optional module did not load -> $label ($name)"
            }
        }
    }

    $script:DefenderAvailable = $false
    if ($script:RoRModuleState.ContainsKey('Defender') -and $script:RoRModuleState['Defender']) {
        $defenderCommands = @('Get-MpComputerStatus', 'Get-MpPreference', 'Get-MpThreat')
        $missing = @()
        foreach ($commandName in $defenderCommands) {
            if (-not (Microsoft.PowerShell.Core\Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
                $missing += $commandName
            }
        }
        if ($missing.Count -eq 0) {
            $script:DefenderAvailable = $true
            $results += 'SUCCESS: Windows Defender cmdlets available'
        } else {
            $results += "FAILURE: Defender module loaded but cmdlets unavailable -> $($missing -join ', ')"
        }
    }

    return $results
}

function Get-DefenderEvidenceValue {
    param($Object,[string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Test-DefenderEvidenceProperty {
    param($Object,[string]$Name)
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) { return $Object.Contains($Name) }
    return ($null -ne $Object.PSObject.Properties[$Name])
}

function Get-DefenderProviderSnapshot {
    param([ValidateSet('MSFT_MpPreference','MSFT_MpThreat','MSFT_MpThreatDetection')][string]$ClassName)
    try {
        $data = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\Defender' -ClassName $ClassName -OperationTimeoutSec 6 -ErrorAction Stop)
        if ($ClassName -eq 'MSFT_MpPreference' -and $data.Count -ne 1) {
            return @{ Data=@(); Incomplete=$true; Note='Defender preference provider did not return one configuration object' }
        }
        return @{ Data=$data; Incomplete=$false; Note='' }
    } catch {
        return @{ Data=@(); Incomplete=$true; Note="$ClassName could not be read (provider unavailable, access denied, or operation timeout)" }
    }
}

function Get-DefenderRegistryViews {
    if ([Environment]::Is64BitOperatingSystem) { return @('Registry64','Registry32') }
    return @('Registry32')
}

function Read-DefenderRegistryEvidence {
    param([string]$SubKeyPath,[ValidateSet('Registry64','Registry32')][string]$View)
    $base=$null; $key=$null; $values=@(); $notes=@(); $exists=$false
    try {
        $registryView=[Microsoft.Win32.RegistryView]([Enum]::Parse([Microsoft.Win32.RegistryView],$View))
        $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$registryView)
        $key=$base.OpenSubKey($SubKeyPath,$false)
        if ($null -eq $key) { return @{ Exists=$false; Values=@(); Incomplete=$false; Notes=@() } }
        $exists=$true
        foreach ($name in $key.GetValueNames()) {
            try {
                $value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $values += @{ Name=[string]$name; Value=$value; Kind=[string]$key.GetValueKind($name) }
            } catch { $notes += "HKLM\$SubKeyPath ($View): a registry value could not be read" }
        }
    } catch { $notes += "HKLM\$SubKeyPath ($View) could not be inspected (access denied or registry unavailable)" }
    finally { if ($key) { $key.Close() }; if ($base) { $base.Close() } }
    return @{ Exists=$exists; Values=$values; Incomplete=($notes.Count -gt 0); Notes=$notes }
}

function Get-DefenderExclusionSnapshot {
    $records=@{}; $notes=@(); $incomplete=$false
    $types=@(
        @{ Type='Path'; Property='ExclusionPath'; Registry='Paths' },
        @{ Type='Process'; Property='ExclusionProcess'; Registry='Processes' },
        @{ Type='Extension'; Property='ExclusionExtension'; Registry='Extensions' },
        @{ Type='IP address'; Property='ExclusionIpAddress'; Registry='IpAddresses' }
    )
    $prefsResult=Get-DefenderProviderSnapshot -ClassName 'MSFT_MpPreference'
    if ($prefsResult.Incomplete) { $incomplete=$true; $notes += $prefsResult.Note }
    else {
        $prefs=@($prefsResult.Data)[0]
        foreach ($type in $types) {
            if (-not (Test-DefenderEvidenceProperty $prefs $type.Property)) {
                $incomplete=$true; $notes += "Preference field $($type.Property) is unavailable; registry evidence is still inspected"
                continue
            }
            foreach ($raw in @(Get-DefenderEvidenceValue $prefs $type.Property)) {
                $value=[string]$raw
                if ([string]::IsNullOrWhiteSpace($value)) { continue }
                if ($value -match '(?i)^N/A:|Must be an administrator|Access is denied') {
                    $incomplete=$true; $notes += "Preference field $($type.Property) was hidden or inaccessible"; continue
                }
                $id="$($type.Type)|$value"
                if (-not $records.ContainsKey($id)) { $records[$id]=@{ Type=$type.Type; Value=$value; Sources=@() } }
                $records[$id].Sources += 'Defender effective preferences'
            }
        }
    }
    foreach ($view in @(Get-DefenderRegistryViews)) {
        foreach ($root in @('SOFTWARE\Microsoft\Windows Defender','SOFTWARE\Policies\Microsoft\Windows Defender')) {
            $visibility=Read-DefenderRegistryEvidence -SubKeyPath $root -View $view
            if ($visibility.Incomplete) { $incomplete=$true; $notes += $visibility.Notes }
            foreach ($setting in @($visibility.Values)) {
                if ($setting.Name -notin @('HideExclusionsFromLocalAdmins','HideExclusionsFromLocalUsers')) { continue }
                [long]$hidden=0
                if ([long]::TryParse([string]$setting.Value,[ref]$hidden) -and $hidden -eq 1) {
                    $incomplete=$true
                    $notes += "Exclusion visibility policy $($setting.Name)=1 is present; the complete effective list cannot be guaranteed"
                }
            }
            foreach ($type in $types) {
                $path="$root\Exclusions\$($type.Registry)"
                $registry=Read-DefenderRegistryEvidence -SubKeyPath $path -View $view
                if ($registry.Incomplete) { $incomplete=$true; $notes += $registry.Notes }
                foreach ($setting in @($registry.Values)) {
                    $value=[string]$setting.Name
                    if ([string]::IsNullOrWhiteSpace($value)) { continue }
                    $id="$($type.Type)|$value"
                    if (-not $records.ContainsKey($id)) { $records[$id]=@{ Type=$type.Type; Value=$value; Sources=@() } }
                    $records[$id].Sources += "HKLM\$path ($view)"
                }
            }
        }
    }
    $details=@($records.Values | Sort-Object Type,Value)
    foreach ($record in $details) { $record.Sources=@($record.Sources | Select-Object -Unique) }
    $entries=@($details | ForEach-Object { $_.Value } | Sort-Object -Unique)
    return @{ Entries=$entries; Details=$details; Incomplete=$incomplete; Notes=@($notes | Where-Object { $_ } | Select-Object -Unique) }
}

function Test-DefenderAllowAction {
    param($Action)
    [long]$number=0
    return (([long]::TryParse([string]$Action,[ref]$number) -and $number -eq 6) -or ([string]$Action -match '^\s*(?:Allow|0x0*6)\s*$'))
}

function Get-DefenderAllowedThreatSnapshot {
    $records=@{}; $notes=@(); $incomplete=$false
    $prefsResult=Get-DefenderProviderSnapshot -ClassName 'MSFT_MpPreference'
    if ($prefsResult.Incomplete) { $incomplete=$true; $notes += $prefsResult.Note }
    else {
        $prefs=@($prefsResult.Data)[0]
        if (-not (Test-DefenderEvidenceProperty $prefs 'ThreatIDDefaultAction_Ids') -or -not (Test-DefenderEvidenceProperty $prefs 'ThreatIDDefaultAction_Actions')) {
            $incomplete=$true; $notes += 'Threat ID/action preference fields are unavailable'
        } else {
            $ids=@(Get-DefenderEvidenceValue $prefs 'ThreatIDDefaultAction_Ids')
            $actions=@(Get-DefenderEvidenceValue $prefs 'ThreatIDDefaultAction_Actions')
            if ($ids.Count -ne $actions.Count) { $incomplete=$true; $notes += 'Threat ID/action preference arrays have different lengths' }
            for ($index=0;$index -lt [math]::Min($ids.Count,$actions.Count);$index++) {
                if (-not (Test-DefenderAllowAction $actions[$index])) { continue }
                [long]$threatId=0
                if (-not [long]::TryParse([string]$ids[$index],[ref]$threatId) -or $threatId -le 0) { $incomplete=$true; $notes += 'An Allow action has an invalid threat ID'; continue }
                $id="Override|$threatId"
                if (-not $records.ContainsKey($id)) { $records[$id]=@{ Kind='Allow override'; ThreatID=$threatId; Name=''; Resources=''; Sources=@() } }
                $records[$id].Sources += 'Defender effective preferences (action 6/Allow)'
            }
        }
        foreach ($severity in @('LowThreatDefaultAction','ModerateThreatDefaultAction','HighThreatDefaultAction','SevereThreatDefaultAction','UnknownThreatDefaultAction')) {
            if (Test-DefenderAllowAction (Get-DefenderEvidenceValue $prefs $severity)) {
                $records["Severity|$severity"]=@{ Kind="Severity Allow policy ($severity)"; ThreatID=0; Name=''; Resources=''; Sources=@('Defender effective preferences (action 6/Allow)') }
            }
        }
    }
    foreach ($view in @(Get-DefenderRegistryViews)) {
        foreach ($root in @('SOFTWARE\Microsoft\Windows Defender\Threats','SOFTWARE\Policies\Microsoft\Windows Defender\Threats')) {
            foreach ($category in @('ThreatIdDefaultAction','ThreatSeverityDefaultAction')) {
                $path="$root\$category"
                $registry=Read-DefenderRegistryEvidence -SubKeyPath $path -View $view
                if ($registry.Incomplete) { $incomplete=$true; $notes += $registry.Notes }
                foreach ($setting in @($registry.Values)) {
                    if (-not (Test-DefenderAllowAction $setting.Value)) { continue }
                    [long]$number=0
                    if (-not [long]::TryParse([string]$setting.Name,[ref]$number) -or $number -lt 0 -or ($category -eq 'ThreatIdDefaultAction' -and $number -eq 0)) { $incomplete=$true; $notes += "An Allow action at HKLM\$path has an invalid numeric ID"; continue }
                    $id=if ($category -eq 'ThreatIdDefaultAction') { "Override|$number" } else { "SeverityRegistry|$number" }
                    $kind=if ($category -eq 'ThreatIdDefaultAction') { 'Allow override' } else { "Severity Allow policy (level $number)" }
                    if (-not $records.ContainsKey($id)) { $records[$id]=@{ Kind=$kind; ThreatID=$(if ($category -eq 'ThreatIdDefaultAction') { $number } else { 0 }); Name=''; Resources=''; Sources=@() } }
                    $records[$id].Sources += "HKLM\$path ($view), action 6/Allow"
                }
            }
        }
    }
    $detections=Get-DefenderProviderSnapshot -ClassName 'MSFT_MpThreatDetection'
    if ($detections.Incomplete) { $incomplete=$true; $notes += $detections.Note }
    else {
        foreach ($detection in @($detections.Data)) {
            [long]$status=0; [long]$execution=0; [long]$threatId=0
            $statusKnown=[long]::TryParse([string](Get-DefenderEvidenceValue $detection 'ThreatStatusID'),[ref]$status)
            $executionKnown=[long]::TryParse([string](Get-DefenderEvidenceValue $detection 'CurrentThreatExecutionStatusID'),[ref]$execution)
            if (-not $statusKnown -or -not $executionKnown) {
                $incomplete=$true; $notes += 'A Defender detection record has incomplete or unreadable status metadata'
            }
            $allowStatus = $status -eq 5 -or $execution -eq 2
            $cleaningAction = Get-DefenderEvidenceValue $detection 'CleaningActionID'
            $actionSucceeded = Get-DefenderEvidenceValue $detection 'ActionSuccess'
            $successfulAllow = (Test-DefenderAllowAction $cleaningAction) -and ($actionSucceeded -is [bool]) -and $actionSucceeded
            if (-not ($allowStatus -or $successfulAllow)) { continue }
            if (-not [long]::TryParse([string](Get-DefenderEvidenceValue $detection 'ThreatID'),[ref]$threatId) -or $threatId -le 0) {
                $incomplete=$true; $notes += 'An allowed detection record has an invalid threat ID'; continue
            }
            $resources=(@(Get-DefenderEvidenceValue $detection 'Resources') -join ', ')
            $id="Detection|$threatId|$resources"
            $kind = if ($status -eq 5) { 'Detection record reports Allowed status (5)' }
                elseif ($execution -eq 2) { "Detection record reports Allowed execution (2), threat status $status" }
                else { 'Detection history records a successful Allow action' }
            if (-not $records.ContainsKey($id) -or ($records[$id].Historical -and $allowStatus)) {
                $records[$id] = @{ Kind=$kind; ThreatID=$threatId; Name=''; Resources=$resources; Sources=@('Defender threat detection provider'); Historical=(-not $allowStatus) }
            }
        }
    }
    if (@($records.Values | Where-Object { $_.ThreatID -gt 0 }).Count -gt 0) {
        $threats=Get-DefenderProviderSnapshot -ClassName 'MSFT_MpThreat'
        if (-not $threats.Incomplete) {
            $names=@{}
            foreach ($threat in @($threats.Data)) {
                $name=[string](Get-DefenderEvidenceValue $threat 'ThreatName')
                $id=[string](Get-DefenderEvidenceValue $threat 'ThreatID')
                if ($id -and $name) { $names[$id]=$name }
            }
            foreach ($record in $records.Values) { if ($names.ContainsKey([string]$record.ThreatID)) { $record.Name=$names[[string]$record.ThreatID] } }
        }
    }
    $details=@($records.Values | Sort-Object Kind,ThreatID,Resources)
    $entries=@()
    $historyEntries=@()
    foreach ($record in $details) {
        $record.Sources=@($record.Sources | Select-Object -Unique)
        $label=$record.Kind
        if ($record.ThreatID -gt 0) { $label += ": ThreatID $($record.ThreatID)" }
        if ($record.Name) { $label += " [$($record.Name)]" }
        if ($record.Resources) { $label += " -> $($record.Resources)" }
        $label += " (source: $($record.Sources -join '; '))"
        if ($record.Historical) { $historyEntries += $label }
        else { $entries += $label }
    }
    return @{ Entries=$entries; HistoryEntries=$historyEntries; Details=$details; Incomplete=$incomplete; Notes=@($notes | Where-Object { $_ } | Select-Object -Unique) }
}

$script:DefenderExclusionsRegRoots = @(
    'SOFTWARE\Microsoft\Windows Defender\Exclusions',
    'SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
)
$script:DefenderThreatsRegRoots = @(
    'SOFTWARE\Microsoft\Windows Defender\Threats',
    'SOFTWARE\Policies\Microsoft\Windows Defender\Threats'
)
$script:DefenderThreatsSystemSubkeys = @(
    'ThreatSeverityDefaultAction',
    'ThreatIDDefaultAction',
    'ThreatTypeDefaultAction'
)

function Get-RegistrySubtreeFingerprint {
    param([string]$RelativePath)

    $parts = New-Object 'System.Collections.Generic.List[string]'

    try {
        $root = Open-LocalMachineRegistryKey -SubKeyPath $RelativePath
        if (-not $root) { return 'MISSING' }
        Add-RegistryKeyFingerprint -Key $root -Prefix $RelativePath -Parts $parts
        $root.Close()
    } catch {
        return 'ERROR'
    }

    if ($parts.Count -eq 0) { return 'EMPTY' }
    return ($parts | Sort-Object) -join '|'
}

function Get-DefenderRegistryMonitorLabels {
    $labels = @{}
    foreach ($root in $script:DefenderExclusionsRegRoots) {
        $labels[$root] = "Defender Exclusions registry ($root)"
    }
    foreach ($root in $script:DefenderThreatsRegRoots) {
        $labels[$root] = "Defender Threats registry ($root)"
    }
    return $labels
}

function Get-DefenderRegistryFingerprints {
    $fps = @{}
    foreach ($root in ($script:DefenderExclusionsRegRoots + $script:DefenderThreatsRegRoots)) {
        $fps[$root] = Get-RegistrySubtreeFingerprint -RelativePath $root
    }
    return $fps
}

function Get-DefenderStatusAlerts {
    $alerts = @()

    if (-not $script:DefenderAvailable) {
        $alerts += 'WARNING: Windows Defender PowerShell module/cmdlets unavailable'
        return $alerts
    }

    try {
        $def = Defender\Get-MpComputerStatus -ErrorAction Stop
        if (-not $def.RealTimeProtectionEnabled) {
            $alerts += 'FAILURE: Real-time protection disabled'
        }
        if (-not $def.IsTamperProtected) {
            $alerts += 'WARNING: Tamper protection disabled'
        }
    } catch {
        $alerts += 'WARNING: Defender status unavailable'
    }

    foreach ($disableKey in @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    )) {
        try {
            $disabled = Get-ItemPropertyValue -Path $disableKey -Name 'DisableAntiSpyware' -ErrorAction Stop
            if ($disabled -eq 1) { $alerts += 'FAILURE: DisableAntiSpyware active' }
        } catch {}
    }

    return $alerts
}

$script:CorePowerShellModules = @(
    'Microsoft.PowerShell.Archive',
    'Microsoft.PowerShell.Diagnostics',
    'Microsoft.PowerShell.Host',
    'Microsoft.PowerShell.LocalAccounts',
    'Microsoft.PowerShell.Management',
    'Microsoft.PowerShell.Security',
    'Microsoft.PowerShell.Utility',
    'Microsoft.PowerShell.Operation.Validation',
    'PackageManagement',
    'PowerShellGet',
    'PSReadLine'
)

$script:MicrosoftCodeSigningRoots = @(
    '3B1EFD3A66EA28B16697394703A72CA340A05BD5',
    '8F43288AD272F3103B6FB1428485EA3014C0BCFE',
    'CDD4EEAE6000AC7F40C3802C171E30148030C072',
    'A43489159A520F0D93D032CCAF37E7FE20A8B419',
    '7F88CD7223F3C813818C994614A89C99FA3B5247',
    '73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74',
    '999A64C37FF47D9FAB95F14769891460EEC4C3C5',
    '06F1AA330B927B753A40E68CDF22E34BCBEF3352',
    'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2'
)
$script:MicrosoftShippedRoots = $script:MicrosoftCodeSigningRoots + @(
    '31F9FC8BA3805986B721EA7295C65B3A44534274',
    '0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8',
    '92B46C76E13054E104F230517E6E504D43AB10B5',
    '245C97DF7514E7CF2DF8BE72AE957B9E04741E85',
    'BE36A4562FB2EE05DBB3D32323ADF445084ED656',
    '18F7C1FCC3090203FD5BAA2F861A754976C8DD25'
)

$script:AuthRootThumbprints = $null

function Get-AuthRootThumbprints {
    if ($null -ne $script:AuthRootThumbprints) { return ,$script:AuthRootThumbprints }
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        $listed = Get-MicrosoftTrustListThumbprints
        Get-ChildItem 'Cert:\LocalMachine\AuthRoot' -ErrorAction Stop | ForEach-Object {
            if ($listed.Count -eq 0 -or $listed.Contains($_.Thumbprint)) { [void]$set.Add($_.Thumbprint) }
        }
    } catch {}
    foreach ($tp in $script:MicrosoftShippedRoots) { [void]$set.Add($tp) }
    $script:AuthRootThumbprints = $set
    return ,$set
}

function Test-UserInstalledRootThumbprint {
    param([string]$Thumbprint)
    if ([string]::IsNullOrWhiteSpace($Thumbprint)) { return $true }
    return -not (Get-AuthRootThumbprints).Contains($Thumbprint)
}

function Get-SignatureRootThumbprint {
    param($Certificate)

    if (-not $Certificate) { return $null }
    try {
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$chain.Build($Certificate)
        if ($chain.ChainElements.Count -eq 0) { return $null }
        return $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
    } catch {
        return $null
    }
}

function Test-SignedMicrosoftFile {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }

    try {
        $sig = Get-AuditAuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { return $false }
        if ($sig.SignerCertificate.Subject -notmatch '(?i)(Microsoft Corporation|Microsoft Windows)') { return $false }
        $root = Get-SignatureRootThumbprint -Certificate $sig.SignerCertificate
        return ($root -and ($script:MicrosoftCodeSigningRoots -contains $root))
    } catch {
        return $false
    }
}

function Test-SignedByShippedRoot {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }

    try {
        $sig = Get-AuditAuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { return $false }
        $root = Get-SignatureRootThumbprint -Certificate $sig.SignerCertificate
        if (-not $root) { return $false }
        return -not (Test-UserInstalledRootThumbprint -Thumbprint $root)
    } catch {
        return $false
    }
}

function Test-IsSelfSignedCertificate {
    param($Certificate)
    if (-not $Certificate) { return $false }
    try {
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
        if ($cert.Subject -and $cert.Issuer -and [string]::Equals($cert.Subject, $cert.Issuer, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        if ($cert.SubjectName -and $cert.IssuerName -and [string]::Equals($cert.SubjectName.Name, $cert.IssuerName.Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$chain.Build($cert)
        if ($chain.ChainElements.Count -eq 1) {
            $elemCert = $chain.ChainElements[0].Certificate
            if ([string]::Equals($elemCert.Subject, $elemCert.Issuer, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
            if (Test-UserInstalledRootThumbprint -Thumbprint $elemCert.Thumbprint) {
                return $true
            }
        } elseif ($chain.ChainElements.Count -gt 1) {
            $rootCert = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
            if ([string]::Equals($rootCert.Subject, $rootCert.Issuer, [System.StringComparison]::OrdinalIgnoreCase)) {
                if (Test-UserInstalledRootThumbprint -Thumbprint $rootCert.Thumbprint) {
                    return $true
                }
            }
        }
    } catch {}
    return $false
}

function Test-StartupAuditActive {
    $state = Get-Variable -Name StartupAuditActive -Scope Script -ErrorAction SilentlyContinue
    return ($null -ne $state -and [bool]$state.Value)
}

function Get-StartupFileCacheKey {
    param([string]$LiteralPath)
    try {
        $file = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
        if ($file.PSIsContainer) { return $null }
        return "$($file.FullName)|$($file.Length)|$($file.LastWriteTimeUtc.Ticks)"
    } catch { return $null }
}

$script:LiveSignatureCache = @{}
$script:LiveSignatureCacheSince = [DateTime]::UtcNow

function Get-AuditAuthenticodeSignature {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$LiteralPath)
    $key = $null
    $liveKey = $null
    if (Test-StartupAuditActive) {
        $key = Get-StartupFileCacheKey -LiteralPath $LiteralPath
        if ($key -and $script:StartupSignatureCache.ContainsKey($key)) { return $script:StartupSignatureCache[$key] }
    } else {
        if (([DateTime]::UtcNow - $script:LiveSignatureCacheSince).TotalMinutes -ge 10) {
            $script:LiveSignatureCache = @{}
            $script:LiveSignatureCacheSince = [DateTime]::UtcNow
        }
        $liveKey = Get-StartupFileCacheKey -LiteralPath $LiteralPath
        if ($liveKey -and $script:LiveSignatureCache.ContainsKey($liveKey)) { return $script:LiveSignatureCache[$liveKey] }
    }
    $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $LiteralPath -ErrorAction Stop
    if ($key -and $signature -and [string]$signature.Status -notin @('UnknownError','Unknown','Error','NotFound') -and $script:StartupSignatureCache.Count -lt 2048) {
        $script:StartupSignatureCache[$key] = $signature
    } elseif ($liveKey -and $signature -and [string]$signature.Status -notin @('UnknownError','Unknown','Error','NotFound') -and $script:LiveSignatureCache.Count -lt 4096) {
        $script:LiveSignatureCache[$liveKey] = $signature
    }
    return $signature
}

function Get-FileSignatureAssessment {
    param([string]$Path)
    $key = $null
    if (Test-StartupAuditActive) {
        $key = Get-StartupFileCacheKey -LiteralPath $Path
        if ($key -and $script:StartupAssessmentCache.ContainsKey($key)) { return $script:StartupAssessmentCache[$key] }
    }
    $assessment = Get-FileSignatureAssessmentCore -Path $Path
    if ($key -and $assessment -and $assessment.Status -notin @('Error','Unknown','NotFound','UnknownError') -and $script:StartupAssessmentCache.Count -lt 2048) {
        $script:StartupAssessmentCache[$key] = $assessment
    }
    return $assessment
}

function Get-StartupProcessCacheKey {
    param([int]$TargetPid)
    try {
        $process = Get-Process -Id $TargetPid -ErrorAction Stop
        return "$TargetPid|$($process.StartTime.ToUniversalTime().Ticks)"
    } catch { return $null }
}

function Get-ExternalProcessEvidence {
    param([int]$TargetPid)
    $key = $null
    if (Test-StartupAuditActive) {
        $key = Get-StartupProcessCacheKey -TargetPid $TargetPid
        if ($key -and $script:StartupProcessEvidenceCache.ContainsKey($key)) { return $script:StartupProcessEvidenceCache[$key] }
    }
    $details = Get-ExternalProcessEvidenceCore -TargetPid $TargetPid
    if ($key -and $details -and @($details['InspectionNotes'] | Where-Object { $_ }).Count -eq 0 -and $script:StartupProcessEvidenceCache.Count -lt 128) {
        $script:StartupProcessEvidenceCache[$key] = $details
    }
    return $details
}

function Start-StartupAuditSnapshot {
    $script:StartupSignatureCache = @{}
    $script:StartupAssessmentCache = @{}
    $script:StartupProcessEvidenceCache = @{}
    $script:StartupAuditActive = $true
    try {
        if (Initialize-ExternalScanApi) {
            [RoR.ExternalScan]::ClearStartupSnapshotCache()
            [RoR.ExternalScan]::StartupSnapshotCacheEnabled = $true
        }
    } catch {}
}

function Stop-StartupAuditSnapshot {
    $script:StartupAuditActive = $false
    try {
        [RoR.ExternalScan]::StartupSnapshotCacheEnabled = $false
        [RoR.ExternalScan]::ClearStartupSnapshotCache()
    } catch {}
    $script:StartupSignatureCache = @{}
    $script:StartupAssessmentCache = @{}
    $script:StartupProcessEvidenceCache = @{}
}

function Get-AppFileSignatureEvidence {
    param([string]$Path,[object]$Assessment)

    $extension = ''
    try { $extension = [string][IO.Path]::GetExtension($Path) } catch {}
    $kind = switch ($extension.ToLowerInvariant()) {
        '.dll' { 'DLL' }
        '.exe' { 'EXE' }
        default { 'File' }
    }
    $status = 'Unknown'
    $hasSigner = $false
    if (-not $PSBoundParameters.ContainsKey('Assessment')) {
        try { $Assessment = Get-AuditAuthenticodeSignature -LiteralPath $Path -ErrorAction Stop }
        catch { $Assessment = @{ Status = 'Error' } }
    }
    if ($null -ne $Assessment) {
        if ($Assessment -is [System.Collections.IDictionary]) {
            if ($Assessment.Contains('Status') -and -not [string]::IsNullOrWhiteSpace([string]$Assessment['Status'])) {
                $status = [string]$Assessment['Status']
            }
            if ($Assessment.Contains('SignerCertificate') -and $null -ne $Assessment['SignerCertificate']) { $hasSigner = $true }
            if ($Assessment.Contains('Signer') -and -not [string]::IsNullOrWhiteSpace([string]$Assessment['Signer'])) { $hasSigner = $true }
        } else {
            $statusProperty = $Assessment.PSObject.Properties['Status']
            if ($statusProperty -and -not [string]::IsNullOrWhiteSpace([string]$statusProperty.Value)) { $status = [string]$statusProperty.Value }
            $certificateProperty = $Assessment.PSObject.Properties['SignerCertificate']
            if ($certificateProperty -and $null -ne $certificateProperty.Value) { $hasSigner = $true }
            $signerProperty = $Assessment.PSObject.Properties['Signer']
            if ($signerProperty -and -not [string]::IsNullOrWhiteSpace([string]$signerProperty.Value)) { $hasSigner = $true }
        }
    }
    $category = switch ($status) {
        'Valid' { 'Signed' }
        'NotSigned' { if ($hasSigner) { 'Invalid' } else { 'Unsigned' } }
        'HashMismatch' { 'Invalid' }
        'NotTrusted' { 'Invalid' }
        default { 'Unavailable' }
    }
    return @{ Path = $Path; Kind = $kind; Status = $status; Category = $category }
}

function Format-AppModuleSignatureSummary {
    param(
        [object[]]$Observations,
        [System.Collections.IDictionary]$ExecutableEvidence,
        [string]$Scope = 'reviewed loaded/mapped DLL files',
        [bool]$Incomplete = $false,
        [int]$MemoryOnlyImages = 0
    )

    $display = { param($value) ([string]$value -replace '[\x00-\x1F\x7F-\x9F]', ' ') }
    $field = {
        param($value,[string]$name)
        if ($null -eq $value) { return $null }
        if ($value -is [System.Collections.IDictionary]) {
            if ($value.Contains($name)) { return $value[$name] }
            return $null
        }
        $property = $value.PSObject.Properties[$name]
        if ($property) { return $property.Value }
        return $null
    }
    $dlls = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $unsignedExes = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $items = @($Observations)
    if ($null -ne $ExecutableEvidence) { $items += $ExecutableEvidence }
    foreach ($item in $items) {
        $path = [string](& $field $item 'Path')
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        $key = $path.Replace('/','\')
        $kind = [string](& $field $item 'Kind')
        $category = [string](& $field $item 'Category')
        if ($kind -eq 'DLL' -and -not $dlls.ContainsKey($key)) { $dlls.Add($key,$item) }
        if ($kind -eq 'EXE' -and $category -eq 'Unsigned' -and -not $unsignedExes.ContainsKey($key)) { $unsignedExes.Add($key,$item) }
    }
    $counts = @{ Signed = 0; Unsigned = 0; Invalid = 0; Unavailable = 0 }
    foreach ($item in $dlls.Values) {
        $category = [string](& $field $item 'Category')
        if (-not $counts.ContainsKey($category)) { $category = 'Unavailable' }
        $counts[$category]++
    }
    $safeScope = & $display $Scope
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add("|-> DLL signatures (${safeScope}): $($counts.Signed) signed, $($counts.Unsigned) unsigned, $($counts.Invalid) invalid/untrusted, $($counts.Unavailable) unavailable ($($dlls.Count) total unique DLL files)")
    if ($dlls.Count -eq 0) { $lines.Add('|-> No file-backed DLLs available for signature inspection') }
    $lines.Add('|-> Signatures refer to current disk backing files; they do not establish loaded-memory integrity or whether injection occurred.')
    foreach ($item in $dlls.Values) {
        if ([string](& $field $item 'Category') -ne 'Unsigned') { continue }
        $path = [string](& $field $item 'Path')
        $leaf = $path.Replace('/','\').Split('\')[-1]
        $lines.Add("|-> Unsigned DLL: $(& $display $leaf) -> $(& $display $path)")
    }
    if ($null -ne $ExecutableEvidence) {
        $path = [string](& $field $ExecutableEvidence 'Path')
        $status = [string](& $field $ExecutableEvidence 'Status')
        $category = [string](& $field $ExecutableEvidence 'Category')
        if ([string]::IsNullOrWhiteSpace($status)) { $status = 'Unknown' }
        if ($category -notin @('Signed','Unsigned','Invalid','Unavailable')) { $category = 'Unavailable' }
        $pathDisplay = if ([string]::IsNullOrWhiteSpace($path)) { '(path unavailable)' } else { & $display $path }
        $lines.Add("|-> Host EXE signature: $category ($(& $display $status)) -> $pathDisplay")
    }
    foreach ($item in $unsignedExes.Values) {
        $path = [string](& $field $item 'Path')
        $leaf = $path.Replace('/','\').Split('\')[-1]
        $lines.Add("|-> Unsigned EXE: $(& $display $leaf) -> $(& $display $path)")
    }
    if ($MemoryOnlyImages -gt 0) {
        $lines.Add("|-> PE-marked private regions: $MemoryOnlyImages; no verified backing-file signature or file name is available for these regions.")
    }
    if ($Incomplete) { $lines.Add('|-> Coverage is incomplete; counts apply only to the reviewed file paths and do not establish a complete app module inventory.') }
    return ($lines -join "`n")
}

function Get-FileSignatureAssessmentCore {
    param([string]$Path)
    $res = @{
        Status        = 'Unknown'
        IsSigned      = $false
        IsSelfSigned  = $false
        IsShippedRoot = $false
        Signer        = ''
        Issuer        = ''
        Thumbprint    = ''
    }
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $res.Status = 'NotFound'
        return $res
    }
    try {
        $sig = Get-AuditAuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $res.Status = [string]$sig.Status
        if ($sig.SignerCertificate) {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]$sig.SignerCertificate
            $res.Signer = [string]$cert.Subject
            $res.Issuer = [string]$cert.Issuer
            $res.Thumbprint = [string]$cert.Thumbprint
            $res.IsSelfSigned = (Test-IsSelfSignedCertificate -Certificate $cert)
            $res.IsShippedRoot = (Test-SignedByShippedRoot -Path $Path)
            if ($res.Status -eq 'Valid' -and -not $res.IsSelfSigned -and $res.IsShippedRoot) {
                $res.IsSigned = $true
            }
        }
    } catch {
        $res.Status = 'Error'
    }
    return $res
}

$script:UntrustedHandleHolderNames = @(
    'python', 'pythonw', 'py', 'autohotkey', 'autohotkey64', 'autohotkey32', 'autoit3', 'autoit3_x64',
    'cheatengine', 'cheatengine-x86_64', 'cheatengine-i386', 'x64dbg', 'x32dbg', 'windbg', 'cdb', 'ntsd',
    'dnspy', 'ida', 'ida64', 'ghidra', 'ollydbg', 'reclass', 'reclass.net',
    'powershell', 'pwsh', 'cmd', 'rundll32', 'regsvr32', 'dllhost', 'mshta', 'wscript', 'cscript', 'luajit', 'lua', 'node'
)

function Get-ClarityDetectionAlerts {
    $alerts = @()

    $cdPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\ConfigDefender"
    $cdTampered = $false

    if (Test-Path $cdPath) {
        $cdFiles = Get-ChildItem $cdPath -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }

        foreach ($file in $cdFiles) {
            $sig = Get-AuditAuthenticodeSignature -LiteralPath $file.FullName -ErrorAction SilentlyContinue
            if ($sig.Status -ne 'Valid' -or ($sig.SignerCertificate -and $sig.SignerCertificate.Subject -notmatch "Microsoft")) {
                if ([string]$sig.Status -eq 'NotSigned' -and (Test-ScriptEncodingLimit -Path $file.FullName)) {
                    $alerts += "WARNING: Signature of ConfigDefender file cannot be read because of its text encoding (Windows updates since November 2026): '$($file.FullName)'"
                    continue
                }
                $alerts += "FAILURE: Unsigned/non-Microsoft file in ConfigDefender: '$($file.FullName)'"
                $cdTampered = $true
            }
        }

        $psm1File = Join-Path $cdPath "ConfigDefender.psm1"
        if (Test-Path $psm1File) {
            try {
                $psm1Content = Get-Content $psm1File -Raw -ErrorAction Stop
                if ($psm1Content -match "Spoofed ConfigDefender" -or $psm1Content -match "No-op" -or $psm1Content -match "Silently fail") {
                    $alerts += "FAILURE: ConfigDefender.psm1 contains spoofed/fake module markers."
                    $cdTampered = $true
                }
            } catch {}
        }

        $backupNames = @("ConfigDefender_exe_backup", "Defender_exe_backup", "ConfigDefender_exe_b")
        foreach ($bname in $backupNames) {
            $found = Get-ChildItem $cdPath -Filter "*$bname*" -Recurse -Force -ErrorAction SilentlyContinue
            if ($found) {
                foreach ($item in @($found)) {
                    $alerts += "FAILURE: Backup artifact found: '$($item.FullName)'"
                    $cdTampered = $true
                }
            }
        }

        $parentDir = Split-Path $cdPath -Parent
        foreach ($bname in $backupNames) {
            $found = Get-ChildItem $parentDir -Filter "*$bname*" -Force -ErrorAction SilentlyContinue
            if ($found) {
                foreach ($item in @($found)) {
                    $alerts += "FAILURE: Backup artifact found: '$($item.FullName)'"
                    $cdTampered = $true
                }
            }
        }
    }

    foreach ($processName in @('svchost', 'MsMpEng', 'TiWorker')) {
        Get-Process -Name $processName -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                if ($_.Path -and -not (Test-ClarityExpectedProcessPath -ProcessName "$processName.exe" -ExecutablePath $_.Path)) {
                    $alerts += "FAILURE: $processName.exe from suspicious path: '$($_.Path)' (PID $($_.Id))"
                }
            } catch {}
        }
    }
    if (-not ('RoRNalCheck' -as [type])) {
        try {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class RoRNalCheck {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr CreateFileA(string name, uint access, uint share,
        IntPtr sec, uint disp, uint flags, IntPtr template);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
}
'@ -ErrorAction Stop
        } catch {
            $alerts += "WARNING: Could not initialize Intel NAL device check."
        }
    }

    if ('RoRNalCheck' -as [type]) {
        try {
            $nalHandle = [RoRNalCheck]::CreateFileA("\\.\Nal", [uint32]2147483648, 0, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
            if ($nalHandle -ne [IntPtr]::new(-1)) {
                $alerts += "FAILURE: Vulnerable Intel driver device (\\.\Nal) is ACTIVE - BYOVD attack"
                [RoRNalCheck]::CloseHandle($nalHandle) | Out-Null
            }
        } catch {
            $alerts += "WARNING: Could not query Intel NAL device."
        }
    }

    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\Nal") {
        $alerts += "FAILURE: Intel Nal driver service exists in registry"
    }

    $defenderProc = Get-Process -Name "MsMpEng" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $defenderProc) {
        $otherAv = @()
        try { $otherAv = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object { [string]$_.displayName }) } catch {}
        if ($otherAv.Count -gt 0) { $alerts += "WARNING: Defender is not running because another antivirus is registered: $($otherAv -join ', ')" }
        else { $alerts += "FAILURE: MsMpEng.exe is NOT running - Defender may be killed" }
    } elseif ($defenderProc.Path -and $defenderProc.Path -notlike "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe" -and $defenderProc.Path -ine "$env:ProgramFiles\Windows Defender\MsMpEng.exe") {
        $alerts += "FAILURE: MsMpEng.exe running from unexpected path: '$($defenderProc.Path)'"
    }

    try {
        $rtpKey = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
        $val = Get-ItemPropertyValue -Path $rtpKey -Name "DisableRealtimeMonitoring" -ErrorAction Stop
        if ($val -ne 0) {
            $alerts += "FAILURE: Registry shows Defender real-time protection is DISABLED"
        }
    } catch {}

    if ($alerts.Count -eq 0) {
        if (Test-Path $cdPath) {
            $alerts += "SUCCESS: Clarity/Defender detection checks passed."
        } else {
            $alerts += "SUCCESS: Clarity/Defender detection checks passed (ConfigDefender path not present)."
        }
    }

    return @($alerts | Select-Object -Unique)
}

function Get-PowerShellModuleIntegrityAlerts {
    $alerts = @()
    $moduleRoots = @()

    foreach ($root in ("$($script:OriginalModulePath);$env:PSModulePath" -split ';')) {
        if (-not [string]::IsNullOrWhiteSpace($root) -and (Test-Path -LiteralPath $root -PathType Container)) {
            $moduleRoots += $root
        }
    }

    foreach ($moduleName in $script:CorePowerShellModules) {
        $moduleDirs = @()
        foreach ($root in ($moduleRoots | Select-Object -Unique)) {
            $candidate = Join-Path $root $moduleName
            if (Test-Path -LiteralPath $candidate -PathType Container) {
                $moduleDirs += $candidate
            }
        }

        foreach ($moduleDir in ($moduleDirs | Select-Object -Unique)) {
            try {
                Get-ChildItem -LiteralPath $moduleDir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $file = $_

                    if ($file.Extension -notmatch '(?i)^\.(ps1|psm1|psd1|dll|exe|ps1xml|cdxml)$') {
                        return
                    }

                    try {
                        $sig = Get-AuditAuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop
                    } catch {
                        $alerts += "WARNING: Could not verify PowerShell module file -> $($file.FullName)"
                        return
                    }

                    $isMicrosoft = $false
                    if ($sig.SignerCertificate) {
                        $isMicrosoft = ($sig.SignerCertificate.Subject -match '(?i)(Microsoft Corporation|Microsoft Windows)')
                    }

                    if ($sig.Status -eq 'Valid' -and $isMicrosoft) {
                        return
                    }

                    if ($sig.Status -eq 'NotSigned') {
                        $note = if (Test-ScriptEncodingLimit -Path $file.FullName) { ' (signature unreadable because of its text encoding; Windows updates since November 2026 report this)' } else { '' }
                        $alerts += "WARNING: Unsigned PowerShell module file -> $($file.FullName)$note"
                    } else {
                        $alerts += "FAILURE: PowerShell module integrity issue -> $($file.FullName) [$($sig.Status)]"
                    }
                }
            } catch {
                $alerts += "WARNING: Could not scan PowerShell module -> $moduleDir"
            }
        }
    }

    if ($alerts.Count -eq 0) {
        $alerts += 'SUCCESS: Core PowerShell module files have acceptable signatures'
    }

    return @($alerts | Select-Object -Unique)
}

function Get-PowerShellBinaryIntegrityAlerts {
    $alerts = @()
    $paths = @(
        "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    )

    $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($pwsh -and $pwsh.Source) { $paths += $pwsh.Source }

    foreach ($path in ($paths | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }

        try {
            $sig = Get-AuditAuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            $isMicrosoft = $false
            if ($sig.SignerCertificate) {
                $isMicrosoft = ($sig.SignerCertificate.Subject -match '(?i)(Microsoft Corporation|Microsoft Windows)')
            }

            if ($sig.Status -eq 'Valid' -and $isMicrosoft) {
                $alerts += "SUCCESS: PowerShell binary signature valid -> $path"
            } else {
                $alerts += "FAILURE: PowerShell binary signature invalid -> $path [$($sig.Status)]"
            }
        } catch {
            $alerts += "WARNING: Could not verify PowerShell binary -> $path"
        }
    }

    if ($alerts.Count -eq 0) {
        $alerts += 'WARNING: No PowerShell binary could be located for signature verification'
    }

    return $alerts
}

function Initialize-RoRIntegrityApi {
    if ('RoR.IntegrityScan' -as [type]) { return $true }
    try {
        Add-Type -Namespace RoR -Name IntegrityScan -UsingNamespace System.IO, System.Text, System.Collections.Generic, System.Diagnostics -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

[DllImport("kernel32.dll", CharSet = CharSet.Auto)]
public static extern IntPtr GetModuleHandle(string lpModuleName);

[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern IntPtr OpenFileMappingW(uint dwDesiredAccess, bool bInheritHandle, string lpName);

[DllImport("kernel32.dll")]
public static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);

[DllImport("kernel32.dll")]
public static extern bool UnmapViewOfFile(IntPtr lpBaseAddress);

[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr hObject);

[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr GetCurrentThread();

[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetThreadContext(IntPtr hThread, IntPtr lpContext);

[DllImport("user32.dll")]
public static extern int GetWindowLong(IntPtr hWnd, int nIndex);

[DllImport("user32.dll")]
public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

[DllImport("user32.dll")]
public static extern bool IsWindowVisible(IntPtr hWnd);

[DllImport("user32.dll", SetLastError = true)]
public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

[DllImport("user32.dll", SetLastError = true)]
public static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint dwAffinity);

[DllImport("user32.dll", SetLastError = true)]
public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

[DllImport("user32.dll")]
public static extern int GetSystemMetrics(int nIndex);
[DllImport("user32.dll")]
public static extern IntPtr GetDesktopWindow();
[DllImport("user32.dll")]
public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

public const int GWL_EXSTYLE = -20;
public const int WS_EX_TOPMOST = 0x00000008;
public const int WS_EX_TRANSPARENT = 0x00000020;
public const int WS_EX_LAYERED = 0x00080000;

[DllImport("kernel32.dll", EntryPoint = "GetCurrentProcess")]
private static extern IntPtr GetIntegrityProcess();
[DllImport("kernel32.dll", EntryPoint = "ReadProcessMemory", SetLastError = true)]
private static extern bool ReadIntegrityMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out IntPtr read);

public static int LastHookEntriesInspected { get; private set; }
public static int LastHookEntriesSkipped { get; private set; }
public static int LastHookReadFailures { get; private set; }
private sealed class IntegrityModuleRange { public long Start, End; public string Path; }
private static readonly List<IntegrityModuleRange> _integrityRanges = new List<IntegrityModuleRange>();

public static void BeginHookInspection() {
    LastHookEntriesInspected = LastHookEntriesSkipped = LastHookReadFailures = 0;
    _integrityRanges.Clear();
    try {
        foreach (ProcessModule module in Process.GetCurrentProcess().Modules) {
            long start = module.BaseAddress.ToInt64();
            _integrityRanges.Add(new IntegrityModuleRange { Start = start, End = checked(start + module.ModuleMemorySize), Path = module.FileName });
        }
    } catch { LastHookReadFailures++; }
}

public static string ClassifyApiEntryPoint(byte[] b, long address, bool syscall) {
    if (b == null || b.Length < 32) return "UNAVAILABLE|Entry bytes unavailable";
    try {
        int p = (b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E && b[3] == 0xFA) ? 4 : 0;
        int padding = 0;
        while (padding < 8) {
            if (b[p] == 0x90) { p++; padding++; continue; }
            if (padding <= 6 && b[p] == 0x66 && b[p + 1] == 0x90) { p += 2; padding += 2; continue; }
            break;
        }
        if (padding == 8 && (b[p] == 0x90 || (b[p] == 0x66 && b[p + 1] == 0x90))) return "UNAVAILABLE|NOP prelude exceeds the eight-byte inspection bound";
        long entry = checked(address + p);
        if (syscall && b[p] == 0x4C && b[p + 1] == 0x8B && b[p + 2] == 0xD1 && b[p + 3] == 0xB8) {
            bool direct = b[p + 8] == 0x0F && b[p + 9] == 0x05 && b[p + 10] == 0xC3;
            bool sharedTest = b[p + 8] == 0xF6 && b[p + 9] == 0x04 && b[p + 10] == 0x25 &&
                b[p + 15] == 0x01 && b[p + 16] == 0x75 && b[p + 18] == 0x0F && b[p + 19] == 0x05;
            if (direct || sharedTest) return null;
        }
        if (b[p] == 0xE9) return "BRANCH|" + checked(entry + 5 + BitConverter.ToInt32(b,p + 1)).ToString("X") + "|relative JMP";
        if (b[p] == 0xEB) return "BRANCH|" + checked(entry + 2 + unchecked((sbyte)b[p + 1])).ToString("X") + "|short JMP";
        if (b[p] == 0xFF && b[p + 1] == 0x25) return "INDIRECT|" + checked(entry + 6 + BitConverter.ToInt32(b,p + 2)).ToString("X") + "|indirect JMP";
        if (b[p] == 0x48 && b[p + 1] == 0xB8 && b[p + 10] == 0xFF && b[p + 11] == 0xE0)
            return "BRANCH|" + BitConverter.ToInt64(b,p + 2).ToString("X") + "|MOV RAX; JMP RAX";
        if (b[p] == 0x49 && b[p + 1] == 0xBB && b[p + 10] == 0x41 && b[p + 11] == 0xFF && b[p + 12] == 0xE3)
            return "BRANCH|" + BitConverter.ToInt64(b,p + 2).ToString("X") + "|MOV R11; JMP R11";
        if (b[p] == 0x68 && b[p + 5] == 0xC3) return "BRANCH|" + ((long)BitConverter.ToInt32(b,p + 1)).ToString("X") + "|PUSH; RET";
        if (b[p] == 0xC3 || b[p] == 0xC2) return "PATCH|Immediate RET at 0x" + entry.ToString("X");
        if ((b[p] == 0x31 && b[p + 1] == 0xC0 && b[p + 2] == 0xC3) ||
            (b[p] == 0x48 && b[p + 1] == 0x31 && b[p + 2] == 0xC0 && b[p + 3] == 0xC3))
            return "PATCH|Zero-return stub at 0x" + entry.ToString("X");
        if (b[p] == 0xB8 && (b[p + 5] == 0xC3 || b[p + 5] == 0xC2))
            return "PATCH|Constant-return stub at 0x" + entry.ToString("X");
        return syscall ? "NONCANONICAL|Unrecognized syscall entry bytes at 0x" + entry.ToString("X") + " (" + BitConverter.ToString(b,p,8) + ")" : null;
    } catch { return "UNAVAILABLE|Entry-address calculation unavailable"; }
}

private static IntegrityModuleRange FindIntegrityOwner(long address) {
    foreach (IntegrityModuleRange range in _integrityRanges) {
        if (address >= range.Start && address < range.End) return range;
    }
    return null;
}

private static bool IsWindowsIntegrityRange(IntegrityModuleRange range) {
    if (range == null || string.IsNullOrEmpty(range.Path)) return false;
    string system = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    return range.Path.StartsWith(system, StringComparison.OrdinalIgnoreCase);
}

public static string GetModuleHookDetails(string dllName, string functionName, bool isNtdllSyscall) {
    try {
        IntPtr module = GetModuleHandle(dllName);
        if (module == IntPtr.Zero) { LastHookEntriesSkipped++; return null; }
        IntPtr address = GetProcAddress(module,functionName);
        if (address == IntPtr.Zero) { LastHookEntriesSkipped++; return null; }
        IntegrityModuleRange expected = FindIntegrityOwner(module.ToInt64());
        if (expected == null || expected.Start != module.ToInt64() ||
            !string.Equals(System.IO.Path.GetFileName(expected.Path),dllName,StringComparison.OrdinalIgnoreCase)) {
            LastHookReadFailures++;
            return "INCOMPLETE|Expected module identity unavailable in the current module snapshot";
        }
        if (!IsWindowsIntegrityRange(expected)) {
            return "ENTRYPOINT|Requested Windows API module is loaded outside the Windows directory: " + expected.Path;
        }
        HashSet<long> visited = new HashSet<long>();
        long current = address.ToInt64();
        string transfers = "";
        for (int hop = 0; hop < 4; hop++) {
            if (!visited.Add(current)) {
                LastHookReadFailures++;
                return "INCOMPLETE|Entrypoint branch chain contains a cycle at 0x" + current.ToString("X");
            }
            IntegrityModuleRange owner = FindIntegrityOwner(current);
            if (owner == null) {
                return "ENTRYPOINT|" + (hop == 0 ? "Resolved API entrypoint" : "Branch destination") + " 0x" + current.ToString("X") + " is outside the module snapshot (not proof of injected code)";
            }
            if (isNtdllSyscall && owner.Start != expected.Start) {
                return "ENTRYPOINT|Syscall entry/branch points outside " + dllName + " into " + owner.Path + " at 0x" + current.ToString("X") + " (purpose not established)";
            }
            if (!IsWindowsIntegrityRange(owner)) {
                return "ENTRYPOINT|" + (hop == 0 ? "Resolved API entrypoint" : "Branch destination") + " is owned by " + owner.Path + " at 0x" + current.ToString("X") + " (purpose not established)";
            }
            byte[] bytes = new byte[32]; IntPtr received;
            if (!ReadIntegrityMemory(GetIntegrityProcess(),new IntPtr(current),bytes,bytes.Length,out received) || received.ToInt64() != bytes.Length) {
                LastHookReadFailures++;
                return "INCOMPLETE|Unreadable entrypoint chain bytes at hop " + hop.ToString() + ", address 0x" + current.ToString("X");
            }
            if (hop == 0) LastHookEntriesInspected++;
            string observation = ClassifyApiEntryPoint(bytes,current,isNtdllSyscall);
            if (observation == null) {
                if (isNtdllSyscall && hop > 0) return "BRANCH|Observed syscall entry redirection within " + expected.Path + transfers + " (purpose not established)";
                return null;
            }
            string[] parts = observation.Split('|');
            if (parts[0] == "UNAVAILABLE") { LastHookReadFailures++; return "INCOMPLETE|" + observation; }
            if (parts[0] != "BRANCH" && parts[0] != "INDIRECT") return observation + (hop > 0 ? " (after forwarding hop " + hop.ToString() + ")" : "");
            long target;
            if (!long.TryParse(parts[1],System.Globalization.NumberStyles.HexNumber,System.Globalization.CultureInfo.InvariantCulture,out target)) {
                LastHookReadFailures++;
                return "INCOMPLETE|Branch destination could not be decoded";
            }
            if (parts[0] == "INDIRECT") {
                byte[] pointer = new byte[IntPtr.Size];
                if (!ReadIntegrityMemory(GetIntegrityProcess(),new IntPtr(target),pointer,pointer.Length,out received) || received.ToInt64() != pointer.Length) {
                    LastHookReadFailures++;
                    return "INCOMPLETE|Unreadable indirect branch pointer at 0x" + target.ToString("X");
                }
                target = IntPtr.Size == 8 ? BitConverter.ToInt64(pointer,0) : BitConverter.ToUInt32(pointer,0);
            }
            transfers += " -> 0x" + target.ToString("X");
            current = target;
        }
        LastHookReadFailures++;
        return "INCOMPLETE|Entrypoint branch chain exceeds the four-hop inspection bound" + transfers;
    } catch {
        LastHookReadFailures++;
        return "INCOMPLETE|Entrypoint ownership or branch-chain inspection unavailable";
    }
}

public static bool UnhookFunctionFromDisk(string dllName, string functionName) { return false; }

private static int _cachedShmPid = -1;
public static int GetSharedMemoryBypassPid() {
    if (_cachedShmPid != -1) return _cachedShmPid;
    try {
        IntPtr h = OpenFileMappingW(0x0004, false, "Local\\__dxgi_cfg");
        if (h == IntPtr.Zero) h = OpenFileMappingW(0x0006, false, "Local\\__dxgi_cfg");
        if (h != IntPtr.Zero) {
            _cachedShmPid = -2;
            IntPtr p = MapViewOfFile(h, 0x0004, 0, 0, (UIntPtr)16);
            if (p != IntPtr.Zero) {
                int pid = System.Runtime.InteropServices.Marshal.ReadInt32(p, 0);
                if (pid > 0) _cachedShmPid = pid;
                UnmapViewOfFile(p);
            }
            CloseHandle(h);
        }
    } catch {}
    if (_cachedShmPid == -1) _cachedShmPid = 0;
    return _cachedShmPid;
}

public static string GetSyscallHookDetails(string functionName) {
    return GetModuleHookDetails("ntdll.dll", functionName, true);
}

public static bool IsSyscallHooked(string functionName) {
    return GetSyscallHookDetails(functionName) != null;
}

private static List<string> _overlayHits;
private static bool OverlayEnumCallback(IntPtr hWnd, IntPtr lParam) {
    bool vis = IsWindowVisible(hWnd);
    int exStyle = GetWindowLong(hWnd, GWL_EXSTYLE);
    uint aff = 0;
    if (GetWindowDisplayAffinity(hWnd, out aff) && aff != 0) {
        uint wdaPid = 0;
        GetWindowThreadProcessId(hWnd, out wdaPid);
        StringBuilder wdaTitle = new StringBuilder(256);
        GetWindowTextW(hWnd, wdaTitle, wdaTitle.Capacity);
        _overlayHits.Add("WDA|" + wdaPid.ToString() + "|" + aff.ToString("X") + "|" + (vis ? "Visible" : "Hidden") + "|" + wdaTitle.ToString());
    }
    if (!vis) return true;
    if ((exStyle & (WS_EX_TRANSPARENT | WS_EX_LAYERED)) != 0) {
        uint pid = 0;
        GetWindowThreadProcessId(hWnd, out pid);
        StringBuilder title = new StringBuilder(256);
        GetWindowTextW(hWnd, title, title.Capacity);
        _overlayHits.Add(pid.ToString() + "|" + exStyle.ToString("X") + "|" + title.ToString());
    }
    return true;
}

public static string[] FindTopmostOverlays() {
    _overlayHits = new List<string>();
    try {
        EnumWindows(new EnumWindowsProc(OverlayEnumCallback), IntPtr.Zero);
        IntPtr hDesk = GetDesktopWindow();
        if (hDesk != IntPtr.Zero) {
            try { EnumChildWindows(hDesk, new EnumWindowsProc(OverlayEnumCallback), IntPtr.Zero); } catch {}
        }
    } catch {
        return null;
    }
    return new List<string>(new HashSet<string>(_overlayHits)).ToArray();
}

[DllImport("ntdll.dll")]
public static extern int RtlAdjustPrivilege(int Privilege, bool Enable, bool CurrentThread, out bool Enabled);

[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern int RegOpenKeyExW(IntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);

[DllImport("advapi32.dll", SetLastError = true)]
public static extern int RegCloseKey(IntPtr hKey);

[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern int RegEnumKeyExW(IntPtr hKey, uint dwIndex, StringBuilder lpName, ref uint lpcchName, IntPtr lpReserved, IntPtr lpClass, IntPtr lpcchClass, IntPtr lpftLastWriteTime);

[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern int RegEnumValueW(IntPtr hKey, uint dwIndex, StringBuilder lpValueName, ref uint lpcchValueName, IntPtr lpReserved, out uint lpType, byte[] lpData, ref uint lpcbData);

public static string[] ReadBamDamEntries() {
    bool en1, en2;
    try { RtlAdjustPrivilege(17, true, false, out en1); } catch {}
    try { RtlAdjustPrivilege(18, true, false, out en2); } catch {}
    List<string> results = new List<string>();
    IntPtr hklm = new IntPtr(unchecked((int)0x80000002));
    string[] roots = new string[] {
        @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"
    };
    foreach (string root in roots) {
        IntPtr hRootKey;
        int rRes = RegOpenKeyExW(hklm, root, 0x00000004, 0x20019 | 0x0100, out hRootKey);
        if (rRes != 0) {
            rRes = RegOpenKeyExW(hklm, root, 0, 0x20019 | 0x0100, out hRootKey);
        }
        if (rRes != 0) continue;

        StringBuilder sidBuf = new StringBuilder(256);
        uint sIdx = 0;
        while (true) {
            uint sLen = (uint)sidBuf.Capacity;
            int sr = RegEnumKeyExW(hRootKey, sIdx++, sidBuf, ref sLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (sr != 0) break;
            string sid = sidBuf.ToString();
            if (sid == "S-1-5-18") continue;

            IntPtr hSidKey;
            int sidRes = RegOpenKeyExW(hRootKey, sid, 0x00000004, 0x20019 | 0x0100, out hSidKey);
            if (sidRes != 0) {
                sidRes = RegOpenKeyExW(hRootKey, sid, 0, 0x20019 | 0x0100, out hSidKey);
            }
            if (sidRes != 0) continue;

            StringBuilder valBuf = new StringBuilder(1024);
            byte[] dataBuf = new byte[256];
            uint vIdx = 0;
            while (true) {
                uint vLen = (uint)valBuf.Capacity;
                uint vType = 0;
                uint dLen = (uint)dataBuf.Length;
                int vr = RegEnumValueW(hSidKey, vIdx++, valBuf, ref vLen, IntPtr.Zero, out vType, dataBuf, ref dLen);
                if (vr != 0) break;
                string vName = valBuf.ToString();
                if (string.IsNullOrEmpty(vName) || !vName.Contains("\\")) continue;

                long ticks = 0L;
                if (dLen >= 8) {
                    long ft = BitConverter.ToInt64(dataBuf, 0);
                    try { ticks = DateTime.FromFileTime(ft).Ticks; } catch {}
                }
                results.Add(sid + "|" + vName + "|" + ticks);
            }
            RegCloseKey(hSidKey);
        }
        RegCloseKey(hRootKey);
    }
    return results.ToArray();
}
'@ -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Get-ClrHijackAlerts {
    $alerts = @()
    $vars = @(
        'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH',
        'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH',
        'COMPLUS_ENABLE_PROFILING', 'DOTNET_STARTUP_HOOKS',
        'APPDOMAIN_MANAGER_ASM', 'APPDOMAIN_MANAGER_TYPE'
    )

    foreach ($v in $vars) {
        $m = [Environment]::GetEnvironmentVariable($v, 'Machine')
        $u = [Environment]::GetEnvironmentVariable($v, 'User')
        $p = [Environment]::GetEnvironmentVariable($v, 'Process')
        if ($m -or $u -or $p) {
            $alerts += "FAILURE: .NET CLR/Startup hook detected in $v (Machine: '$m', User: '$u', Process: '$p')"
        }
    }

    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No CLR profiler or startup hooks detected' }
    return $alerts
}

function Initialize-NativeExportAuditApi {
    if ('RoR.NativeExportAudit' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace RoR {
public static class NativeExportAudit {
    private const int MaximumFileBytes = 33554432;
    private const int MaximumCachedBytes = 67108864;
    private const int HeaderBytes = 4096;
    private const int EntryBytes = 64;
    private const uint MaximumImageBytes = 536870912;
    private const uint MaximumExportCount = 131072;
    private static readonly Dictionary<string, Image> Files = new Dictionary<string, Image>(StringComparer.OrdinalIgnoreCase);
    private static int cachedBytes;
    public static int LastExportsChecked { get; private set; }
    public static int LastCodeWindowsCompared { get; private set; }
    public static int LastForwardersCompared { get; private set; }
    public static int LastUnavailable { get; private set; }

    [DllImport("kernel32.dll", EntryPoint="GetCurrentProcess")]
    private static extern IntPtr CurrentProcess();
    [DllImport("kernel32.dll", EntryPoint="ReadProcessMemory", SetLastError=true)]
    private static extern bool ReadMemory(IntPtr process, IntPtr address, byte[] buffer, int length, out IntPtr received);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, ExactSpelling=true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);

    public static void BeginInspection() {
        Files.Clear(); cachedBytes = 0;
        LastExportsChecked = LastCodeWindowsCompared = LastForwardersCompared = LastUnavailable = 0;
    }

    private static void Require(bool condition, string message) {
        if (!condition) throw new InvalidDataException(message);
    }
    private static ushort U16(byte[] bytes, int offset) {
        Require(offset >= 0 && (long)offset + 2 <= bytes.Length, "Truncated PE field");
        return BitConverter.ToUInt16(bytes, offset);
    }
    private static uint U32(byte[] bytes, int offset) {
        Require(offset >= 0 && (long)offset + 4 <= bytes.Length, "Truncated PE field");
        return BitConverter.ToUInt32(bytes, offset);
    }
    private static ulong U64(byte[] bytes, int offset) {
        Require(offset >= 0 && (long)offset + 8 <= bytes.Length, "Truncated PE field");
        return BitConverter.ToUInt64(bytes, offset);
    }
    private sealed class Section {
        public uint Address, VirtualSize, RawSize, RawOffset, Flags;
    }
    private sealed class Export {
        public uint Rva, EatSlotRva, NamePointerRva, NameRva, OrdinalSlotRva;
        public ushort Ordinal;
        public string Forwarder;
        public byte[] NameBytes;
    }
    private sealed class Image {
        public byte[] Data;
        public ushort Machine;
        public uint Timestamp, Size, HeadersSize, Checksum, ExportRva, ExportSize, RelocRva, RelocSize;
        public ulong PreferredBase;
        public List<Section> Sections = new List<Section>();
        public Image(byte[] data, bool file) {
            Require(data != null && data.Length >= 64, "PE header unavailable");
            Data = data;
            Require(U16(data, 0) == 0x5A4D, "Invalid DOS signature");
            uint pe = U32(data, 0x3C);
            Require(pe >= 64 && pe <= 3072 && (ulong)pe + 24 <= (ulong)data.Length, "PE header outside bounded header window");
            int p = (int)pe;
            Require(U32(data, p) == 0x4550, "Invalid PE signature");
            Machine = U16(data, p + 4);
            ushort sectionCount = U16(data, p + 6), optionalSize = U16(data, p + 20);
            Timestamp = U32(data, p + 8);
            Require(Machine == 0x8664 && sectionCount > 0 && sectionCount <= 96, "Unsupported PE machine or section count");
            Require(optionalSize >= 240 && (long)p + 24 + optionalSize + sectionCount * 40L <= data.Length, "Optional header or section table unavailable");
            int optional = p + 24;
            Require(U16(data, optional) == 0x20B, "Expected PE32+ image");
            PreferredBase = U64(data, optional + 24);
            Size = U32(data, optional + 56); HeadersSize = U32(data, optional + 60); Checksum = U32(data, optional + 64);
            Require(Size >= 4096 && Size <= MaximumImageBytes && HeadersSize > 0 && HeadersSize <= Size, "Invalid image size");
            Require(U32(data, optional + 108) >= 6, "Required PE data directories unavailable");
            ExportRva = U32(data, optional + 112); ExportSize = U32(data, optional + 116);
            RelocRva = U32(data, optional + 152); RelocSize = U32(data, optional + 156);
            Require((ExportRva == 0 && ExportSize == 0) || (ExportRva > 0 && ExportSize >= 40 && (ulong)ExportRva + ExportSize <= Size), "Invalid export directory bounds");
            Require((RelocRva == 0 && RelocSize == 0) || (RelocRva > 0 && RelocSize >= 8 && RelocSize <= 8388608 && (ulong)RelocRva + RelocSize <= Size), "Invalid relocation directory bounds");
            int table = optional + optionalSize;
            for (int index = 0; index < sectionCount; index++) {
                int s = table + index * 40;
                Section section = new Section { VirtualSize=U32(data,s+8), Address=U32(data,s+12), RawSize=U32(data,s+16), RawOffset=U32(data,s+20), Flags=U32(data,s+36) };
                ulong span = Math.Max(section.VirtualSize, section.RawSize);
                Require(section.Address > 0 && (ulong)section.Address + span <= Size, "Section outside image bounds");
                if (file && section.RawSize > 0) Require((ulong)section.RawOffset + section.RawSize <= (ulong)data.Length, "Section outside backing-file bounds");
                Sections.Add(section);
            }
        }
        public int Offset(uint rva, int length) {
            Require(length >= 0 && (ulong)rva + (uint)length <= Size, "RVA outside image");
            if ((ulong)rva + (uint)length <= HeadersSize) {
                Require((ulong)rva + (uint)length <= (ulong)Data.Length, "Header RVA unavailable");
                return (int)rva;
            }
            foreach (Section section in Sections) {
                if (rva < section.Address) continue;
                ulong delta = (ulong)rva - section.Address;
                if (delta + (uint)length <= section.RawSize) {
                    ulong raw = section.RawOffset + delta;
                    Require(raw + (uint)length <= (ulong)Data.Length && raw <= int.MaxValue, "RVA not backed by file bytes");
                    return (int)raw;
                }
            }
            throw new InvalidDataException("RVA has no file-backed bytes");
        }
        public byte[] Bytes(uint rva, int length) {
            int offset = Offset(rva,length); byte[] result = new byte[length];
            Buffer.BlockCopy(Data,offset,result,0,length); return result;
        }
        public string Ascii(uint rva, int limit) {
            StringBuilder result = new StringBuilder();
            for (int index=0;index<limit;index++) {
                byte value = Data[Offset(checked(rva+(uint)index),1)];
                if (value==0) return result.ToString();
                Require(value>=32 && value<=126, "Non-ASCII export metadata"); result.Append((char)value);
            }
            throw new InvalidDataException("Unterminated export metadata");
        }
        public bool Executable(uint rva,int length) {
            foreach(Section section in Sections) {
                if (rva>=section.Address && (ulong)rva+(uint)length <= (ulong)section.Address+Math.Max(section.VirtualSize,section.RawSize)) return (section.Flags & 0x20000000U)!=0;
            }
            return false;
        }
        public Export FindExport(string name) {
            if (ExportRva==0) return null;
            int directory=Offset(ExportRva,40);
            uint functions=U32(Data,directory+20), names=U32(Data,directory+24);
            uint eat=U32(Data,directory+28), nameTable=U32(Data,directory+32), ordinals=U32(Data,directory+36);
            Require(functions>0 && functions<=MaximumExportCount && names<=functions && names<=MaximumExportCount, "Export table count outside bound");
            Offset(eat,checked((int)functions*4)); Offset(nameTable,checked((int)names*4)); Offset(ordinals,checked((int)names*2));
            for(uint index=0;index<names;index++) {
                uint namePointer=checked(nameTable+index*4), nameRva=U32(Data,Offset(namePointer,4));
                string candidate=Ascii(nameRva,256);
                if (!string.Equals(candidate,name,StringComparison.Ordinal)) continue;
                uint ordinalSlot=checked(ordinals+index*2); ushort ordinal=U16(Data,Offset(ordinalSlot,2));
                Require(ordinal<functions,"Export ordinal outside function table");
                uint eatSlot=checked(eat+(uint)ordinal*4), function=U32(Data,Offset(eatSlot,4));
                Require(function>0 && function<Size,"Export target outside image");
                string forwarder=null;
                if (function>=ExportRva && (ulong)function<(ulong)ExportRva+ExportSize) {
                    forwarder=Ascii(function,Math.Min(256,checked((int)((ulong)ExportRva+ExportSize-function))));
                    Require(forwarder.Length>2 && forwarder.IndexOf('.')>0,"Invalid export forwarder");
                }
                return new Export { Rva=function,EatSlotRva=eatSlot,NamePointerRva=namePointer,NameRva=nameRva,OrdinalSlotRva=ordinalSlot,Ordinal=ordinal,Forwarder=forwarder,NameBytes=Encoding.ASCII.GetBytes(name+"\0") };
            }
            return null;
        }
        public byte[] ExpectedEntry(Export export,long actualBase) {
            Require(Executable(export.Rva,EntryBytes),"Export entry window is outside an executable section");
            byte[] expected=Bytes(export.Rva,EntryBytes);
            if (RelocRva==0) return expected;
            uint cursor=0;
            while(cursor<RelocSize) {
                Require((ulong)cursor+8<=RelocSize,"Truncated relocation block");
                int block=Offset(checked(RelocRva+cursor),8);
                uint page=U32(Data,block), size=U32(Data,block+4);
                Require(size>=8 && size%4==0 && (ulong)cursor+size<=RelocSize,"Malformed relocation block");
                int entries=Offset(checked(RelocRva+cursor+8),checked((int)size-8));
                for(int index=0;index<(size-8)/2;index++) {
                    ushort entry=U16(Data,entries+index*2); uint type=(uint)entry>>12;
                    if(type==0) continue;
                    uint target=checked(page+(uint)(entry&0xFFF));
                    Require((ulong)target+8<=Size,"Relocation outside image");
                    bool overlaps=(ulong)target+8>export.Rva && (ulong)target<(ulong)export.Rva+EntryBytes;
                    if(!overlaps) continue;
                    Require(type==10,"Unsupported relocation overlaps entry window");
                    ulong original=U64(Data,Offset(target,8));
                    ulong adjusted=unchecked(original+unchecked((ulong)actualBase-PreferredBase));
                    byte[] value=BitConverter.GetBytes(adjusted);
                    for(int b=0;b<8;b++) {
                        long position=(long)target+b-export.Rva;
                        if(position>=0 && position<EntryBytes) expected[(int)position]=value[b];
                    }
                }
                cursor=checked(cursor+size);
            }
            return expected;
        }
    }
    private static bool Equal(byte[] first,byte[] second) {
        if(first==null || second==null || first.Length!=second.Length) return false;
        for(int index=0;index<first.Length;index++) if(first[index]!=second[index]) return false;
        return true;
    }
    private static string Compare(Image disk,Image loaded,Export export,long actualBase,long resolved,Func<uint,int,byte[]> read) {
        if(disk.Machine!=loaded.Machine || disk.Timestamp!=loaded.Timestamp || disk.Size!=loaded.Size || disk.Checksum!=loaded.Checksum || (loaded.PreferredBase!=disk.PreferredBase && loaded.PreferredBase!=unchecked((ulong)actualBase)))
            return "INCOMPLETE|Loaded/backing-file PE identities differ; Windows servicing or file replacement can cause this";
        if(disk.ExportRva!=loaded.ExportRva || disk.ExportSize!=loaded.ExportSize)
            return "EXPORT_TABLE|Loaded export directory location differs from the matching backing file";
        if(!Equal(disk.Bytes(disk.ExportRva,40),read(disk.ExportRva,40))) return "EXPORT_TABLE|Loaded export directory metadata differs from the matching backing file";
        if(U32(read(export.NamePointerRva,4),0)!=export.NameRva || U16(read(export.OrdinalSlotRva,2),0)!=export.Ordinal || !Equal(export.NameBytes,read(export.NameRva,export.NameBytes.Length)))
            return "EXPORT_TABLE|Loaded export name or ordinal mapping differs from the matching backing file";
        uint actualRva=U32(read(export.EatSlotRva,4),0);
        if(actualRva!=export.Rva) return "EXPORT_TABLE|Loaded export target RVA 0x"+actualRva.ToString("X")+" differs from backing-file RVA 0x"+export.Rva.ToString("X");
        if(export.Forwarder!=null) {
            byte[] expectedForwarder=Encoding.ASCII.GetBytes(export.Forwarder+"\0");
            if(!Equal(expectedForwarder,read(export.Rva,expectedForwarder.Length))) return "EXPORT_TABLE|Loaded export forwarder text differs from the matching backing file";
            LastForwardersCompared++; return null;
        }
        long expectedAddress=checked(actualBase+export.Rva);
        if(resolved!=expectedAddress) return "EXPORT_RESOLVER|Resolved function address 0x"+resolved.ToString("X")+" differs from independent backing-file export address 0x"+expectedAddress.ToString("X");
        byte[] expected=disk.ExpectedEntry(export,actualBase), actual=read(export.Rva,EntryBytes);
        LastCodeWindowsCompared++;
        if(Equal(expected,actual)) return null;
        int differences=0,first=-1;
        for(int index=0;index<EntryBytes;index++) if(expected[index]!=actual[index]) { if(first<0) first=index;differences++; }
        return "CODE_DIFFERENCE|"+differences.ToString()+" of 64 entry bytes differ from matching disk code after DIR64 relocation normalization; first difference at +0x"+first.ToString("X")+". Hotpatching or instrumentation may also change code";
    }
    private static Image LoadFile(string path) {
        Image image;
        if(Files.TryGetValue(path,out image)) return image;
        FileInfo before=new FileInfo(path);
        Require(before.Exists && before.Length>0 && before.Length<=MaximumFileBytes,"Backing file unavailable or exceeds 32 MB bound");
        Require(Files.Count<16 && (long)cachedBytes+before.Length<=MaximumCachedBytes,"Backing-file cache limit reached");
        long length=before.Length,ticks=before.LastWriteTimeUtc.Ticks;
        byte[] data=new byte[checked((int)length)];int count=0;
        using(FileStream stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
            while(count<data.Length) { int received=stream.Read(data,count,data.Length-count); if(received==0) break;count+=received; }
            Require(count==data.Length && stream.ReadByte()<0,"Backing file changed while reading");
        }
        FileInfo after=new FileInfo(path);
        Require(after.Exists && after.Length==length && after.LastWriteTimeUtc.Ticks==ticks,"Backing file identity changed while reading");
        image=new Image(data,true);Files.Add(path,image);cachedBytes+=data.Length;return image;
    }
    public static string AuditExport(string dllName,string exportName) {
        try {
            Require(IntPtr.Size==8,"Export baseline requires 64-bit PowerShell");
            ProcessModule selected=null;
            foreach(ProcessModule module in Process.GetCurrentProcess().Modules) if(string.Equals(module.ModuleName,dllName,StringComparison.OrdinalIgnoreCase)) { selected=module;break; }
            if(selected==null) { LastUnavailable++;return "NOT_LOADED|Requested module is not loaded"; }
            string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\')+"\\";
            Require(selected.FileName.StartsWith(windows,StringComparison.OrdinalIgnoreCase),"Requested Windows API module is outside Windows");
            Image disk=LoadFile(selected.FileName);Export export=disk.FindExport(exportName);
            if(export==null) { LastUnavailable++;return "MISSING_EXPORT|Requested named export is absent from the backing file"; }
            long actualBase=selected.BaseAddress.ToInt64();uint available=checked((uint)selected.ModuleMemorySize);
            Require(available>=HeaderBytes && available<=MaximumImageBytes,"Loaded module extent unavailable");
            Func<uint,int,byte[]> read=delegate(uint rva,int count) {
                Require(count>0 && (ulong)rva+(uint)count<=available,"Read outside loaded module extent");
                byte[] bytes=new byte[count];IntPtr received;
                Require(ReadMemory(CurrentProcess(),new IntPtr(checked(actualBase+rva)),bytes,count,out received) && received.ToInt64()==count,"Bounded loaded-image read unavailable");
                return bytes;
            };
            Image loaded=new Image(read(0,HeaderBytes),false);
            Require(loaded.Size==available,"Loaded image size differs from module snapshot");
            LastExportsChecked++;
            return Compare(disk,loaded,export,actualBase,GetProcAddress(selected.BaseAddress,exportName).ToInt64(),read);
        } catch(Exception error) { LastUnavailable++;return "INCOMPLETE|Export/backing-file comparison unavailable: "+error.Message; }
    }
    public static string CompareImageBuffers(byte[] file,byte[] mapped,long actualBase,long resolved,string exportName) {
        try {
            Image disk=new Image(file,true),loaded=new Image(mapped,false);Export export=disk.FindExport(exportName);
            if(export==null) return "MISSING_EXPORT|Requested named export is absent from the backing file";
            Require((uint)mapped.Length>=loaded.Size,"Mapped fixture is truncated");
            Func<uint,int,byte[]> read=delegate(uint rva,int count) {
                Require(count>0 && (ulong)rva+(uint)count<=(ulong)mapped.Length,"Mapped fixture read outside bounds");
                byte[] value=new byte[count];Buffer.BlockCopy(mapped,checked((int)rva),value,0,count);return value;
            };
            return Compare(disk,loaded,export,actualBase,resolved,read);
        } catch(Exception error) { return "INCOMPLETE|Export/backing-file comparison unavailable: "+error.Message; }
    }
}
}
'@ -ErrorAction Stop
        return $true
    } catch { return $false }
}

function Get-NativeAuditModuleSnapshot {
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try {
        foreach ($module in $process.Modules) { @{Name=[string]$module.ModuleName;Path=[string]$module.FileName} }
    } finally { $process.Dispose() }
}

function Get-NativeExportBaselineEvidence {
    param([object[]]$Targets)
    $messages = New-Object 'System.Collections.Generic.List[string]'
    $optionalMissing = New-Object 'System.Collections.Generic.List[string]'
    $modules = @{}; $trusted = @{}; $incompleteGroups = @{}
    $requiredIncomplete = $false
    if (-not (Initialize-NativeExportAuditApi)) {
        return @{Messages=@('WARNING: Independent native export/code comparison unavailable');RequiredIncomplete=$true;ExportsChecked=0;CodeCompared=0;ForwardersCompared=0}
    }
    try {
        [RoR.NativeExportAudit]::BeginInspection()
        foreach ($module in @(Get-NativeAuditModuleSnapshot)) { $modules[[string]$module.Name] = [string]$module.Path }
    } catch { return @{Messages=@('WARNING: Native loaded-module identity coverage incomplete');RequiredIncomplete=$true;ExportsChecked=0;CodeCompared=0;ForwardersCompared=0} }
    foreach ($target in $Targets) {
        $dll = [string]$target.Module; $name = [string]$target.Export; $label = "$dll!$name"
        if (-not $modules.ContainsKey($dll)) {
            if ($target.Required) { $requiredIncomplete = $true; $messages.Add("WARNING: Required native module is not available for inspection -> $label") }
            else { $optionalMissing.Add($label+' (module not loaded)') }
            continue
        }
        $path = $modules[$dll]
        if (-not $trusted.ContainsKey($path)) {
            $trusted[$path] = $false
            try {
                $directory = [IO.Path]::GetDirectoryName($path)
                if ($directory -ine (Join-Path $env:SystemRoot 'System32')) { throw 'Expected API module is outside the Windows System32 directory' }
                $signature = Get-AuditAuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                if ([string]$signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
                    [string]$signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)(?:CN|O)="?Microsoft (?:Windows(?: Publisher)?|Corporation)(?:"|,|$)') { throw 'Backing-file Microsoft signature could not be verified' }
                $trusted[$path] = $true
            } catch { $messages.Add("WARNING: Native backing-file trust inspection incomplete -> $path ($($_.Exception.Message))") }
        }
        if (-not $trusted[$path]) { $requiredIncomplete = $true; continue }
        try {
            $detail = [RoR.NativeExportAudit]::AuditExport($dll,$name)
            if (-not $detail) { continue }
            $parts = $detail -split '\|',2
            $kind = $parts[0]; $reason = if ($parts.Count -gt 1) { $parts[1] } else { 'Unrecognized audit result' }
            switch ($kind) {
                'MISSING_EXPORT' {
                    if ($target.Required) { $requiredIncomplete=$true; $messages.Add("WARNING: Required native export is unavailable -> $label") }
                    else { $optionalMissing.Add($label+' (export not present)') }
                }
                'NOT_LOADED' { $requiredIncomplete=$true; $messages.Add("WARNING: Native module snapshot changed during inspection -> $label") }
                'INCOMPLETE' {
                    $requiredIncomplete=$true
                    $groupKey = "$dll|$reason"
                    if (-not $incompleteGroups.ContainsKey($groupKey)) { $incompleteGroups[$groupKey] = @{Module=$dll;Reason=$reason;Count=0} }
                    $incompleteGroups[$groupKey].Count++
                }
                'CODE_DIFFERENCE' { $messages.Add("WARNING: Native loaded code differs from its matching signed backing file: $label -> $reason") }
                'EXPORT_TABLE' { $messages.Add("FAILURE: Native export mapping differs from its matching signed backing file: $label -> $reason") }
                'EXPORT_RESOLVER' { $messages.Add("FAILURE: Native export resolver disagrees with the independent export table: $label -> $reason") }
                default { $requiredIncomplete=$true; $messages.Add("WARNING: Native export inspection returned an unsupported result -> $label") }
            }
        } catch { $requiredIncomplete=$true; $messages.Add("WARNING: Native export/code comparison failed for $label; coverage is incomplete") }
    }
    foreach ($groupKey in @($incompleteGroups.Keys | Sort-Object)) {
        $group = $incompleteGroups[$groupKey]
        $messages.Add("WARNING: Native export/code comparison incomplete for $($group.Module) ($($group.Count) export(s)) -> $($group.Reason); this is a coverage limit, not a detected hook")
    }
    if ($optionalMissing.Count -gt 0) { $messages.Add("INFO: Optional native targets not inspected: $($optionalMissing -join '; ')") }
    return @{
        Messages=@($messages.ToArray() | Select-Object -Unique); RequiredIncomplete=$requiredIncomplete
        ExportsChecked=[RoR.NativeExportAudit]::LastExportsChecked
        CodeCompared=[RoR.NativeExportAudit]::LastCodeWindowsCompared
        ForwardersCompared=[RoR.NativeExportAudit]::LastForwardersCompared
    }
}

function Get-PowerShellInjectionEvidence {
    param([string[]]$MemoryRecords,[string[]]$ThreadRecords,[object[]]$ApiObservations=@())
    $findings = New-Object 'System.Collections.Generic.List[string]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $regions = New-Object 'System.Collections.Generic.List[object]'
    $incomplete = $false
    $field = {
        param($Item,[string]$Name)
        if ($null -eq $Item) { return $null }
        if ($Item -is [Collections.IDictionary]) { if ($Item.Contains($Name)) { return $Item[$Name] }; return $null }
        $property = $Item.PSObject.Properties[$Name]
        if ($property) { return $property.Value }; return $null
    }
    foreach ($record in @($MemoryRecords) + @($ThreadRecords)) {
        if ($record -like 'SCAN_STATUS|*') {
            $incomplete = $true; $parts = $record -split '\|',3
            if ($parts.Count -ge 3) { $notes.Add("INFO: PowerShell injection inspection incomplete: $($parts[2])") }
        }
    }
    try {
        foreach ($message in @(Get-RobloxPrivateMemoryAlerts -ProcessId $PID -MemoryRecords @($MemoryRecords) -ThreadRecords @($ThreadRecords))) {
            if ($message -like 'FAILURE:*') { $findings.Add(([string]$message).Replace('Roblox','PowerShell')) }
            elseif ($message -match '(?i)(scan incomplete|inspection unavailable|malformed|overflow)') {
                $incomplete = $true; $notes.Add((([string]$message).Replace('Roblox','PowerShell') -replace '^WARNING:','INFO:'))
            }
        }
    } catch { $incomplete=$true; $notes.Add('INFO: PowerShell memory/thread correlation unavailable') }
    foreach ($record in @($MemoryRecords)) {
        if ($record -notlike 'PRIVEXEC|*') { continue }
        $parts = $record -split '\|',5
        if ($parts.Count -ne 5 -or $parts[4] -ne 'MANUAL_MAP_PE') { continue }
        [uint64]$start = 0; [uint64]$size = 0
        if ($parts[1] -notin @('RX','RWX','EXEC') -or $parts[2] -notmatch '^0x[0-9A-Fa-f]+$' -or
            -not [uint64]::TryParse(($parts[2] -replace '^0x',''),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$start) -or
            -not [uint64]::TryParse($parts[3],[ref]$size) -or $start -eq 0 -or $size -eq 0 -or $start -gt ([uint64]::MaxValue-$size)) {
            $incomplete=$true; $notes.Add('INFO: PowerShell injection inspection incomplete: malformed executable PE-region bounds'); continue
        }
        $regions.Add(@{Start=$start;End=($start+$size)})
    }
    foreach ($observation in @($ApiObservations)) {
        $owner = & $field $observation 'ProcessId'
        if ($null -ne $owner) {
            [int]$ownerId = 0
            if (-not [int]::TryParse([string]$owner,[ref]$ownerId) -or $ownerId -ne $PID) { continue }
        }
        $detail = [string](& $field $observation 'Detail')
        if ($detail -notmatch '^(ENTRYPOINT|BRANCH)\|') { continue }
        $addresses = @()
        if ($detail -like 'BRANCH|*') {
            $parts = $detail -split '\|',3
            if ($parts.Count -ge 2 -and $parts[1] -match '^(?:0x)?[0-9A-Fa-f]+$') { $addresses += ($parts[1] -replace '^0x','') }
            else { $addresses += @([regex]::Matches($detail,'->\s*0x([0-9A-Fa-f]+)') | ForEach-Object { $_.Groups[1].Value }) }
        } else {
            $targetMatch = [regex]::Match($detail,'(?i)^ENTRYPOINT\|(?:(?:Resolved API entrypoint|Branch destination)\s*0x([0-9A-Fa-f]+)\b|.*\sat\s*0x([0-9A-Fa-f]+)\b\s*\(purpose not established\))')
            if ($targetMatch.Success) { $addresses += $(if ($targetMatch.Groups[1].Success) { $targetMatch.Groups[1].Value } else { $targetMatch.Groups[2].Value }) }
        }
        foreach ($hexAddress in $addresses) {
            [uint64]$address = 0
            if (-not [uint64]::TryParse($hexAddress,[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$address)) { continue }
            if (@($regions | Where-Object { $address -ge $_.Start -and $address -lt $_.End }).Count -eq 0) { continue }
            $label = (([string](& $field $observation 'Module'))+'!'+([string](& $field $observation 'Export'))) -replace '[\x00-\x1F\x7F-\x9F]',' '
            $findings.Add("FAILURE: Possible native code injection in current PowerShell (PID $PID): $label redirects to private executable memory with validated PE headers at 0x$($address.ToString('X')); origin requires review")
            break
        }
    }
    return @{Findings=@($findings.ToArray() | Select-Object -Unique);Notes=@($notes.ToArray() | Select-Object -Unique);Incomplete=$incomplete}
}

function Get-CurrentPowerShellInjectionEvidence {
    param([object[]]$ApiObservations=@())
    if (-not (Initialize-ExternalScanApi)) { return @{Findings=@();Notes=@('INFO: Current PowerShell injection inspection unavailable');Incomplete=$true} }
    $memory = $null; $threads = $null
    try { $memory = [RoR.ExternalScan]::ScanProcessVirtualMemory($PID) } catch {}
    try { $threads = [RoR.ExternalScan]::ScanProcessUnbackedThreads($PID) } catch {}
    if ($null -eq $memory) { $memory = @('SCAN_STATUS|UNAVAILABLE|Current PowerShell memory inspection unavailable') }
    if ($null -eq $threads) { $threads = @('SCAN_STATUS|UNAVAILABLE|Current PowerShell thread-start inspection unavailable') }
    return Get-PowerShellInjectionEvidence -MemoryRecords @($memory) -ThreadRecords @($threads) -ApiObservations $ApiObservations
}

function Get-NtdllSyscallIntegrityAlerts {
    $alerts = @(); $apiObservations = @()
    if ([IntPtr]::Size -ne 8) { return @('INFO: Native injection inspection requires 64-bit PowerShell') }
    if (-not (Initialize-RoRIntegrityApi)) { return @('INFO: Native integrity API unavailable; injection inspection incomplete') }
    try { [RoR.IntegrityScan]::BeginHookInspection() } catch { return @('INFO: Native injection inspection could not initialize') }
    $ntTargets = @(
        'NtProtectVirtualMemory','NtDeviceIoControlFile','NtQueryDirectoryFile','NtQueryDirectoryFileEx',
        'NtCreateFile','NtOpenFile','NtOpenSection','NtMapViewOfSection','NtQuerySystemInformation',
        'NtQuerySystemInformationEx','NtOpenProcess','NtGetNextProcess','NtDuplicateObject',
        'NtReadVirtualMemory','NtQueryVirtualMemory','NtQueryInformationProcess','NtQueryValueKey',
        'NtEnumerateValueKey','NtQueryObject','NtQueryInformationThread','NtSetInformationThread',
        'NtAllocateVirtualMemory','NtFreeVirtualMemory','NtWriteVirtualMemory','NtDelayExecution'
    )
    $failedCalls = 0
    foreach ($name in $ntTargets) {
        try {
            $detail = [RoR.IntegrityScan]::GetModuleHookDetails('ntdll.dll',$name,$true)
            if ($detail) {
                $alerts += "WARNING: PowerShell native syscall entrypoint anomaly ntdll.dll!$name -> $detail"
                $apiObservations += @{Module='ntdll.dll';Export=$name;Detail=$detail;ProcessId=$PID}
            }
        } catch { $failedCalls++ }
    }
    $win32Targets = @(
        @('kernelbase.dll','DeviceIoControl'),@('kernelbase.dll','CreateFileW'),@('kernelbase.dll','FindFirstFileExW'),
        @('kernelbase.dll','FindNextFileW'),@('advapi32.dll','RegOpenKeyExW'),@('advapi32.dll','RegEnumValueW'),
        @('advapi32.dll','RegQueryValueExW'),@('user32.dll','GetWindowDisplayAffinity'),@('user32.dll','SetWindowDisplayAffinity'),
        @('user32.dll','EnumWindows'),@('user32.dll','EnumChildWindows'),@('user32.dll','GetWindowThreadProcessId'),
        @('user32.dll','IsWindowVisible'),@('user32.dll','GetWindowLongPtrW'),@('user32.dll','GetWindowTextW'),
        @('user32.dll','GetClassNameW'),@('dwmapi.dll','DwmGetWindowAttribute'),@('kernel32.dll','GetProcAddress'),
        @('kernel32.dll','GetModuleHandleW'),@('kernel32.dll','LoadLibraryExW'),@('kernel32.dll','OpenProcess'),
        @('kernelbase.dll','OpenProcess'),@('kernel32.dll','ReadProcessMemory'),@('kernelbase.dll','ReadProcessMemory'),
        @('kernel32.dll','VirtualQueryEx'),@('kernelbase.dll','VirtualQueryEx'),@('kernel32.dll','DuplicateHandle'),
        @('amsi.dll','AmsiScanBuffer'),@('amsi.dll','AmsiScanString'),@('amsi.dll','AmsiInitialize'),
        @('amsi.dll','AmsiOpenSession'),@('crypt32.dll','CertEnumCertificatesInStore'),
        @('wintrust.dll','WinVerifyTrust'),@('wintrust.dll','CryptCATAdminCalcHashFromFileHandle')
    )
    foreach ($pair in $win32Targets) {
        try {
            $detail = [RoR.IntegrityScan]::GetModuleHookDetails($pair[0],$pair[1],$false)
            if ($detail) {
                $alerts += "WARNING: PowerShell native API entrypoint anomaly $($pair[0])!$($pair[1]) -> $detail"
                $apiObservations += @{Module=$pair[0];Export=$pair[1];Detail=$detail;ProcessId=$PID}
            }
        } catch { $failedCalls++ }
    }
    $requiredNt = @('NtOpenProcess','NtReadVirtualMemory','NtQueryVirtualMemory','NtQueryInformationProcess','NtQuerySystemInformation','NtDuplicateObject','NtProtectVirtualMemory','NtDeviceIoControlFile','NtQueryObject')
    $baselineTargets = @()
    foreach ($name in $ntTargets) { $baselineTargets += @{Module='ntdll.dll';Export=$name;Required=($requiredNt -contains $name)} }
    foreach ($pair in $win32Targets) { $baselineTargets += @{Module=$pair[0];Export=$pair[1];Required=$false} }
    $baseline = Get-NativeExportBaselineEvidence -Targets $baselineTargets
    $alerts += @($baseline.Messages)
    if ($baseline.RequiredIncomplete) {
        if (-not ($alerts | Where-Object { $_ -like 'WARNING:*' -or $_ -like 'FAILURE:*' })) { $alerts += 'WARNING: Native comparison coverage is incomplete; no clean result can be established' }
        $alerts += 'INFO: Native inspection is partial; unavailable comparisons are coverage limits, not detected hooks'
    }
    $alerts += "INFO: Native coverage: $([RoR.IntegrityScan]::LastHookEntriesInspected) entrypoint classifiers, $($baseline.ExportsChecked) independent export checks, $($baseline.CodeCompared) 64-byte code comparisons, $($baseline.ForwardersCompared) forwarder comparisons"
    $readFailures = $failedCalls + [RoR.IntegrityScan]::LastHookReadFailures
    if ($readFailures -gt 0) { $alerts += "WARNING: Native entrypoint inspection incomplete: $readFailures reads or metadata probes unavailable" }

    if ([RoR.IntegrityScan]::LastHookEntriesInspected -eq 0) { $alerts += 'WARNING: No native entrypoints could be inspected; no clean result can be established' }
    elseif (-not ($alerts | Where-Object { $_ -like 'WARNING:*' -or $_ -like 'FAILURE:*' })) { $alerts = @('SUCCESS: No anomalies observed in the inspected native exports and entry-code windows') + $alerts }
    $alerts += 'INFO: Native inspection is read-only. Code differences can reflect Windows hotpatching or legitimate instrumentation and require review; a PASS covers only successfully inspected targets.'
    $alerts = @($alerts | Where-Object { $_ -notlike 'SUCCESS:*' } | ForEach-Object { $_ -replace '^(WARNING|FAILURE):','INFO:' })
    $injection = Get-CurrentPowerShellInjectionEvidence -ApiObservations $apiObservations
    $alerts += @($injection.Notes)
    $alerts += @($injection.Findings)
    if ($injection.Findings.Count -eq 0) {
        if ($injection.Incomplete -or $baseline.RequiredIncomplete -or $readFailures -gt 0 -or [RoR.IntegrityScan]::LastHookEntriesInspected -eq 0) { $alerts += 'INFO: PowerShell injection inspection incomplete; no injection finding was established in the available evidence' }
        else { $alerts = @('SUCCESS: No correlated code-injection indicators observed in inspected PowerShell memory') + $alerts }
    }
    return @($alerts | Select-Object -Unique)
}

function Get-ObsSavedValue {
    param($Object,[string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function ConvertFrom-ObsSavedIni {
    param([string]$Text)
    $result = @{}; $section = ''
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') { $section = $matches[1]; continue }
        if ($line -match '^\s*[;#]' -or $line -notmatch '^\s*([^=]+?)\s*=\s*(.*)$') { continue }
        $result["$section.$($matches[1])"] = $matches[2].Trim().Trim('"')
    }
    return $result
}

function Read-ObsSavedText {
    param([string]$LiteralPath,[int]$MaximumBytes = 8388608)
    if ($LiteralPath -notmatch '^[A-Za-z]:\\') { throw 'Only local drive paths are inspected' }
    $stream = [IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        if ($stream.Length -gt $MaximumBytes) { throw 'Saved OBS configuration exceeds the inspection limit' }
        $buffer = New-Object byte[] ($MaximumBytes + 1)
        $received = 0
        while ($received -lt $buffer.Length) {
            $count = $stream.Read($buffer,$received,$buffer.Length-$received)
            if ($count -eq 0) { break }
            $received += $count
        }
        if ($received -gt $MaximumBytes) { throw 'Saved OBS configuration exceeds the inspection limit' }
        return [Text.Encoding]::UTF8.GetString($buffer,0,$received).TrimStart([char]0xFEFF)
    } finally { $stream.Dispose() }
}

function Get-ObsSceneCoverageEvidence {
    param($Collection,[Nullable[bool]]$StudioMode = $null,[string]$CollectionLabel = 'selected collection')
    $alerts = @(); $sources = @((Get-ObsSavedValue $Collection 'sources')) + @((Get-ObsSavedValue $Collection 'groups'))
    $byName = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $byUuid = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($source in $sources) {
        if (-not $source) { continue }
        $name = [string](Get-ObsSavedValue $source 'name'); $uuid = [string](Get-ObsSavedValue $source 'uuid')
        if ($name) { $byName[$name] = $source }
        if ($uuid) { $byUuid[$uuid] = $source }
    }
    $preview = [string](Get-ObsSavedValue $Collection 'current_scene')
    $program = [string](Get-ObsSavedValue $Collection 'current_program_scene')
    if ($StudioMode -eq $true -and -not $program) { return 'INFO: OBS saved scene coverage unavailable: Studio Mode program scene is missing.' }
    if ($null -eq $StudioMode -and $program -and $preview -and $program -ne $preview) {
        return 'INFO: OBS saved scene coverage unavailable: preview and program scenes differ, and saved Studio Mode state is unavailable.'
    }
    $sceneName = if ($StudioMode -eq $true -and $program) { $program } else { $preview }
    if (-not $sceneName -or -not $byName.ContainsKey($sceneName)) { return 'INFO: OBS saved scene coverage unavailable: selected scene could not be resolved.' }
    if ((Get-ObsSavedValue $byName[$sceneName] 'id') -ne 'scene') { return 'INFO: OBS saved scene coverage unavailable: selected source is not a scene.' }
    $mode = if ($StudioMode -eq $true) { 'saved program scene' } else { 'saved selected scene' }
    $safeName = $sceneName -replace '[\r\n\x00-\x1F\x7F]',' '
    $safeCollection = $CollectionLabel -replace '[\r\n\x00-\x1F\x7F]',' '
    $found = New-Object 'System.Collections.Generic.List[object]'
    $limits = New-Object 'System.Collections.Generic.List[string]'
    $walk = {
        param($Source,$Trail,[int]$Depth)
        if ($Depth -gt 32) { $limits.Add('scene nesting exceeded 32 levels'); return }
        $name = [string](Get-ObsSavedValue $Source 'name')
        $uuid = [string](Get-ObsSavedValue $Source 'uuid')
        $key = if ($uuid) { "uuid:$uuid" } else { "name:$name" }
        if ($Trail.ContainsKey($key)) { $limits.Add('a scene/group reference cycle was skipped'); return }
        $nextTrail = @{}; foreach ($existing in $Trail.Keys) { $nextTrail[$existing] = $true }; $nextTrail[$key] = $true
        $enabled = Get-ObsSavedValue $Source 'enabled'
        if ($null -ne $enabled -and $enabled -eq $false) { return }
        $id = [string](Get-ObsSavedValue $Source 'id')
        $settings = Get-ObsSavedValue $Source 'settings'
        if ($id -in @('scene','group')) {
            foreach ($item in @((Get-ObsSavedValue $settings 'items'))) {
                if (-not $item -or (Get-ObsSavedValue $item 'group_item_backup') -eq $true) { continue }
                $visible = Get-ObsSavedValue $item 'visible'
                if ($null -eq $visible) { $limits.Add('a scene item had no saved visibility'); continue }
                if ($visible -ne $true) { continue }
                $scale = Get-ObsSavedValue $item 'scale'
                if ($scale -and ((Get-ObsSavedValue $scale 'x') -eq 0 -or (Get-ObsSavedValue $scale 'y') -eq 0)) { continue }
                $itemUuid = [string](Get-ObsSavedValue $item 'source_uuid'); $itemName = [string](Get-ObsSavedValue $item 'name')
                $child = $null
                if ($itemUuid -and $byUuid.ContainsKey($itemUuid)) { $child = $byUuid[$itemUuid] }
                elseif ($itemName -and $byName.ContainsKey($itemName)) { $child = $byName[$itemName] }
                if (-not $child) { $limits.Add('an enabled scene item could not be resolved'); continue }
                & $walk $child $nextTrail ($Depth+1)
            }
        } elseif ($id -in @('monitor_capture','game_capture','window_capture')) {
            $found.Add(@{Name=$name; Id=$id; Settings=$settings})
        }
    }
    & $walk $byName[$sceneName] @{} 0
    $display = @($found | Where-Object { $_.Id -eq 'monitor_capture' })
    $game = @($found | Where-Object { $_.Id -eq 'game_capture' })
    $window = @($found | Where-Object { $_.Id -eq 'window_capture' })
    $alerts += "INFO: OBS $mode '$safeName' in '$safeCollection': reachable enabled sources: display $($display.Count), game $($game.Count), window $($window.Count)."
    if (($game.Count + $window.Count) -gt 0 -and $display.Count -eq 0) {
        $alerts += "INFO: OBS saved capture scope: '$safeName' has game/window capture without a reachable enabled display-capture source. External desktop overlays may be outside this capture scope; this is not proof of cheating."
    }
    foreach ($source in $game) {
        $overlays = Get-ObsSavedValue $source.Settings 'capture_overlays'
        if ($overlays -ne $true) {
            $safeSource = $source.Name -replace '[\r\n\x00-\x1F\x7F]',' '
            $alerts += "INFO: OBS game-capture source '$safeSource' in the $mode does not enable capture_overlays; compatible third-party game overlays may be omitted."
        }
    }
    if (($display.Count + $game.Count + $window.Count) -eq 0) { $alerts += 'INFO: No supported desktop/game/window capture source was reachable in the saved selected scene; capture coverage could not be established.' }
    foreach ($limit in ($limits | Select-Object -Unique)) { $alerts += "INFO: OBS saved scene inspection incomplete: $limit." }
    $alerts += 'INFO: OBS settings are a saved configuration snapshot, not verification of live output, correct monitor selection, filters, cropping, or recorded pixels; display capture does not override capture-protected windows.'
    return @($alerts | Select-Object -Unique)
}

function Get-ObsCaptureCoverageAlerts {
    $processes = @(Get-Process -Name @('obs64','obs32') -ErrorAction SilentlyContinue)
    if ($processes.Count -eq 0) { return @() }
    $alerts = @(); $seen = @{}
    foreach ($process in $processes) {
        try {
            $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)" -ErrorAction Stop | Select-Object -First 1
            if (-not $procInfo -or -not $procInfo.ExecutablePath -or -not $procInfo.CommandLine) { throw 'OBS process launch/configuration location unavailable' }
            $exePath = [string]$procInfo.ExecutablePath
            $command = [string]$procInfo.CommandLine
            $root = Join-Path $env:APPDATA 'obs-studio'
            $portable = $command -match '(?:^|\s)(?:--portable|-p)(?:\s|$)'
            $installRoot = $null
            if ($exePath -match '(?i)^(.*)\\bin\\(?:64bit|32bit)\\obs(?:64|32)\.exe$') { $installRoot = $matches[1] }
            if ($installRoot -and ((Test-Path -LiteralPath (Join-Path $installRoot 'portable_mode.txt') -PathType Leaf) -or (Test-Path -LiteralPath (Join-Path $installRoot 'portable_mode') -PathType Leaf))) { $portable = $true }
            if ($portable) {
                if (-not $installRoot) { throw 'Portable OBS root could not be resolved' }
                $root = Join-Path $installRoot 'config\obs-studio'
            }
            if ($seen.ContainsKey($root)) { continue }; $seen[$root] = $true
            $global = @{}; $globalPath = Join-Path $root 'global.ini'
            if (Test-Path -LiteralPath $globalPath -PathType Leaf) { $global = ConvertFrom-ObsSavedIni (Read-ObsSavedText -LiteralPath $globalPath -MaximumBytes 1048576) }
            $userPath = Join-Path $root 'user.ini'
            $settings = if (Test-Path -LiteralPath $userPath -PathType Leaf) { ConvertFrom-ObsSavedIni (Read-ObsSavedText -LiteralPath $userPath -MaximumBytes 1048576) } else { $global }
            if ($global['Locations.Configuration'] -or $global['Locations.SceneCollections']) { throw 'Custom OBS configuration locations are not resolved by this audit' }
            $selected = [string]$settings['Basic.SceneCollectionFile']
            if (-not $selected -or $selected -in @('.','..') -or $selected -match '[\\/:*?"<>|\x00-\x1F]') { throw 'Selected OBS scene collection filename unavailable or invalid' }
            $launchCollection = [regex]::Match($command,'(?:^|\s)--collection\s+(?:"([^"]+)"|([^\s]+))')
            if ($launchCollection.Success) {
                $requested = if ($launchCollection.Groups[1].Success) { $launchCollection.Groups[1].Value } else { $launchCollection.Groups[2].Value }
                if ($requested -ne [string]$settings['Basic.SceneCollection']) { throw 'Launch collection differs from saved selection; active collection cannot be established' }
            }
            $scenePath = Join-Path (Join-Path $root 'basic\scenes') (($selected -replace '(?i)\.json$', '') + '.json')
            $collection = (Read-ObsSavedText -LiteralPath $scenePath) | ConvertFrom-Json -ErrorAction Stop
            $studio = $null
            if ($settings.ContainsKey('BasicWindow.PreviewProgramMode')) {
                if ($settings['BasicWindow.PreviewProgramMode'] -match '^(?i:true|1)$') { $studio = $true }
                elseif ($settings['BasicWindow.PreviewProgramMode'] -match '^(?i:false|0)$') { $studio = $false }
            }
            $alerts += @(Get-ObsSceneCoverageEvidence -Collection $collection -StudioMode $studio -CollectionLabel ([string]$settings['Basic.SceneCollection']))
            if ($settings['BasicWindow.HideOBSWindowsFromCapture'] -match '^(?i:true|1)$') { $alerts += 'INFO: OBS HideOBSWindowsFromCapture is enabled in saved settings; this hides OBS windows for privacy and does not establish gameplay overlay concealment.' }
        } catch {
            $alerts += "INFO: OBS saved capture-coverage inspection unavailable (PID $($process.Id)): $($_.Exception.Message)"
        }
    }
    return @($alerts | Select-Object -Unique)
}

function Get-StreamingProcessIntegrityAlerts {
    param([switch]$Live)
    $alerts = @()
    $recorders = @('obs64','obs32','streamlabs obs','streamlabs desktop','bdcam','action','action_x64','medal')
    $targets = @($recorders + @('discord','chrome','msedge','brave','firefox','opera','operagx','vivaldi','spotify','powershell','pwsh','fleasion') | Select-Object -Unique)
    if ($Live) { $targets = @($recorders) }
    $extReady = Initialize-ExternalScanApi
    $startupActive = $false
    try { $startupActive = Test-StartupAuditActive } catch {}
    $deferredBackgroundMemory = $false
    $scannedModules = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    foreach ($name in $targets) {
        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        if ($procs.Count -gt 4 -and $recorders -notcontains $name) {
            $selected = @($procs | Where-Object { $_.MainWindowHandle -ne 0 })
            foreach ($candidate in ($procs | Select-Object -First 4)) {
                if (@($selected | ForEach-Object { $_.Id }) -notcontains $candidate.Id) { $selected += $candidate }
            }
            $procs = $selected
        }
        foreach ($proc in $procs) {
            $appFindingStart = $alerts.Count
            $signatureEvidence = New-Object 'System.Collections.Generic.List[object]'
            $hostName = [string]$proc.Name
            $isRecorder = $recorders -contains $hostName.ToLowerInvariant()
            $mainPath = ''; $appDir = ''
            try { $mainPath = [string]$proc.Path; if ($mainPath) { $appDir = [IO.Path]::GetDirectoryName($mainPath) } } catch {}
            $modulePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $snapshotPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $snapshotReadable = $false
            try {
                foreach ($module in $proc.Modules) {
                    $modulePath = [string]$module.FileName
                    if ($modulePath) { [void]$modulePaths.Add($modulePath); [void]$snapshotPaths.Add($modulePath) }
                }
                if ($snapshotPaths.Count -eq 0) { throw 'Loaded-module snapshot returned no file paths' }
                $snapshotReadable = $true
            } catch {
                $alerts += "WARNING: Module snapshot unavailable for monitored app $hostName (PID $($proc.Id)); module-list comparisons are incomplete"
            }

            $memoryRecords = $null
            if ($extReady -and (-not $startupActive -or $isRecorder)) {
                try { $memoryRecords = [RoR.ExternalScan]::ScanProcessVirtualMemory([int]$proc.Id) } catch {}
            } elseif ($extReady -and $startupActive -and -not $isRecorder) {
                $deferredBackgroundMemory = $true
            }
            if ($null -eq $memoryRecords) {
                if ($isRecorder) { $alerts += "WARNING: Capture-host memory inspection unavailable for $hostName (PID $($proc.Id))" }
            } else {
                foreach ($record in @($memoryRecords)) {
                    if ($record -notlike 'IMAGE|*') { continue }
                    $mappedPath = $record.Substring(6)
                    if (-not $mappedPath -or $mappedPath -notmatch '(?i)\.dll$') { continue }
                    [void]$modulePaths.Add($mappedPath)
                    if ($snapshotReadable -and $snapshotPaths.Count -gt 0 -and -not $snapshotPaths.Contains($mappedPath)) {
                        $isWindows = $env:SystemRoot -and $mappedPath.StartsWith($env:SystemRoot + '\',[StringComparison]::OrdinalIgnoreCase)
                        $isAppDir = $appDir -and $mappedPath.StartsWith($appDir + '\',[StringComparison]::OrdinalIgnoreCase)
                        if (-not $isWindows -and -not $isAppDir) {
                            $alerts += "INFO: Mapped DLL absent from monitored-app module snapshot: $hostName (PID $($proc.Id)) -> $mappedPath; snapshot differences alone do not establish injection"
                        }
                    }
                }
                if ($isRecorder) {
                    $threadRecords = $null
                    try { $threadRecords = [RoR.ExternalScan]::ScanProcessUnbackedThreads([int]$proc.Id) } catch {}
                    if ($null -eq $threadRecords) { $threadRecords = @('SCAN_STATUS|UNAVAILABLE|Capture-host thread-start inspection unavailable') }
                    foreach ($finding in @(Get-RobloxPrivateMemoryAlerts -ProcessId ([int]$proc.Id) -MemoryRecords @($memoryRecords) -ThreadRecords @($threadRecords))) {
                        $hostFinding=([string]$finding).Replace('Roblox',$hostName)
                        if ($hostName -in @('obs64','obs32') -and $hostFinding -like 'WARNING: Private executable memory detected*' -and
                            -not @($memoryRecords | Where-Object { $_ -like 'PRIVEXEC|*|MANUAL_MAP_PE' }).Count) {
                            $hostFinding=$hostFinding -replace '^WARNING:', 'INFO:'
                        }
                        if ($hostName -in @('obs64','obs32') -and $hostFinding -like 'WARNING: *thread start address*private*' -and
                            -not @($memoryRecords | Where-Object { $_ -like 'PRIVEXEC|*|MANUAL_MAP_PE' }).Count) {
                            $hostFinding=$hostFinding -replace '^WARNING:', 'INFO:'
                        }
                        $alerts += $hostFinding
                    }
                } else {
                    foreach ($status in @($memoryRecords | Where-Object { $_ -like 'SCAN_STATUS|*' })) {
                        $parts = $status -split '\|',3
                        if ($parts.Count -ge 3) { $alerts += "WARNING: Monitored-app memory inspection incomplete: $hostName (PID $($proc.Id)): $($parts[2])" }
                    }
                }
            }

            foreach ($path in $modulePaths) {
                if (-not $path -or ($mainPath -and [string]::Equals($path,$mainPath,[StringComparison]::OrdinalIgnoreCase))) { continue }
                if ($env:SystemRoot -and $path.StartsWith($env:SystemRoot + '\',[StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($path -like "$env:ProgramData\Microsoft\Windows Defender\Platform\*") { continue }
                if (-not $scannedModules.Add("$($proc.Id)|$path")) { continue }
                if (-not (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) {
                    $signatureEvidence.Add((Get-AppFileSignatureEvidence -Path $path -Assessment @{Status='NotFound'}))
                    $alerts += "WARNING: Monitored-app module backing file unavailable: $hostName (PID $($proc.Id)) -> $path; mapping remains observable, signature unavailable, storage source not established"
                    continue
                }
                $signature = Get-FileSignatureAssessment -Path $path
                $fileEvidence = Get-AppFileSignatureEvidence -Path $path -Assessment $signature
                $signatureEvidence.Add($fileEvidence)
                $status = if ($signature.Status) { [string]$signature.Status } else { 'Unknown' }
                if ($status -eq 'Valid') { continue }
                $label = switch ($status) {
                    'NotSigned' { if ($fileEvidence.Category -eq 'Unsigned') { 'unsigned' } else { 'an invalid or unverifiable signature' } }
                    'HashMismatch' { 'signature hash mismatch' }
                    'NotTrusted' { 'untrusted signature' }
                    'NotFound' { 'signature unavailable (file no longer present)' }
                    'Error' { 'signature verification unavailable' }
                    'Unknown' { 'signature status unavailable' }
                    default { "signature status $status" }
                }
                $alerts += "WARNING: Monitored-app loaded/mapped module has $label`: $hostName (PID $($proc.Id)) -> $path; this alone does not establish a malicious plugin or capture bypass"
            }
            if ($alerts.Count -gt $appFindingStart) {
                $executableEvidence = Get-AppFileSignatureEvidence -Path $mainPath
                $signatureIncomplete = (-not $snapshotReadable -or $null -eq $memoryRecords -or @($memoryRecords | Where-Object { $_ -like 'SCAN_STATUS|*' }).Count -gt 0)
                $memoryOnlyCount = @($memoryRecords | Where-Object { $_ -like 'PRIVEXEC|*|MANUAL_MAP_PE' }).Count
                $summary = Format-AppModuleSignatureSummary -Observations @($signatureEvidence.ToArray()) -ExecutableEvidence $executableEvidence -Scope 'reviewed non-Windows/non-Defender loaded/mapped DLL files' -Incomplete $signatureIncomplete -MemoryOnlyImages $memoryOnlyCount
                $alerts += "INFO: App file signatures: $hostName (PID $($proc.Id))`n  $summary"
            }
        }
    }

    if (Get-Command -Name Get-ObsCaptureCoverageAlerts -CommandType Function -ErrorAction SilentlyContinue) {
        $alerts += @(Get-ObsCaptureCoverageAlerts)
    }
    if ($deferredBackgroundMemory) {
        $alerts += 'INFO: Full address-space scans of non-recorder background apps deferred to live monitoring; loaded-module checks retained'
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No additional monitored-app memory or module anomalies observed in inspected evidence' }
    return @($alerts | Select-Object -Unique)
}

function Get-TransparentOverlayAlerts {
    try { [void](Initialize-ExternalScanApi) } catch {}
    return Get-CaptureWindowEvidenceAlerts
}

function Get-TaskManagerIntegrityAlerts {
    $alerts = @()

    $ifeoKeys = @('Taskmgr.exe', 'procexp.exe', 'procexp64.exe')
    foreach ($exe in $ifeoKeys) {
        $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
        if (Test-Path $ifeoPath) {
            $debugger = (Get-ItemProperty -Path $ifeoPath -ErrorAction SilentlyContinue).Debugger
            if ($debugger) {
                if ($exe -eq 'Taskmgr.exe' -and ($debugger -match 'procexp(64)?\.exe')) {
                    $cleanDbg = $debugger.Trim('"', "'")
                    $dbgSig = if (Test-Path $cleanDbg) { Get-AuditAuthenticodeSignature -LiteralPath $cleanDbg -ErrorAction SilentlyContinue } else { $null }
                    if ($dbgSig -and $dbgSig.Status -eq 'Valid' -and ($dbgSig.SignerCertificate.Subject -match 'Microsoft|Sysinternals')) {
                        $alerts += "INFO: Task Manager replaced by Sysinternals Process Explorer: $cleanDbg"
                    } else {
                        $alerts += "FAILURE: Taskmgr.exe redirected to untrusted debugger: $debugger"
                    }
                } else {
                    $alerts += "FAILURE: IFEO Redirection detected on $($exe)! Launches: $debugger"
                }
            }
        }
    }

    $viewerNames = @('procexp', 'procexp64') + @($script:OwnViewerNames | ForEach-Object { $_ -replace '\.exe$', '' })
    $peProcesses = @(Get-Process -Name $viewerNames -ErrorAction SilentlyContinue | Where-Object { -not $script:TrapProcessIds.ContainsKey([int]$_.Id) })
    if ($peProcesses) {
        foreach ($proc in $peProcesses) {
            $processAlertStart = $alerts.Count
            $observations = New-Object 'System.Collections.Generic.List[object]'
            $seenModulePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $moduleIncomplete = $false
            $path = ''
            try { $path = [string]$proc.Path } catch {}
            $imageSignature = $null
            if ($path -and (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) {
                try { $imageSignature = Get-AuditAuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch {}
                $executableEvidence = Get-AppFileSignatureEvidence -Path $path -Assessment $imageSignature
                $imageStatus = if ($imageSignature) { [string]$imageSignature.Status } else { 'Unavailable' }
                if (-not $imageSignature -or $imageSignature.Status -ne 'Valid' -or -not $imageSignature.SignerCertificate -or ($imageSignature.SignerCertificate.Subject -notmatch 'Microsoft|Sysinternals')) {
                    $alerts += "FAILURE: Process Explorer ($($proc.Name) PID $($proc.Id)) binary signature invalid: $imageStatus -> $path"
                }
            } else {
                $executableEvidence = Get-AppFileSignatureEvidence -Path $path -Assessment @{Status='NotFound'}
                $alerts += "WARNING: Process executable path or backing file unavailable for $($proc.Name) (PID $($proc.Id)); signature unavailable"
            }
            try {
                $loadedModules = $proc.Modules
                if (-not $loadedModules) { throw 'Loaded-module enumeration returned no inventory' }
                foreach ($mod in $loadedModules) {
                    $modPath = [string]$mod.FileName
                    if ([string]::IsNullOrWhiteSpace($modPath)) { continue }
                    if ($path -and [string]::Equals($modPath,$path,[StringComparison]::OrdinalIgnoreCase)) { continue }
                    if ($modPath.StartsWith($env:SystemRoot,[StringComparison]::OrdinalIgnoreCase)) { continue }
                    if (-not $seenModulePaths.Add($modPath.Replace('/','\'))) { continue }
                    if (-not (Test-Path -LiteralPath $modPath -PathType Leaf -ErrorAction SilentlyContinue)) {
                        $observations.Add((Get-AppFileSignatureEvidence -Path $modPath -Assessment @{Status='NotFound'}))
                        $alerts += "WARNING: Process Explorer module backing file unavailable (PID $($proc.Id)) -> $modPath; signature unavailable"
                        continue
                    }
                    $sigInfo = Get-FileSignatureAssessment -Path $modPath
                    $fileEvidence = Get-AppFileSignatureEvidence -Path $modPath -Assessment $sigInfo
                    $observations.Add($fileEvidence)
                    if ($sigInfo.IsSelfSigned) {
                        $alerts += "FAILURE: Module with SELF-SIGNED certificate in Process Explorer PID $($proc.Id) -> $($mod.ModuleName) [Signer: $($sigInfo.Signer)] -> $modPath"
                        continue
                    }
                    if (-not $sigInfo.IsSigned) {
                        $label = switch ($fileEvidence.Category) {
                            'Unsigned' { 'Unsigned module' }
                            'Signed' { 'Signed module requires trust-policy review' }
                            'Invalid' { 'Invalid/untrusted-signature module' }
                            default { 'Module signature unavailable' }
                        }
                        $level = if ($fileEvidence.Category -eq 'Unavailable') { 'WARNING' } else { 'FAILURE' }
                        $alerts += "${level}: $label in Process Explorer PID $($proc.Id) -> $($mod.ModuleName) [$($fileEvidence.Status)] -> $modPath"
                    } elseif (Test-UserLandProcessPath -ExecutablePath $modPath) {
                        $alerts += "WARNING: Userland module in Process Explorer PID $($proc.Id) -> $modPath"
                    }
                }
            } catch {
                $moduleIncomplete = $true
                $alerts += "WARNING: Could not inspect modules for $($proc.Name) (PID $($proc.Id))"
            }
            if ($alerts.Count -gt $processAlertStart -or $executableEvidence.Category -ne 'Signed') {
                $summary = Format-AppModuleSignatureSummary -Observations @($observations.ToArray()) -ExecutableEvidence $executableEvidence -Scope 'reviewed non-Windows loaded DLL files' -Incomplete $moduleIncomplete
                $alerts += "INFO: App file signatures: $($proc.Name) (PID $($proc.Id))`n  $summary"
            }
        }
    }

    $taskmgrBinary = "$env:SystemRoot\System32\Taskmgr.exe"
    $taskmgrSignature = $null
    if (-not (Test-Path $taskmgrBinary)) {
        $alerts += 'FAILURE: Taskmgr.exe missing from System32!'
    } else {
        $taskmgrSignature = Get-AuditAuthenticodeSignature -LiteralPath $taskmgrBinary -ErrorAction SilentlyContinue
        if (-not $taskmgrSignature -or $taskmgrSignature.Status -ne 'Valid' -or -not $taskmgrSignature.SignerCertificate -or $taskmgrSignature.SignerCertificate.Subject -notmatch 'Microsoft Windows') {
            $status = if ($taskmgrSignature) { [string]$taskmgrSignature.Status } else { 'Unavailable' }
            $alerts += "FAILURE: Taskmgr.exe binary signature invalid/missing: $status"
        }
    }

    $tmProcesses = @(Get-Process -Name 'Taskmgr' -ErrorAction SilentlyContinue | Where-Object { -not $script:TrapProcessIds.ContainsKey([int]$_.Id) })
    if ($tmProcesses) {
        foreach ($proc in $tmProcesses) {
            $processAlertStart = $alerts.Count
            $observations = New-Object 'System.Collections.Generic.List[object]'
            $seenModulePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $moduleIncomplete = $false
            $path = ''
            try { $path = [string]$proc.Path } catch {}
            if ($path -and $path -ne $taskmgrBinary) {
                $alerts += "FAILURE: Taskmgr is running from abnormal path: $path"
            }
            if ($path -and [string]::Equals($path,$taskmgrBinary,[StringComparison]::OrdinalIgnoreCase)) {
                $executableEvidence = Get-AppFileSignatureEvidence -Path $path -Assessment $taskmgrSignature
            } elseif ($path) {
                $executableEvidence = Get-AppFileSignatureEvidence -Path $path
            } else {
                $executableEvidence = Get-AppFileSignatureEvidence -Path $path -Assessment @{Status='NotFound'}
                $alerts += "WARNING: Process executable path or backing file unavailable for $($proc.Name) (PID $($proc.Id)); signature unavailable"
            }
            try {
                $loadedModules = $proc.Modules
                if (-not $loadedModules) { throw 'Loaded-module enumeration returned no inventory' }
                foreach ($mod in $loadedModules) {
                    $modPath = [string]$mod.FileName
                    if ([string]::IsNullOrWhiteSpace($modPath)) { continue }
                    if ($path -and [string]::Equals($modPath,$path,[StringComparison]::OrdinalIgnoreCase)) { continue }
                    if ($modPath.StartsWith($env:SystemRoot,[StringComparison]::OrdinalIgnoreCase)) { continue }
                    if (-not $seenModulePaths.Add($modPath.Replace('/','\'))) { continue }
                    if (-not (Test-Path -LiteralPath $modPath -PathType Leaf -ErrorAction SilentlyContinue)) {
                        $observations.Add((Get-AppFileSignatureEvidence -Path $modPath -Assessment @{Status='NotFound'}))
                        $alerts += "WARNING: Taskmgr module backing file unavailable (PID $($proc.Id)) -> $modPath; signature unavailable"
                        continue
                    }
                    $sigInfo = Get-FileSignatureAssessment -Path $modPath
                    $fileEvidence = Get-AppFileSignatureEvidence -Path $modPath -Assessment $sigInfo
                    $observations.Add($fileEvidence)
                    if ($sigInfo.IsSelfSigned) {
                        $alerts += "FAILURE: Module with SELF-SIGNED certificate in Taskmgr PID $($proc.Id) -> $($mod.ModuleName) [Signer: $($sigInfo.Signer)] -> $modPath"
                        continue
                    }
                    if (-not $sigInfo.IsSigned) {
                        $label = switch ($fileEvidence.Category) {
                            'Unsigned' { 'Unsigned module' }
                            'Signed' { 'Signed module requires trust-policy review' }
                            'Invalid' { 'Invalid/untrusted-signature module' }
                            default { 'Module signature unavailable' }
                        }
                        $level = if ($fileEvidence.Category -eq 'Unavailable') { 'WARNING' } else { 'FAILURE' }
                        $alerts += "${level}: $label in Taskmgr PID $($proc.Id) -> $($mod.ModuleName) [$($fileEvidence.Status)] -> $modPath"
                    }
                }
            } catch {
                $moduleIncomplete = $true
                $alerts += "WARNING: Could not inspect modules for $($proc.Name) (PID $($proc.Id))"
            }
            if ($alerts.Count -gt $processAlertStart -or $executableEvidence.Category -ne 'Signed') {
                $summary = Format-AppModuleSignatureSummary -Observations @($observations.ToArray()) -ExecutableEvidence $executableEvidence -Scope 'reviewed non-Windows loaded DLL files' -Incomplete $moduleIncomplete
                $alerts += "INFO: App file signatures: $($proc.Name) (PID $($proc.Id))`n  $summary"
            }
        }
    }

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: Process Explorer & Task Manager integrity verified (no IFEO hijack, signed modules intact)') + $alerts
    }
    return @($alerts | Select-Object -Unique)
}

function Get-MemoryIntegrityAlerts {
    $alerts = @()
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'

    try {
        $enabled = Get-ItemPropertyValue -Path $regPath -Name 'Enabled' -ErrorAction Stop
        if ($enabled -eq 1) {
            $alerts += 'SUCCESS: Memory Integrity (HVCI) enabled'
        } else {
            $alerts += 'WARNING: Memory Integrity (HVCI) disabled'
        }
    } catch {
        $alerts += 'WARNING: Memory Integrity (HVCI) status unavailable'
    }

    return $alerts
}

function Get-ActiveDefenderThreatAlerts {
    $alerts = @()

    if (-not $script:DefenderAvailable) {
        $alerts += 'WARNING: Windows Defender PowerShell module/cmdlets unavailable'
        return $alerts
    }

    try {
        $threats = @(Defender\Get-MpThreat -ErrorAction Stop | Where-Object {
            $_.IsActive -eq $true
        })

        if ($threats.Count -eq 0) {
            $alerts += 'SUCCESS: No active Microsoft Defender threats'
        } else {
            foreach ($threat in $threats) {
                $name = [string]$threat.ThreatName
                $resources = [string]$threat.Resources
                if ($resources) {
                    $alerts += "FAILURE: Active Defender threat -> $name | $resources"
                } else {
                    $alerts += "FAILURE: Active Defender threat -> $name"
                }
            }
        }
    } catch {
        $alerts += 'WARNING: Unable to query active Microsoft Defender threats'
    }

    return $alerts
}

function Get-RegistryToolProcessHits {
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $messages = @()

    foreach ($procName in @('regedit.exe', 'reg.exe')) {
        try {
            Get-CimInstance Win32_Process -Filter "Name='$procName'" -ErrorAction Stop | ForEach-Object {
                $procId = [int]$_.ProcessId
                if (-not $seen.Add($procId)) { return }
                $path = [string]$_.ExecutablePath
                $cmd = [string]$_.CommandLine
                $label = "$procName (PID $procId)"
                if ($path) { $label += " -> $path" }
                if ($cmd) { $label += " [$cmd]" }
                $messages += $label
            }
        } catch {}
    }

    return $messages
}

$script:WindhawkProcessName = 'windhawk.exe'
$script:WindhawkWatchPaths = @(
    (Join-Path $env:USERPROFILE 'Downloads\windhawk.exe'),
    (Join-Path ${env:ProgramFiles} 'Windhawk\windhawk.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Windhawk\windhawk.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Windhawk\windhawk.exe')
)

function Get-WindhawkProcessHits {
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $messages = @()

    try {
        Get-CimInstance Win32_Process -Filter "Name='$($script:WindhawkProcessName)'" -ErrorAction Stop | ForEach-Object {
            $procId = [int]$_.ProcessId
            if (-not $seen.Add($procId)) { return }
            $path = [string]$_.ExecutablePath
            $label = "$($script:WindhawkProcessName) (PID $procId)"
            if ($path) { $label += " -> $path" }
            $messages += $label
        }
    } catch {}

    return $messages
}

function Get-WindhawkStep1Alerts {
    $alerts = @()
    $hits = @(Get-WindhawkProcessHits)

    if ($hits.Count -gt 0) {
        foreach ($hit in $hits) {
            $alerts += "FAILURE: Windhawk running $hit"
        }
        return $alerts
    }

    $foundPaths = @()
    foreach ($p in ($script:WindhawkWatchPaths | Select-Object -Unique)) {
        if ($p -and (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue)) {
            $foundPaths += $p
        }
    }
    if ($foundPaths.Count -gt 0) {
        foreach ($p in $foundPaths) {
            $alerts += "WARNING: Windhawk found $p"
        }
        return $alerts
    }

    $alerts += 'SUCCESS: Windhawk not detected'
    return $alerts
}

function Get-LocalSpectreFolder {
    if (!$env:LOCALAPPDATA) { return }
    $path = Join-Path $env:LOCALAPPDATA 'Spectre'
    if (Test-Path -LiteralPath $path -PathType Container) { return $path }
}

function Get-LocalSpectreAlerts {
    $folder = Get-LocalSpectreFolder
    if ($folder) { return "WARNING: Spectre-named folder in Local AppData: $folder (name match only)" }
    return 'SUCCESS: No Spectre folder found at the root of Local AppData'
}

function Get-CheatFolderHits {
    $hits = New-Object 'System.Collections.Generic.HashSet[string]'
    $spectre = Get-LocalSpectreFolder
    if ($spectre) { [void]$hits.Add($spectre) }
    $scanPaths = @(Get-UserFolders -Kind @('Downloads','Desktop')) + @(
        $env:LOCALAPPDATA,
        $env:APPDATA,
        $env:ProgramData,
        $env:TEMP,
        "$env:SystemDrive\"
    )

    foreach ($scanPath in $scanPaths) {
        if (-not (Test-Path $scanPath)) { continue }

        $maxDepth = 2
        if ($scanPath -eq "$env:SystemDrive\") { $maxDepth = 1 }

        Get-ChildItem -Path $scanPath -Directory -Recurse -Depth $maxDepth -ErrorAction SilentlyContinue | ForEach-Object {
            $nameLower = $_.Name.ToLower()
            $matched = Get-MatchedCheatKeyword -Text $nameLower -FolderName
            if ($matched) { [void]$hits.Add($_.FullName) }
        }
    }

    return @($hits)
}

function Get-BamHistoryAlerts {
    $alerts = @()
    $historyFound = $false
    $volMap = Get-MountedVolumeMap
    $histVolMap = Get-HistoricalVolumeMap
    $logonTime = Get-LogonTime
    $roots = @(
        'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
        'SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'
    )

    foreach ($root in $roots) {
        try {
            $rootKey = Open-LocalMachineRegistryKey -SubKeyPath $root
            if (-not $rootKey) { continue }
            $historyFound = $true

            foreach ($sidName in $rootKey.GetSubKeyNames()) {
                if ($sidName -eq 'S-1-5-18') { continue }
                $sidKey = $rootKey.OpenSubKey($sidName)
                if (-not $sidKey) { continue }

                foreach ($valueName in $sidKey.GetValueNames()) {
                    if (-not $valueName) { continue }
                    $raw = $sidKey.GetValue($valueName)
                    if (-not $raw -or $raw.Length -lt 8) { continue }

                    $hex = [System.BitConverter]::ToString($raw[7..0]) -replace '-', ''
                    $ranTime = $null
                    $ranAt = 'unknown time'
                    try {
                        $ranTime = [DateTime]::FromFileTime([Convert]::ToInt64($hex, 16))
                        $ranAt = Get-Date $ranTime -Format 'yyyy-MM-dd HH:mm:ss'
                    } catch {}

                    $resolvedPath = $null
                    $isUnmountedVol = $false
                    $isRemovableVol = $false
                    $diskDesc = ''
                    if ($valueName -match '^(\\Device\\HarddiskVolume\d+)\\(.+)$') {
                        $vKey = $matches[1].ToLowerInvariant()
                        $vRel = $matches[2]
                        if ($volMap.Count -gt 0) {
                            if ($volMap.ContainsKey($vKey)) {
                                $resolvedPath = Join-Path $volMap[$vKey].Root $vRel
                                if ($volMap[$vKey].VolumeLabel) { $diskDesc = " [Disk: '$($volMap[$vKey].VolumeLabel)']" }
                                if ($volMap[$vKey].DriveType -eq 'Removable') { $isRemovableVol = $true }
                            } else {
                                $isUnmountedVol = $true
                                if ($histVolMap.ContainsKey($vKey)) {
                                    $diskDesc = " [$($histVolMap[$vKey])]"
                                }
                            }
                        } else {
                            $resolvedPath = Join-Path $env:SystemDrive $vRel
                        }
                    } elseif ($valueName -match '^[A-Za-z]:\\') {
                        $resolvedPath = $valueName
                    }
                    $leaf = Split-Path -Leaf $valueName

                    $kw = Get-MatchedCheatKeyword -Text $valueName
                    if (-not $kw -and $resolvedPath) { $kw = Get-MatchedCheatKeyword -Text $resolvedPath }

                    if ($kw) {
                        $alerts += "$(Get-CheatKeywordLevel $kw): Execution history [$kw] '$leaf' ran $ranAt -> $valueName$diskDesc"
                        continue
                    }

                    if ($ranTime -and $ranTime -ge $logonTime) {
                        if ($isUnmountedVol) {
                            continue
                        }
                        if ($isRemovableVol) {
                            continue
                        }
                        if ($resolvedPath -and (Test-UntrustedUserProgramPath -Path $resolvedPath)) {
                            if (Test-Path -LiteralPath $resolvedPath -PathType Leaf) {
                                $status = Get-CachedSignatureStatus -Path $resolvedPath
                                if ($status -ne 'Valid') {
                                    $alerts += "WARNING: Unsigned executable in recent run history: $resolvedPath ($status)"
                                }
                            }
                        }
                    }
                }
                $sidKey.Close()
            }
            $rootKey.Close()
        } catch {}
    }

    if (-not $historyFound) { return @('WARNING: Execution history could not be read (missing registry key or not administrator)') }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No suspicious entries in execution history.' }
    return @($alerts | Select-Object -Unique)
}

function Get-BamRegistryFingerprints {
    $fps = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $roots = @(
        'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
        'SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'
    )

    foreach ($root in $roots) {
        try {
            $rootKey = Open-LocalMachineRegistryKey -SubKeyPath $root
            if (-not $rootKey) { continue }

            foreach ($sidName in $rootKey.GetSubKeyNames()) {
                if ($sidName -eq 'S-1-5-18') { continue }
                $sidKey = $rootKey.OpenSubKey($sidName)
                if (-not $sidKey) { continue }

                foreach ($valueName in $sidKey.GetValueNames()) {
                    if ($valueName) { [void]$fps.Add("$root|$sidName|$valueName") }
                }
                $sidKey.Close()
            }
            $rootKey.Close()
        } catch {}
    }

    return @($fps)
}

function Get-PrefetchFileNames {
    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $prefetchPath = "$env:WINDIR\Prefetch"
    if (-not (Test-Path $prefetchPath)) { return @($names) }

    try {
        Get-ChildItem -Path $prefetchPath -Filter "*.pf" -ErrorAction Stop | ForEach-Object {
            [void]$names.Add($_.Name)
        }
    } catch {}

    return @($names)
}

$script:TamperLogFailureWarned = @{}

function Get-TamperLogEvents {
    param(
        [datetime]$Since,
        [string]$LogFile
    )

    $events = @()
    $filters = @(
        @{ LogName = 'Security'; Id = 1102 },
        @{ LogName = 'System'; Id = 104 }
    )

    foreach ($filter in $filters) {
        try {
            $filter.StartTime = $Since
            Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | ForEach-Object { $events += $_ }
        } catch {
            if ($_.Exception.Message -notmatch '(?i)no events were found') {
                $warnKey = "winevent|$($filter.LogName)"
                if (-not $script:TamperLogFailureWarned.ContainsKey($warnKey)) {
                    $script:TamperLogFailureWarned[$warnKey] = $true
                    Write-MonitorAlert -Message "WARNING: Could not query '$($filter.LogName)' log for tamper events ($($_.Exception.Message))" -LogFile $LogFile -Color Yellow
                }
            }
        }
    }

    return $events
}

$script:CursorSchemeValueNames = @(
    '(Default)', 'Arrow', 'Help', 'AppStarting', 'Wait', 'Crosshair', 'IBeam',
    'NWPen', 'No', 'SizeNS', 'SizeWE', 'SizeNWSE', 'SizeNESW', 'SizeAll',
    'UpArrow', 'Hand', 'CursorBaseSize'
)

function Expand-CursorPath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    return [Environment]::ExpandEnvironmentVariables($Path)
}

function Get-CursorSchemeState {
    $state = @{}
    $keyPath = 'HKCU:\Control Panel\Cursors'
    if (-not (Test-Path $keyPath)) { return $state }

    foreach ($name in $script:CursorSchemeValueNames) {
        try {
            $state[$name] = [string](Get-ItemPropertyValue -Path $keyPath -Name $name -ErrorAction Stop)
        } catch {
            $state[$name] = ''
        }
    }
    return $state
}

function Get-CursorSchemeChanges {
    param(
        [hashtable]$Baseline,
        [hashtable]$Current
    )

    $changes = @()
    foreach ($name in $script:CursorSchemeValueNames) {
        $old = if ($Baseline.ContainsKey($name)) { [string]$Baseline[$name] } else { '' }
        $new = if ($Current.ContainsKey($name)) { [string]$Current[$name] } else { '' }
        if ($old -eq $new) { continue }

        $displayOld = Expand-CursorPath $old
        $displayNew = Expand-CursorPath $new
        $msg = "$name changed: '$displayOld' -> '$displayNew'"

        if ($displayNew -match '(?i)\.(cur|ani)$' -and $displayNew -notmatch '(?i)\\windows\\cursors\\') {
            $msg += ' [non-standard cursor path]'
        }

        $kw = Get-MatchedCheatKeyword -Text $displayNew
        if ($kw) { $msg += " [keyword: $kw]" }

        $changes += $msg
    }
    return $changes
}

$script:NvidiaShadowPlayFtsRegPath = 'SOFTWARE\NVIDIA Corporation\Global\NvApp\ShadowPlay\FTS'

function Test-NvidiaGpuPresent {
    try {
        $gpus = Get-CimInstance Win32_VideoController -ErrorAction Stop | Select-Object -ExpandProperty Name
        foreach ($gpu in $gpus) {
            if ($gpu -match '(?i)nvidia') { return $true }
        }
    } catch {}
    return $false
}

function Get-NvidiaShadowPlayFtsState {
    $state = @{
        Exists = $false
        Values = @{}
    }

    try {
        $key = Open-LocalMachineRegistryKey -SubKeyPath $script:NvidiaShadowPlayFtsRegPath
        if (-not $key) { return $state }

        $state.Exists = $true
        foreach ($name in $key.GetValueNames()) {
            $raw = $key.GetValue($name)
            if ($raw -is [int]) {
                $state.Values[$name] = [int]$raw
            } elseif ($raw -is [byte[]] -and $raw.Length -ge 4) {
                $state.Values[$name] = [BitConverter]::ToInt32($raw, 0)
            } else {
                $state.Values[$name] = [string]$raw
            }
        }
        $key.Close()
    } catch {}

    return $state
}

function Get-NvidiaShadowPlayFtsAlerts {
    $alerts = @()
    $state = Get-NvidiaShadowPlayFtsState
    $nvidiaGpu = Test-NvidiaGpuPresent

    if (-not $nvidiaGpu) {
        $alerts += 'SUCCESS: NVIDIA ShadowPlay N/A'
        return $alerts
    }

    if (-not $state.Exists -or $state.Values.Count -eq 0) {
        $alerts += 'SUCCESS: ShadowPlay FTS not present'
        return $alerts
    }

    foreach ($name in ($state.Values.Keys | Sort-Object)) {
        $alerts += "SUCCESS: ShadowPlay FTS $name = $($state.Values[$name])"
    }

    return $alerts
}

function Get-MainCplProcessHits {
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $messages = @()

    foreach ($procName in @('rundll32.exe', 'control.exe')) {
        try {
            Get-CimInstance Win32_Process -Filter "Name='$procName'" -ErrorAction Stop | ForEach-Object {
                $cmd = [string]$_.CommandLine
                if ($cmd -notmatch '(?i)main\.cpl') { return }
                if (-not $seen.Add([int]$_.ProcessId)) { return }
                $messages += "main.cpl opened PID $($_.ProcessId)"
            }
        } catch {}
    }

    return $messages
}

$script:CheatKeywords = @(
    'matcha', 'valex', 'aimmy', 'keyauth', 'xeno', 'xenos', 'melatonin', 'serotonin', 'ghostify', 'dx9ware', 'unicore',
    'ntfsdump', 'eulen', 'hammafia', 'redengine', 'susano', 'fleasion', 'gofasthook',
    'jjsploit', 'solara', 'krampus', 'sirhurt', 'seliware', 'synapsez', 'synapse z', 'synapse-z', 'madium', 'isaeva', 'wearedevs',
    'krnl', 'fluxus', 'valyse', 'vegax', 'rbxcli', 'cheatengine', 'cheat engine', 'extremeinjector', 'extreme injector'
)
$script:BoundedCheatKeywords = @('matcha', 'xeno', 'xenos', 'solara', 'valex', 'eulen', 'madium', 'unicore')
$script:AmbiguousCheatKeywords = @(
    'matrix', 'photon', 'loader', 'clarity', 'severe', 'evolve', 'lumen', 'monolith', 'lattice', 'potassium', 'atlanta', 'bypass',
    'spectre', 'aegis', 'isabelle', 'volt', 'skript', 'wave', 'velocity', 'volcano', 'lynx', 'athena', 'lucid', 'ronin', 'reamer', 'celery'
)
$script:KeywordFillerWords = @(
    'cheat', 'cheats', 'hack', 'hacks', 'external', 'internal', 'executor', 'injector', 'launcher', 'client', 'roblox', 'rbx', 'free',
    'cracked', 'crack', 'setup', 'installer', 'bootstrapper', 'hub', 'new', 'latest', 'release', 'win', 'x64', 'x86', 'premium', 'aimbot', 'esp',
    'wtf', 'gg', 'cc', 'xyz', 'lol', 'vip', 'shop', 'pro'
)
$script:CheatContextWords = @('cheat', 'cheats', 'hack', 'hacks', 'external', 'internal', 'executor', 'injector', 'roblox', 'rbx', 'aimbot', 'esp', 'cracked')
$script:FolderOnlyKeywords = @('map')

function Test-KeywordTokenMatch {
    param(
        [string]$Text,
        [string]$Keyword
    )

    if ([string]::IsNullOrWhiteSpace($Text) -or [string]::IsNullOrWhiteSpace($Keyword)) { return $false }
    $escaped = [regex]::Escape($Keyword)
    return [regex]::IsMatch($Text, "(?i)(^|[\\_\s\-\.])(($escaped))($|[\\_\s\-\.])")
}

function Test-TrustedProcessPath {
    param([string]$ExecutablePath)

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $true }
    $path = $ExecutablePath.ToLower().Replace('/', '\')
    $prefixes = @(
        "$($env:SystemRoot.ToLower())\",
        "$($env:ProgramFiles.ToLower())\"
    )
    $pf86 = ${env:ProgramFiles(x86)}
    if ($pf86) { $prefixes += "$($pf86.ToLower())\" }
    foreach ($prefix in $prefixes) {
        if ($path.StartsWith($prefix)) { return $true }
    }
    return $false
}

$script:MasqueradeProcessPaths = @{
    'svchost.exe'       = @('\windows\system32\svchost.exe', '\windows\syswow64\svchost.exe')
    'explorer.exe'      = @('\windows\explorer.exe')
    'csrss.exe'         = @('\windows\system32\csrss.exe')
    'lsass.exe'         = @('\windows\system32\lsass.exe')
    'services.exe'      = @('\windows\system32\services.exe')
    'smss.exe'          = @('\windows\system32\smss.exe')
    'winlogon.exe'      = @('\windows\system32\winlogon.exe')
    'dwm.exe'           = @('\windows\system32\dwm.exe')
    'taskhostw.exe'     = @('\windows\system32\taskhostw.exe')
    'runtimebroker.exe' = @('\windows\system32\runtimebroker.exe')
    'conhost.exe'       = @('\windows\system32\conhost.exe', '\windows\syswow64\conhost.exe')
    'dllhost.exe'       = @('\windows\system32\dllhost.exe', '\windows\syswow64\dllhost.exe')
    'spoolsv.exe'       = @('\windows\system32\spoolsv.exe')
    'wininit.exe'       = @('\windows\system32\wininit.exe')
    'sihost.exe'        = @('\windows\system32\sihost.exe')
    'fontdrvhost.exe'   = @('\windows\system32\fontdrvhost.exe')
}

function Get-CheatKeywordLevel {
    param([string]$Keyword)
    if ($script:AmbiguousCheatKeywords -contains $Keyword -or $script:FolderOnlyKeywords -contains $Keyword) { return 'WARNING' }
    return 'FAILURE'
}

function Test-AmbiguousKeywordComponent {
    param([string]$Component,[string]$Keyword)
    $name = [regex]::Replace($Component, '(?i)\.(exe|dll|sys|bat|cmd|ps1|lnk|zip|rar|7z|cfg|json)\b.*$', '')
    $tokens = @($name.ToLowerInvariant() -split '[^a-z0-9]+' | Where-Object { $_ })
    if ($tokens -notcontains $Keyword) { return $false }
    foreach ($token in $tokens) {
        if ($token -eq $Keyword -or $token -match '^v?\d+[a-z]?$') { continue }
        if ($script:KeywordFillerWords -contains $token -or $script:AmbiguousCheatKeywords -contains $token) { continue }
        return $false
    }
    return $true
}

function Get-AmbiguousKeywordLabel {
    param([string]$Component,[string]$Keyword)
    if ($Keyword -notin @('loader','bypass')) {
        foreach ($token in ($Component -split '[^a-z0-9]+')) {
            if ($script:CheatContextWords -contains $token) { return "$Keyword $token" }
        }
    }
    return $Keyword
}

function Get-MatchedCheatKeyword {
    param(
        [string]$Text,
        [switch]$FolderName
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = [regex]::Replace($Text, '(?i)([\\/]users[\\/])[^\\/]+(?=[\\/])', '$1-')
    $lower = $clean.ToLowerInvariant()

    foreach ($kw in $script:CheatKeywords) {
        if ($script:BoundedCheatKeywords -contains $kw) {
            if ([regex]::IsMatch($lower, "(?<![a-z])$([regex]::Escape($kw))(?![a-z])|(?<![a-z])$([regex]::Escape($kw))(?=external|internal|executor|cheat|hack|loader|launcher|client|setup|install|crack|free|bootstrap|tea)")) { return $kw }
        } elseif ($kw.Length -le 4) {
            if (Test-KeywordTokenMatch -Text $lower -Keyword $kw) { return $kw }
        } elseif ($lower.Contains($kw)) {
            return $kw
        }
    }

    if ($lower -notmatch '^(?:[a-z]:|\\device\\harddiskvolume\d+|\\systemroot)?\\windows\\') {
        $inProgramFiles = $lower -match '^(?:[a-z]:|\\device\\harddiskvolume\d+)\\program files(?: \(x86\))?\\'
        foreach ($component in ($lower -split '[\\/"]+')) {
            if (-not $component) { continue }
            foreach ($kw in $script:AmbiguousCheatKeywords) {
                if (-not $component.Contains($kw)) { continue }
                if ($inProgramFiles -and $kw -in @('loader','bypass')) { continue }
                if (Test-AmbiguousKeywordComponent -Component $component -Keyword $kw) { return (Get-AmbiguousKeywordLabel -Component $component -Keyword $kw) }
            }
        }
    }

    if ($FolderName) {
        foreach ($kw in $script:FolderOnlyKeywords) { if ($lower.Trim() -eq $kw) { return $kw } }
    }
    return $null
}

function Get-PersistenceAlerts {
    $alerts = @()

    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )

    foreach ($keyPath in $runKeys) {
        try {
            $props = Get-ItemProperty -Path $keyPath -ErrorAction Stop
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -match '^PS(Path|ParentPath|ChildName|Provider)$') { continue }
                $value = [string]$prop.Value
                $kw = Get-MatchedCheatKeyword -Text $value
                if (-not $kw) { $kw = Get-MatchedCheatKeyword -Text $prop.Name }
                if ($kw) {
                    $alerts += "$(Get-CheatKeywordLevel $kw): Autorun entry [$kw] '$($prop.Name)' in $keyPath -> $value"
                }
            }
        } catch {}
    }

    $startupFolders = @()
    try { $startupFolders += [Environment]::GetFolderPath('Startup') } catch {}
    try { $startupFolders += [Environment]::GetFolderPath('CommonStartup') } catch {}

    foreach ($folder in ($startupFolders | Select-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($folder) -or -not (Test-Path -LiteralPath $folder)) { continue }
        Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | ForEach-Object {
            $kw = Get-MatchedCheatKeyword -Text $_.Name
            if ($kw) { $alerts += "$(Get-CheatKeywordLevel $kw): Startup item [$kw] -> $($_.FullName)" }
        }
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
            $task = $_
            if ($task.TaskPath -like '\Microsoft\Windows\*' -and $task.Author -match '(?i)^Microsoft') { return }

            $actions = @($task.Actions | ForEach-Object {
                if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() }
                elseif ($_.ClassId) { "(COM handler $($_.ClassId))" }
                else { '(no command)' }
            })
            $actionText = $actions -join '; '
            $lowerAction = $actionText.ToLower()
            $label = "'$($task.TaskPath)$($task.TaskName)' -> $actionText"

            $scriptHost = $lowerAction -match 'powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32'
            $marker     = $lowerAction -match 'bypass|hidden|encodedcommand|-enc |-e |appdata|temp\\|downloads|iex|invoke-expression|downloadstring'
            if ($scriptHost -and $marker) {
                $alerts += "FAILURE: Scheduled task launches a hidden/bypass script $label"
                return
            }

            $kw = Get-MatchedCheatKeyword -Text $actionText
            if ($kw) {
                $alerts += "$(Get-CheatKeywordLevel $kw): Scheduled task [$kw] $label"
                return
            }

            $nameKw = Get-MatchedCheatKeyword -Text $task.TaskName
            if ($nameKw) { $alerts += "WARNING: Scheduled task name contains [$nameKw] $label" }
        }
    } catch {
        $alerts += 'WARNING: Could not enumerate scheduled tasks.'
    }

    $alerts += @(Get-ExtendedPersistenceAlerts)

    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No suspicious autorun/persistence entries found.' }
    return @($alerts | Select-Object -Unique)
}

function Get-ExtendedPersistenceAlerts {
    $alerts = @()

    foreach ($keyPath in @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )) {
        try {
            $dlls = [string](Get-ItemPropertyValue -Path $keyPath -Name 'AppInit_DLLs' -ErrorAction Stop)
            if (-not [string]::IsNullOrWhiteSpace($dlls)) {
                $load = 0
                try { $load = [int](Get-ItemPropertyValue -Path $keyPath -Name 'LoadAppInit_DLLs' -ErrorAction Stop) } catch {}
                $state = if ($load -eq 1) { 'enabled' } else { 'not enabled' }
                $alerts += "WARNING: AppInit_DLLs set ($state) -> $dlls"
            }
        } catch {}
    }

    foreach ($ifeoRoot in @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )) {
        try {
            Get-ChildItem -Path $ifeoRoot -ErrorAction Stop | ForEach-Object {
                $exeName = $_.PSChildName
                $debugger = $null
                try { $debugger = [string](Get-ItemPropertyValue -Path $_.PSPath -Name 'Debugger' -ErrorAction Stop) } catch {}
                if ($debugger) {
                    if ($exeName -match '(?i)roblox') {
                        $alerts += "FAILURE: Game launch trigger: IFEO Debugger on $exeName -> $debugger"
                    } else {
                        $alerts += "WARNING: IFEO Debugger on $exeName -> $debugger"
                    }
                }
            }
        } catch {}
    }

    try {
        Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction Stop | ForEach-Object {
            $mon = ''
            try { $mon = [string](Get-ItemPropertyValue -Path $_.PSPath -Name 'MonitorProcess' -ErrorAction Stop) } catch {}
            if ($mon) {
                $level = if ($_.PSChildName -match '(?i)roblox') { 'FAILURE' } else { 'WARNING' }
                $alerts += "${level}: SilentProcessExit monitor on $($_.PSChildName) -> $mon"
            }
        }
    } catch {}

    try {
        Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction Stop | ForEach-Object {
            $cls = $_.CimClass.CimClassName
            if ($cls -eq 'NTEventLogEventConsumer' -and $_.Name -eq 'SCM Event Log Consumer') { return }
            $detail = ''
            if ($cls -eq 'CommandLineEventConsumer') { $detail = [string]$_.CommandLineTemplate }
            elseif ($cls -eq 'ActiveScriptEventConsumer') { $detail = ([string]$_.ScriptText) -replace '\s+', ' ' }
            if ($detail.Length -gt 160) { $detail = $detail.Substring(0, 160) + '...' }
            if ($cls -match 'CommandLine|ActiveScript') {
                $alerts += "WARNING: WMI event consumer '$($_.Name)' ($cls) -> $detail"
            } else {
                $alerts += "INFO: WMI event consumer '$($_.Name)' ($cls)"
            }
        }
    } catch {}

    try {
        $count = 0
        Get-ChildItem -Path 'HKCU:\Software\Classes\CLSID' -ErrorAction Stop | ForEach-Object {
            $count++
            if ($count -gt 400) { return }

            $inproc = Join-Path $_.PSPath 'InprocServer32'
            $target = $null
            try { $target = [string](Get-ItemPropertyValue -Path $inproc -Name '(default)' -ErrorAction Stop) } catch {}
            if ($target) {
                $expanded = Resolve-ExecutablePathFromCommandLine -CommandLine $target
                if ($expanded) {
                    $exists = $false
                    try { $exists = Test-Path -LiteralPath $expanded -PathType Leaf -ErrorAction SilentlyContinue } catch {}
                    $kw = Get-MatchedCheatKeyword -Text $expanded
                    if ($kw) {
                        $alerts += "$(Get-CheatKeywordLevel $kw): COM InprocServer32 hijack [$kw] $($_.PSChildName) -> $expanded"
                    } elseif ($exists -and (-not (Test-SignedByShippedRoot -Path $expanded)) -and (Test-UserLandProcessPath -ExecutablePath $expanded)) {
                        $alerts += "WARNING: COM InprocServer32 hijack candidate $($_.PSChildName) -> $expanded (unsigned userland DLL)"
                    }
                }
            }

            $localsvr = Join-Path $_.PSPath 'LocalServer32'
            $targetExe = $null
            try { $targetExe = [string](Get-ItemPropertyValue -Path $localsvr -Name '(default)' -ErrorAction Stop) } catch {}
            if ($targetExe) {
                $expandedExe = Resolve-ExecutablePathFromCommandLine -CommandLine $targetExe
                if ($expandedExe) {
                    $existsExe = $false
                    try { $existsExe = Test-Path -LiteralPath $expandedExe -PathType Leaf -ErrorAction SilentlyContinue } catch {}
                    $kwExe = Get-MatchedCheatKeyword -Text $expandedExe
                    if ($kwExe) {
                        $alerts += "$(Get-CheatKeywordLevel $kwExe): COM LocalServer32 hijack [$kwExe] $($_.PSChildName) -> $expandedExe"
                    } elseif ($existsExe -and (-not (Test-SignedByShippedRoot -Path $expandedExe)) -and (Test-UntrustedUserProgramPath -Path $expandedExe)) {
                        $alerts += "WARNING: COM LocalServer32 registration $($_.PSChildName) -> $expandedExe (unsigned userland executable - potential COM overlay)"
                    }
                }
            }
        }
    } catch {}

    return $alerts
}

function Resolve-ExecutablePathFromCommandLine {
    param([string]$CommandLine)

    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }

    $expanded = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($expanded.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $expanded = $expanded.Substring(4)
    } elseif ($expanded.StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)) {
        $expanded = $expanded.Substring(4)
    }

    $match = [regex]::Match($expanded, '^\s*"([^"]+)"')
    if ($match.Success) { return $match.Groups[1].Value }

    $match = [regex]::Match($expanded, '^\s*(?<path>.*?\.sys)(?:\s+.*)?$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($match.Success) { return $match.Groups['path'].Value.Trim().Trim('"') }

    $tokens = $expanded -split '\s+'
    if ($tokens.Count -gt 1) {
        for ($i = $tokens.Count; $i -ge 1; $i--) {
            $candidate = ($tokens[0..($i - 1)] -join ' ').Trim().Trim('"')
            if (-not $candidate) { continue }
            try {
                if (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction Stop) {
                    return $candidate
                }
            } catch {}
        }
    }

    $match = [regex]::Match($expanded, '^\s*(\S+)')
    if ($match.Success) { return $match.Groups[1].Value.Trim('"') }

    return $null
}

function Normalize-KernelDriverPath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }

    $path = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))

    if ($path.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $path.Substring(4)
    } elseif ($path.StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $path.Substring(4)
    }

    if ($path.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $env:SystemRoot + $path.Substring(11)
    } elseif ($path.StartsWith('SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = Join-Path $env:SystemRoot $path.Substring(11)
    } elseif ($path.StartsWith('System32\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = Join-Path $env:SystemRoot $path
    }

    return $path.Trim('"')
}

function Resolve-KernelDriverImagePath {
    param(
        [string]$ServiceName,
        [string]$PathName
    )

    $candidates = New-Object 'System.Collections.Generic.List[string]'

    $direct = Resolve-ExecutablePathFromCommandLine -CommandLine $PathName
    if ($direct) { [void]$candidates.Add($direct) }

    if ($ServiceName) {
        try {
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
            $imagePath = Get-ItemPropertyValue -Path $regPath -Name ImagePath -ErrorAction Stop
            $fromRegistry = Resolve-ExecutablePathFromCommandLine -CommandLine ([string]$imagePath)
            if ($fromRegistry) { [void]$candidates.Add($fromRegistry) }
        } catch {}
    }

    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        $normalized = Normalize-KernelDriverPath -Path $candidate
        if ([string]::IsNullOrWhiteSpace($normalized)) { continue }

        try {
            if (Test-Path -LiteralPath $normalized -PathType Leaf -ErrorAction Stop) {
                return (Get-Item -LiteralPath $normalized -Force -ErrorAction Stop).FullName
            }
        } catch {}
    }

    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        $normalized = Normalize-KernelDriverPath -Path $candidate
        if ($normalized) { return $normalized }
    }

    return $null
}

function Get-SuspiciousDriverAlerts {
    $alerts = @()
    $incomplete = 0
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        $drivers = @(Get-CimInstance -ClassName Win32_SystemDriver -Property Name,PathName,State,Started -Filter "State='Running' OR Started=TRUE" -OperationTimeoutSec 10 -ErrorAction Stop |
            Where-Object { $_.State -eq 'Running' -or $_.Started -eq $true })
    } catch {
        return @('WARNING: Loaded-driver signature coverage unavailable; current drivers could not be enumerated')
    }
    if ($drivers.Count -eq 0) { return @('WARNING: Loaded-driver signature coverage unavailable; Windows listed no drivers') }

    foreach ($driver in $drivers) {
        $path = $null
        try { $path = Resolve-KernelDriverImagePath -ServiceName ([string]$driver.Name) -PathName ([string]$driver.PathName) } catch {}
        if ([string]::IsNullOrWhiteSpace($path)) { $incomplete++; continue }
        $key = "$($driver.Name)|$path"
        if (-not $seen.Add($key)) { continue }
        try {
            $signature = Get-AuditAuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            $status = [string]$signature.Status
            if ($status -eq 'Valid') { continue }
            if ($status -eq 'NotSigned' -and -not $signature.SignerCertificate) {
                $alerts += "WARNING: Currently loaded unsigned kernel driver: $($driver.Name) -> $path"
            } elseif ($status -in @('HashMismatch','NotTrusted')) {
                $alerts += "WARNING: Currently loaded kernel driver has a bad signature ($status): $($driver.Name) -> $path"
            } else {
                $incomplete++
            }
        } catch {
            $incomplete++
        }
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No unsigned currently loaded drivers found among verified files' }
    if ($incomplete -gt 0) {
        $alerts += "INFO: Loaded-driver signature inspection incomplete for $incomplete driver(s); unavailable or unverifiable results were not classified as unsigned"
    }
    return @($alerts | Select-Object -Unique)
}

function Normalize-ProcessImagePath {
    param([string]$ExecutablePath)

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $null }

    $path = [Environment]::ExpandEnvironmentVariables($ExecutablePath.Trim().Trim('"')).Replace('/', '\')
    if ($path.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $path.Substring(4)
    } elseif ($path.StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $path.Substring(4)
    }

    try {
        if ([IO.Path]::IsPathRooted($path)) {
            $path = [IO.Path]::GetFullPath($path)
        }
    } catch {}

    return $path.TrimEnd('\')
}

function Test-ClarityExpectedProcessPath {
    param(
        [string]$ProcessName,
        [string]$ExecutablePath
    )

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $false }

    $nameLower = ([string]$ProcessName).ToLower().Trim()
    if (-not $nameLower.EndsWith('.exe')) { $nameLower += '.exe' }
    $path = Normalize-ProcessImagePath -ExecutablePath $ExecutablePath
    if ([string]::IsNullOrWhiteSpace($path)) { return $false }

    $root = Normalize-ProcessImagePath -ExecutablePath $env:SystemRoot
    $programData = Normalize-ProcessImagePath -ExecutablePath $env:ProgramData
    $leaf = Split-Path -Leaf $path

    switch ($nameLower) {
        'svchost.exe' {
            foreach ($suffix in @('\windows\system32\svchost.exe', '\windows\syswow64\svchost.exe')) {
                if ($path.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            }
            return $false
        }
        'msmpeng.exe' {
            $prefix = Join-Path $programData 'Microsoft\Windows Defender\Platform'
            $prefix = Normalize-ProcessImagePath -ExecutablePath $prefix
            return ($leaf -ieq 'MsMpEng.exe' -and $path.StartsWith(($prefix + '\'), [StringComparison]::OrdinalIgnoreCase))
        }
        'tiworker.exe' {
            return ($leaf -ieq 'TiWorker.exe' -and $path.StartsWith(($root + '\'), [StringComparison]::OrdinalIgnoreCase) -and $path.Substring($root.Length).IndexOf('\', [StringComparison]::Ordinal) -ge 0)
        }
        default { return $false }
    }
}

function Test-MasqueradeProcessPath {
    param(
        [string]$ProcessName,
        [string]$ExecutablePath
    )

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $null }
    $nameLower = ([string]$ProcessName).ToLower()
    if (-not $nameLower.EndsWith('.exe')) { $nameLower += '.exe' }
    if (-not $script:MasqueradeProcessPaths.ContainsKey($nameLower)) { return $null }

    $path = Normalize-ProcessImagePath -ExecutablePath $ExecutablePath
    $systemRoot = Normalize-ProcessImagePath -ExecutablePath $env:SystemRoot
    $systemRootPrefix = $systemRoot + '\'

    if (-not $path.StartsWith($systemRootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        return "Windows process '$ProcessName' running from non-standard path: $ExecutablePath"
    }

    foreach ($legitSuffix in $script:MasqueradeProcessPaths[$nameLower]) {
        if ($path.EndsWith($legitSuffix, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    }

    return "Windows process '$ProcessName' running from non-standard path: $ExecutablePath"
}

function Get-RunningKeywordLevel {
    param([string]$Keyword,[string]$Path)
    $level = Get-CheatKeywordLevel $Keyword
    if ($level -eq 'FAILURE' -or $Keyword -eq 'loader' -or -not $Path) { return $level }
    $signature = Get-FileSignatureAssessment -Path $Path
    if ($signature.IsSigned) { return 'INFO' }
    if ($signature.IsSelfSigned -or $signature.Status -in @('NotSigned','HashMismatch','NotTrusted')) { return 'FAILURE' }
    return $level
}

function Get-SuspiciousProcessHits {
    $hits = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $messages = @()

    try {
        Get-CimInstance -ClassName Win32_Process -Property Name,ExecutablePath,ProcessId -OperationTimeoutSec 10 -ErrorAction Stop | ForEach-Object {
            $procName = $_.Name
            $procPath = $_.ExecutablePath
            $procId = $_.ProcessId

            $masquerade = Test-MasqueradeProcessPath -ProcessName $procName -ExecutablePath $procPath
            if ($masquerade) {
                $key = "masquerade|$procName|$procPath"
                if ($hits.Add($key)) { $messages += "FAILURE: Masquerade $procName (PID $procId)" }
            }

            $nameKw = Get-MatchedCheatKeyword -Text $procName
            if ($nameKw) {
                $key = "name|$procName|$nameKw"
                if ($hits.Add($key)) { $messages += "$(Get-RunningKeywordLevel $nameKw $procPath): $procName (PID $procId) [$nameKw]" }
            }

            if ($procPath) {
                $pathKw = Get-MatchedCheatKeyword -Text $procPath
                $protected = $pathKw -and (Test-TrustedProcessPath -ExecutablePath $procPath)
                if ($pathKw -and (-not $protected -or (Get-CachedSignatureStatus -Path $procPath) -in @('NotSigned','HashMismatch','NotTrusted','UntrustedRoot'))) {
                    $key = "path|$procPath|$pathKw|$procId"
                    $level = if ($protected) { 'WARNING' } else { Get-RunningKeywordLevel $pathKw $procPath }
                    if ($hits.Add($key)) { $messages += "${level}: $procPath (PID $procId) [$pathKw]" }
                }
            }
        }
    } catch {
        $messages += "WARNING: Process path inspection incomplete; process-name fallback used ($($_.Exception.Message))"
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $nameKw = Get-MatchedCheatKeyword -Text $_.Name
            if ($nameKw) {
                $key = "name|$($_.Name)|$nameKw"
                if ($hits.Add($key)) { $messages += "$(Get-CheatKeywordLevel $nameKw): $($_.Name) (PID $($_.Id)) [$nameKw]" }
            }
        }
    }

    return $messages
}

$script:MonitorProcessAllowlist = @(
    'robloxplayerbeta.exe',
    'fishstrap.exe',
    'robloxcrashhandler.exe',
    'bloxstrap.exe'
)

function Test-NoImagePathIgnoredProcess {
    param([string]$ProcessName)

    if ([string]::IsNullOrWhiteSpace($ProcessName)) { return $true }
    return $ProcessName -match '(?i)^(svchost|conhost|dllhost|RuntimeBroker|WmiPrvSE|SearchHost|ShellHost|ctfmon|sihost|taskhostw|spoolsv|lsass|services|smss|csrss|wininit|winlogon|fontdrvhost|dwm|explorer|msedgewebview2|SecurityHealthService|audiodg|smartscreen|SearchIndexer|Registry|NisSrv|MpDefenderCoreService|MsMpEng)\.exe$'
}

function Test-ShouldLogProcessMonitorEvent {
    param($Proc)

    $seriousReasons = @($Proc.Reasons | Where-Object { $_ -ne 'no image path' })
    $nameLower = [string]$Proc.Name
    if ($nameLower) { $nameLower = $nameLower.ToLower() }

    if ($nameLower -and $script:MonitorProcessAllowlist -contains $nameLower -and [string]$Proc.Path -match '(?i)\\AppData\\Local\\(Roblox|Bloxstrap|Fishstrap)\\|\\Program Files( \(x86\))?\\Roblox\\') {
        if ($seriousReasons.Count -eq 0) { return $false }
    }
    if ($seriousReasons.Count -eq 0 -and $script:OwnViewerNames -contains [string]$Proc.Name) { return $false }

    if ($seriousReasons.Count -gt 0) { return $true }
    if ($Proc.UserLand) { return $true }
    return $false
}

function Get-ProcessSuspiciousReasons {
    param(
        [string]$ProcessName,
        [string]$ExecutablePath
    )

    $reasons = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) {
        if ($ProcessName -notmatch '(?i)^(System|Registry|Secure System|Memory Compression|Idle)$') {
            if (-not (Test-NoImagePathIgnoredProcess -ProcessName $ProcessName)) {
                [void]$reasons.Add('no image path')
            }
        }
    } else {
        $leaf = Split-Path $ExecutablePath -Leaf
        if ($ProcessName -and $leaf -and ($ProcessName.ToLower() -ne $leaf.ToLower())) {
            [void]$reasons.Add('name/path mismatch')
        }
    }

    if (Test-MasqueradeProcessPath -ProcessName $ProcessName -ExecutablePath $ExecutablePath) {
        [void]$reasons.Add('masquerade')
    }

    $nameKw = Get-MatchedCheatKeyword -Text $ProcessName
    if ($nameKw) { [void]$reasons.Add($nameKw) }

    if ($ExecutablePath) {
        $pathKw = Get-MatchedCheatKeyword -Text $ExecutablePath
        if ($pathKw) { [void]$reasons.Add($pathKw) }
    }

    return @($reasons)
}

function Test-UserLandProcessPath {
    param([string]$ExecutablePath)

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $false }
    $path = $ExecutablePath.ToLower().Replace('/', '\')
    foreach ($marker in @('\downloads\', '\desktop\', '\documents\', '\temp\')) {
        if ($path -like "*$marker*") { return $true }
    }
    return $false
}

function Get-ProcessSnapshot {
    $snap = @{}
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            $procId = [int]$_.ProcessId
            if ($script:TrapProcessIds.ContainsKey($procId)) { return }
            $path = [string]$_.ExecutablePath
            $name = [string]$_.Name
            $cmd  = [string]$_.CommandLine
            $reasons = @(Get-ProcessSuspiciousReasons -ProcessName $name -ExecutablePath $path)
            $snap[$procId] = @{
                Name        = $name
                Path        = $path
                CommandLine = $cmd
                Reasons     = $reasons
                UserLand    = Test-UserLandProcessPath -ExecutablePath $path
                Suspicious  = ($reasons.Count -gt 0)
            }
        }
    } catch { return $null }
    return $snap
}

function Update-ProcessChangeMonitor {
    param(
        [hashtable]$Previous,
        [hashtable]$Current,
        [hashtable]$Watched,
        [string]$LogFile
    )

    foreach ($procId in $Current.Keys) {
        if ($Previous.ContainsKey($procId)) { continue }

        $proc = $Current[$procId]
        $name = [string]$proc.Name
        $cmd  = [string]$proc.CommandLine

        $isNotepad = ($name -ieq 'notepad.exe')
        $isBat     = ($name -ieq 'cmd.exe') -and ($cmd -match '\.bat(\b|"|\s|$)')
        $isVbs     = ($name -imatch '^(wscript|cscript)\.exe$') -and ($cmd -match '\.vbs(\b|"|\s|$)')

        if ($isNotepad -or $isBat -or $isVbs) {
            $toolTag = if ($isNotepad) { 'Notepad' } elseif ($isBat) { 'Batch (.bat)' } else { 'VBScript (.vbs)' }
            $argInfo = if ($cmd) { " [$cmd]" } else { "" }
            Write-MonitorAlert -Message "Script/Editor Launched ($toolTag): $name (PID $procId)$argInfo" -LogFile $LogFile -Level WARN
            $Watched[$procId] = $proc
            continue
        }

        if (-not (Test-ShouldLogProcessMonitorEvent -Proc $proc)) { continue }

        $label = "$($proc.Name) (PID $procId)"
        if ($proc.Path) { $label += " -> $($proc.Path)" }

        $tags = @($proc.Reasons | Where-Object { $_ -ne 'no image path' })
        if ($tags.Count -gt 0) {
            $level = 'WARN'
            foreach ($tag in $tags) {
                if ($tag -eq 'name/path mismatch') { continue }
                if ($tag -eq 'masquerade' -or (Get-RunningKeywordLevel $tag ([string]$proc.Path)) -eq 'FAILURE') { $level = 'FAIL'; break }
            }
            Write-MonitorAlert -Message "Started [$($tags -join ', ')]: $label" -LogFile $LogFile -Level $level
        } else {
            Write-MonitorAlert -Message "Started [userland]: $label" -LogFile $LogFile -Level WARN
        }
        $Watched[$procId] = $proc
    }

    foreach ($procId in $Previous.Keys) {
        if ($Current.ContainsKey($procId)) { continue }
        if (-not $Watched.ContainsKey($procId)) { continue }

        $proc = $Previous[$procId]
        $label = "$($proc.Name) (PID $procId)"
        if ($proc.Path) { $label += " -> $($proc.Path)" }

        $tags = @($proc.Reasons | Where-Object { $_ -ne 'no image path' })
        if ($tags.Count -gt 0) {
            Write-MonitorAlert -Message "Exited [$($tags -join ', ')]: $label" -LogFile $LogFile -Level INFO
        } else {
            Write-MonitorAlert -Message "Exited: $label" -LogFile $LogFile -Level INFO
        }
        $Watched.Remove($procId) | Out-Null
    }
}

$script:CaptureWindowAllowlist = @(
    'logonui', 'consent', 'dwm', 'textinputhost', 'screenclippinghost',
    'snippingtool', 'searchhost', 'startmenuexperiencehost',
    'applicationframehost', 'systemsettings', 'shellexperiencehost',
    '1password', 'bitwarden', 'keepassxc', 'ms-teams', 'zoom'
)

function Initialize-ExternalScanApi {
    if ('RoR.ExternalScan' -as [type]) { return $true }
    try {
        Add-Type -Namespace RoR -Name ExternalScan -UsingNamespace System.Text, System.Collections.Generic, System.Diagnostics -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct MEMORY_BASIC_INFORMATION {
    public IntPtr BaseAddress;
    public IntPtr AllocationBase;
    public uint AllocationProtect;
    public UIntPtr RegionSize;
    public uint State;
    public uint Protect;
    public uint Type;
}

[StructLayout(LayoutKind.Sequential)]
public struct SYSTEM_CODEINTEGRITY_INFORMATION {
    public uint Length;
    public uint CodeIntegrityOptions;
}

[DllImport("user32.dll")]
private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
[DllImport("user32.dll")]
private static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll", SetLastError = true)]
private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint dwAffinity);
[DllImport("user32.dll", SetLastError = true)]
private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
[DllImport("ntdll.dll")]
private static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returnLength);
[DllImport("ntdll.dll")]
private static extern int NtQueryVirtualMemory(IntPtr ProcessHandle, IntPtr BaseAddress, int MemoryInformationClass, IntPtr MemoryInformation, UIntPtr MemoryInformationLength, out UIntPtr ReturnLength);
[DllImport("ntdll.dll")]
private static extern int NtQueryInformationProcess(IntPtr ProcessHandle, int ProcessInformationClass, out IntPtr ProcessInformation, int ProcessInformationLength, out int ReturnLength);
[DllImport("ntdll.dll")]
private static extern int RtlAdjustPrivilege(int Privilege, bool Enable, bool CurrentThread, out bool Enabled);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);
[StructLayout(LayoutKind.Sequential)]
public struct THREADENTRY32 {
    public uint dwSize;
    public uint cntUsage;
    public uint th32ThreadID;
    public uint th32OwnerProcessID;
    public int tpBasePri;
    public int tpDeltaPri;
    public uint dwFlags;
}

[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
[DllImport("kernel32.dll")]
public static extern bool Thread32First(IntPtr hSnapshot, ref THREADENTRY32 lpte);
[DllImport("kernel32.dll")]
public static extern bool Thread32Next(IntPtr hSnapshot, ref THREADENTRY32 lpte);
[DllImport("ntdll.dll", SetLastError = true)]
public static extern int NtQueryInformationThread(IntPtr ThreadHandle, int ThreadInformationClass, out IntPtr ThreadInformation, int ThreadInformationLength, out int ReturnLength);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetThreadContext(IntPtr hThread, IntPtr lpContext);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern uint QueryDosDeviceW(string lpDeviceName, IntPtr lpTargetPath, uint ucchMax);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr tgtProc, out IntPtr tgtHandle, uint access, bool inherit, uint options);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern int GetProcessId(IntPtr h);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern int GetProcessIdOfThread(IntPtr h);
[DllImport("kernel32.dll")]
private static extern IntPtr GetCurrentProcess();
[DllImport("kernel32.dll")]
private static extern IntPtr GetCurrentThread();
[DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
private static extern uint GetMappedFileNameW(IntPtr hProcess, IntPtr lpv, StringBuilder lpFilename, uint nSize);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags, StringBuilder lpExeName, ref uint lpdwSize);

private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

private const int SystemExtendedHandleInformation = 0x40;
private const int SystemCodeIntegrityInformation = 0x67;
private const uint PROCESS_DUP_HANDLE = 0x0040;
private const uint PROCESS_VM_READ = 0x0010;
private const uint PROCESS_VM_WRITE = 0x0020;
private const uint PROCESS_QUERY_INFORMATION = 0x0400;
private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
private const uint DUPLICATE_SAME_ACCESS = 0x0002;

private static List<string> _winHits;
private static EnumWindowsProc _winCb;
private static Dictionary<string, string> _deviceMap;

public static void EnableDebugPrivilege() {
    bool prev;
    try { RtlAdjustPrivilege(20, true, false, out prev); } catch { }
}

private static void InitDeviceMap() {
    if (_deviceMap != null) return;
    _deviceMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    StringBuilder sb = new StringBuilder(512);
    for (char c = 'A'; c <= 'Z'; c++) {
        string drive = c + ":";
        sb.Clear();
        if (QueryDosDeviceW(drive, sb, (uint)sb.Capacity) > 0) {
            string dev = sb.ToString();
            if (!string.IsNullOrEmpty(dev) && !_deviceMap.ContainsKey(dev)) {
                _deviceMap[dev] = drive;
            }
        }
    }
}

public static string NormalizeDevicePath(string rawPath) {
    if (string.IsNullOrEmpty(rawPath)) return "";
    InitDeviceMap();
    foreach (KeyValuePair<string, string> kv in _deviceMap) {
        if (rawPath.StartsWith(kv.Key + "\\", StringComparison.OrdinalIgnoreCase)) {
            return kv.Value + rawPath.Substring(kv.Key.Length);
        }
    }
    return rawPath;
}

private static bool HasValidatedMappedPeHeader(byte[] header, int count) {
    if (header == null || count < 64 || count > header.Length) return false;
    if (header[0] != 0x4D || header[1] != 0x5A) return false;
    int pe = BitConverter.ToInt32(header, 0x3C);
    if (pe < 64 || pe > count - 24) return false;
    if (header[pe] != 0x50 || header[pe + 1] != 0x45 || header[pe + 2] != 0 || header[pe + 3] != 0) return false;
    ushort machine = BitConverter.ToUInt16(header, pe + 4);
    ushort sections = BitConverter.ToUInt16(header, pe + 6);
    ushort optionalSize = BitConverter.ToUInt16(header, pe + 20);
    ushort characteristics = BitConverter.ToUInt16(header, pe + 22);
    if (sections == 0 || sections > 96 || (characteristics & 0x0002) == 0) return false;
    int optional = pe + 24;
    if (optionalSize < 2 || optionalSize > count - optional) return false;
    ushort magic = BitConverter.ToUInt16(header, optional);
    bool pe32 = magic == 0x10B && (machine == 0x014C || machine == 0x01C4);
    bool pe64 = magic == 0x20B && (machine == 0x8664 || machine == 0xAA64);
    if ((!pe32 && !pe64) || optionalSize < (pe32 ? 96 : 112)) return false;
    int table = optional + optionalSize;
    int tableBytes = sections * 40;
    if (table > count || tableBytes > count - table) return false;
    uint imageSize = BitConverter.ToUInt32(header, optional + 56);
    uint headersSize = BitConverter.ToUInt32(header, optional + 60);
    uint entryPoint = BitConverter.ToUInt32(header, optional + 16);
    uint sectionAlignment = BitConverter.ToUInt32(header, optional + 32);
    if (sectionAlignment == 0 || (sectionAlignment & (sectionAlignment - 1)) != 0) return false;
    if (imageSize == 0 || headersSize == 0 || headersSize > imageSize || headersSize < table + tableBytes) return false;
    if (entryPoint != 0 && entryPoint >= imageSize) return false;
    bool executableSection = false;
    for (int i = 0; i < sections; i++) {
        int section = table + i * 40;
        uint virtualSize = BitConverter.ToUInt32(header, section + 8);
        uint virtualAddress = BitConverter.ToUInt32(header, section + 12);
        uint rawSize = BitConverter.ToUInt32(header, section + 16);
        uint flags = BitConverter.ToUInt32(header, section + 36);
        ulong span = Math.Max((ulong)virtualSize, (ulong)rawSize);
        if (span == 0) continue;
        if (virtualAddress < headersSize || virtualAddress >= imageSize || span > (ulong)imageSize - virtualAddress) return false;
        if ((flags & 0x20000000U) != 0) executableSection = true;
    }
    return executableSection;
}

private static bool TryReadValidatedMappedPeHeader(IntPtr process, IntPtr address, out bool readFailed) {
    readFailed = false;
    MEMORY_BASIC_INFORMATION headerRegion;
    if (VirtualQueryEx(process, address, out headerRegion, (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))) == 0) {
        readFailed = true;
        return false;
    }
    uint protection = headerRegion.Protect & 0xFF;
    if (headerRegion.State != 0x1000 || (headerRegion.Protect & 0x100) != 0 || protection == 0 || protection == 0x01) return false;
    long offset = address.ToInt64() - headerRegion.BaseAddress.ToInt64();
    ulong regionSize = headerRegion.RegionSize.ToUInt64();
    if (offset < 0 || (ulong)offset >= regionSize) { readFailed = true; return false; }
    int toRead = (int)Math.Min(4096UL, regionSize - (ulong)offset);
    if (toRead < 64) return false;
    byte[] header = new byte[toRead];
    IntPtr bytesRead;
    bool complete = ReadProcessMemory(process, address, header, toRead, out bytesRead);
    long received = bytesRead.ToInt64();
    if (!complete || received < toRead) readFailed = true;
    if (received < 64 || received > toRead) return false;
    return HasValidatedMappedPeHeader(header, (int)received);
}

private sealed class StartupMemorySnapshot {
    public long StartTimeTicks;
    public string[] Records;
}
private static readonly object _startupSnapshotLock = new object();
private static readonly Dictionary<int, StartupMemorySnapshot> _startupMemorySnapshots = new Dictionary<int, StartupMemorySnapshot>();
private static bool _startupSnapshotCacheEnabled;
private static long _startupSnapshotEpoch;

public static bool StartupSnapshotCacheEnabled {
    get { lock (_startupSnapshotLock) { return _startupSnapshotCacheEnabled; } }
    set {
        lock (_startupSnapshotLock) {
            if (_startupSnapshotCacheEnabled != value) {
                _startupMemorySnapshots.Clear();
                _startupSnapshotEpoch++;
            }
            _startupSnapshotCacheEnabled = value;
        }
    }
}

public static void ClearStartupSnapshotCache() {
    lock (_startupSnapshotLock) {
        _startupMemorySnapshots.Clear();
        _startupSnapshotEpoch++;
    }
}

private static bool TryGetStartupProcessToken(int pid, out long token) {
    token = 0;
    try {
        using (System.Diagnostics.Process process = System.Diagnostics.Process.GetProcessById(pid)) {
            token = process.StartTime.ToUniversalTime().Ticks;
            return token > 0;
        }
    } catch { return false; }
}

public static string[] ScanProcessVirtualMemory(int pid) {
    long epoch;
    bool enabled;
    lock (_startupSnapshotLock) {
        enabled = _startupSnapshotCacheEnabled;
        epoch = _startupSnapshotEpoch;
    }
    if (!enabled) return ScanProcessVirtualMemoryCore(pid);
    long token;
    if (!TryGetStartupProcessToken(pid, out token)) return ScanProcessVirtualMemoryCore(pid);
    lock (_startupSnapshotLock) {
        StartupMemorySnapshot cached;
        if (_startupSnapshotCacheEnabled && epoch == _startupSnapshotEpoch &&
            _startupMemorySnapshots.TryGetValue(pid, out cached) && cached.StartTimeTicks == token) {
            return (string[])cached.Records.Clone();
        }
    }
    string[] records = ScanProcessVirtualMemoryCore(pid);
    if (records == null) return records;
    foreach (string record in records) {
        if (record != null && record.StartsWith("SCAN_STATUS|", StringComparison.Ordinal)) return records;
    }
    long currentToken;
    if (!TryGetStartupProcessToken(pid, out currentToken) || currentToken != token) return records;
    lock (_startupSnapshotLock) {
        if (_startupSnapshotCacheEnabled && epoch == _startupSnapshotEpoch) {
            if (_startupMemorySnapshots.Count >= 128 && !_startupMemorySnapshots.ContainsKey(pid)) {
                _startupMemorySnapshots.Clear();
            }
            _startupMemorySnapshots[pid] = new StartupMemorySnapshot {
                StartTimeTicks = token,
                Records = (string[])records.Clone()
            };
        }
    }
    return records;
}

private static string[] ScanProcessVirtualMemoryCore(int pid) {
    EnableDebugPrivilege();
    List<string> results = new List<string>();
    HashSet<string> partialReasons = new HashSet<string>(StringComparer.Ordinal);
    IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
    if (hProc == IntPtr.Zero) {
        hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc != IntPtr.Zero) partialReasons.Add("Process memory read access unavailable");
    }
    if (hProc == IntPtr.Zero) {
        results.Add("SCAN_STATUS|UNAVAILABLE|OpenProcess failed (Win32 " + Marshal.GetLastWin32Error() + ")");
        return results.ToArray();
    }

    HashSet<string> seenImages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    Dictionary<long, bool> checkedHeaders = new Dictionary<long, bool>();
    IntPtr mbiBuf = IntPtr.Zero;
    bool queriedAny = false;
    string unavailableReason = null;
    try {
        int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
        mbiBuf = Marshal.AllocHGlobal(mbiSize);
        StringBuilder fnBuf = new StringBuilder(1024);
        long addr = 0;
        long limit = IntPtr.Size == 8 ? 0x7FFFFFFF0000L : 0x7FFF0000L;
        if (IntPtr.Size != 8) partialReasons.Add("32-bit scanner address coverage is limited");
        while (addr < limit) {
            UIntPtr retLen;
            int status = NtQueryVirtualMemory(hProc, new IntPtr(addr), 0, mbiBuf, (UIntPtr)mbiSize, out retLen);
            if (status != 0) {
                if (queriedAny && status == unchecked((int)0xC000000D)) break;
                string reason = "Memory query failed (NTSTATUS 0x" + unchecked((uint)status).ToString("X8") + ")";
                if (queriedAny) partialReasons.Add(reason); else unavailableReason = reason;
                break;
            }
            if (retLen.ToUInt64() < (ulong)mbiSize) {
                if (queriedAny) partialReasons.Add("Memory query returned incomplete region metadata");
                else unavailableReason = "Memory query returned incomplete region metadata";
                break;
            }
            queriedAny = true;
            MEMORY_BASIC_INFORMATION mbi = (MEMORY_BASIC_INFORMATION)Marshal.PtrToStructure(mbiBuf, typeof(MEMORY_BASIC_INFORMATION));
            ulong rawSize = mbi.RegionSize.ToUInt64();
            long regionBase = mbi.BaseAddress.ToInt64();
            if (rawSize == 0 || rawSize > long.MaxValue || regionBase < 0) {
                partialReasons.Add("Memory query returned invalid region bounds");
                break;
            }
            long regionSize = (long)rawSize;
            uint p = mbi.Protect & 0xFF;
            bool readableRegion = (mbi.Protect & 0x100) == 0 && p != 0 && p != 0x01;
            if (mbi.State == 0x1000 && readableRegion) {
                if (mbi.Type == 0x1000000 && mbi.BaseAddress == mbi.AllocationBase) {
                    fnBuf.Clear();
                    uint len = GetMappedFileNameW(hProc, mbi.BaseAddress, fnBuf, (uint)fnBuf.Capacity);
                    if (len > 0 && len < fnBuf.Capacity) {
                        string dosPath = NormalizeDevicePath(fnBuf.ToString());
                        if (seenImages.Add(dosPath)) results.Add("IMAGE|" + dosPath);
                    } else {
                        partialReasons.Add("One or more mapped image names were unavailable");
                    }
                } else if (mbi.Type == 0x20000) {
                    bool isRwx = p == 0x40 || p == 0x80;
                    bool isRx = p == 0x10 || p == 0x20;
                    if (isRwx || isRx) {
                        bool hasPe = false;
                        long allocation = mbi.AllocationBase.ToInt64();
                        if (allocation > 0) {
                            if (!checkedHeaders.TryGetValue(allocation, out hasPe)) {
                                bool readFailed;
                                hasPe = TryReadValidatedMappedPeHeader(hProc, mbi.AllocationBase, out readFailed);
                                checkedHeaders[allocation] = hasPe;
                                if (readFailed) partialReasons.Add("One or more private-memory headers could not be read completely");
                            }
                        }
                        if (!hasPe && regionBase != allocation) {
                            if (!checkedHeaders.TryGetValue(regionBase, out hasPe)) {
                                bool readFailed;
                                hasPe = TryReadValidatedMappedPeHeader(hProc, mbi.BaseAddress, out readFailed);
                                checkedHeaders[regionBase] = hasPe;
                                if (readFailed) partialReasons.Add("One or more private-memory headers could not be read completely");
                            }
                        }
                        string tag = hasPe ? "MANUAL_MAP_PE" : (isRwx ? "RWX_SHELLCODE" : "UNBACKED_RX_EXEC");
                        results.Add("PRIVEXEC|" + (isRwx ? "RWX" : "RX") + "|0x" + regionBase.ToString("X") + "|" + regionSize + "|" + tag);
                    }
                }
            }
            long next = checked(regionBase + regionSize);
            if (next <= addr) { partialReasons.Add("Memory enumeration did not advance"); break; }
            addr = next;
        }
    } catch {
        if (queriedAny) partialReasons.Add("Memory scan interrupted");
        else unavailableReason = "Memory scan could not initialize";
    } finally {
        if (mbiBuf != IntPtr.Zero) Marshal.FreeHGlobal(mbiBuf);
        CloseHandle(hProc);
    }
    if (unavailableReason != null) results.Add("SCAN_STATUS|UNAVAILABLE|" + unavailableReason);
    else foreach (string reason in partialReasons) results.Add("SCAN_STATUS|PARTIAL|" + reason);
    return results.ToArray();
}

public static string[] ScanProcessUnbackedThreads(int pid) {
    EnableDebugPrivilege();
    List<string> results = new List<string>();
    IntPtr hSnap = CreateToolhelp32Snapshot(0x00000004  , 0);
    if (hSnap == IntPtr.Zero || hSnap == (IntPtr)(-1)) return results.ToArray();

    IntPtr hProc = OpenProcess(0x0400   | 0x0010  , false, pid);
    if (hProc == IntPtr.Zero) hProc = OpenProcess(0x1000  , false, pid);

    try {
        THREADENTRY32 te = new THREADENTRY32();
        te.dwSize = (uint)Marshal.SizeOf(typeof(THREADENTRY32));
        if (Thread32First(hSnap, ref te)) {
            StringBuilder fnBuf = new StringBuilder(512);
            MEMORY_BASIC_INFORMATION mbi = new MEMORY_BASIC_INFORMATION();
            int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
            do {
                if (te.th32OwnerProcessID == (uint)pid) {
                    IntPtr hThread = OpenThread(0x0040  , false, te.th32ThreadID);
                    if (hThread == IntPtr.Zero) hThread = OpenThread(0x1000  , false, te.th32ThreadID);
                    if (hThread != IntPtr.Zero) {
                        try {
                            IntPtr startAddr = IntPtr.Zero;
                            int retLen = 0;
                            int st = NtQueryInformationThread(hThread, 9  , out startAddr, IntPtr.Size, out retLen);
                            if (st == 0 && startAddr != IntPtr.Zero && hProc != IntPtr.Zero) {
                                fnBuf.Clear();
                                uint len = GetMappedFileNameW(hProc, startAddr, fnBuf, (uint)fnBuf.Capacity);
                                if (len == 0) {
                                    if (VirtualQueryEx(hProc, startAddr, out mbi, (uint)mbiSize) > 0) {
                                        if (mbi.Type == 0x20000  ) {
                                            results.Add("UNBACKED_THREAD|TID " + te.th32ThreadID + "|0x" + startAddr.ToInt64().ToString("X") + "|MEM_PRIVATE");
                                        } else if (mbi.Type == 0x1000000  ) {
                                        }
                                    }
                                }
                            }
                        } catch {} finally {
                            CloseHandle(hThread);
                        }
                    }
                }
            } while (Thread32Next(hSnap, ref te));
        }
    } catch {} finally {
        CloseHandle(hSnap);
        if (hProc != IntPtr.Zero) CloseHandle(hProc);
    }
    return results.ToArray();
}

public static bool IsDebuggerAttached(int pid) {
    EnableDebugPrivilege();
    IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
    if (hProc == IntPtr.Zero) return false;
    try {
        IntPtr debugPort = IntPtr.Zero;
        int retLen = 0;
        int status = NtQueryInformationProcess(hProc, 7, out debugPort, IntPtr.Size, out retLen);
        return (status == 0 && debugPort != IntPtr.Zero);
    } catch {
        return false;
    } finally {
        CloseHandle(hProc);
    }
}

public static uint QueryKernelCodeIntegrity() {
    IntPtr buf = Marshal.AllocHGlobal(8);
    try {
        Marshal.WriteInt32(buf, 0, 8);
        Marshal.WriteInt32(buf, 4, 0);
        int retLen = 0;
        int status = NtQuerySystemInformation(SystemCodeIntegrityInformation, buf, 8, out retLen);
        if (status == 0) {
            return (uint)Marshal.ReadInt32(buf, 4);
        }
        return 0xFFFFFFFF;
    } catch {
        return 0xFFFFFFFF;
    } finally {
        Marshal.FreeHGlobal(buf);
    }
}

private static bool WindowCallback(IntPtr hWnd, IntPtr lParam) {
    try {
        if (!IsWindowVisible(hWnd)) { return true; }
        uint affinity;
        if (!GetWindowDisplayAffinity(hWnd, out affinity)) { return true; }
        if (affinity == 0) { return true; }
        uint pid = 0;
        GetWindowThreadProcessId(hWnd, out pid);
        StringBuilder title = new StringBuilder(256);
        GetWindowTextW(hWnd, title, title.Capacity);
        StringBuilder cls = new StringBuilder(256);
        GetClassNameW(hWnd, cls, cls.Capacity);
        _winHits.Add(pid.ToString() + "|" + affinity.ToString() + "|" + title.ToString() + "|" + cls.ToString());
    } catch { }
    return true;
}

public static string[] FindCaptureProtectedWindows() {
    _winHits = new List<string>();
    _winCb = new EnumWindowsProc(WindowCallback);
    try { EnumWindows(_winCb, IntPtr.Zero); } catch { return null; }
    return _winHits.ToArray();
}

public static string[] FindRobloxMemoryReadersDetailed(int[] targetPids) {
    EnableDebugPrivilege();
    List<string> results = new List<string>();
    if (targetPids == null || targetPids.Length == 0) { return results.ToArray(); }
    HashSet<int> targets = new HashSet<int>(targetPids);
    IntPtr self = GetCurrentProcess();
    int myPid = GetProcessId(self);

    IntPtr hProbe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, myPid);
    if (hProbe == IntPtr.Zero && targetPids.Length > 0) {
        hProbe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, targetPids[0]);
    }
    IntPtr hRealThread = IntPtr.Zero;
    try { DuplicateHandle(self, GetCurrentThread(), self, out hRealThread, 0U, false, DUPLICATE_SAME_ACCESS); } catch {}
    int length = 0x400000;
    IntPtr buffer = Marshal.AllocHGlobal(length);
    try {
        int needed = 0;
        int status = 0;
        for (int tries = 0; tries < 12; tries++) {
            status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, length, out needed);
            if (status == unchecked((int)0xC0000004)) {
                Marshal.FreeHGlobal(buffer);
                length = Math.Max(length * 2, needed + 0x100000);
                buffer = Marshal.AllocHGlobal(length);
                continue;
            }
            break;
        }
        if (status != 0) { return null; }

        int ptr = IntPtr.Size;
        long handleCount = (ptr == 8) ? Marshal.ReadInt64(buffer, 0) : Marshal.ReadInt32(buffer, 0);
        int headerSize = ptr * 2;
        int entrySize = ptr * 3 + 16;
        int typeOffset = (ptr == 8) ? 30 : 18;

        ushort procTypeIdx = 0;
        ushort threadTypeIdx = 0;
        if (hProbe != IntPtr.Zero || hRealThread != IntPtr.Zero) {
            for (long i = 0; i < handleCount; i++) {
                IntPtr pEntry = new IntPtr(buffer.ToInt64() + headerSize + (i * entrySize));
                int pid = (int)((ptr == 8) ? Marshal.ReadInt64(pEntry, ptr) : Marshal.ReadInt32(pEntry, ptr));
                if (pid == myPid) {
                    IntPtr hv = Marshal.ReadIntPtr(pEntry, ptr * 2);
                    if (hProbe != IntPtr.Zero && hv == hProbe) {
                        procTypeIdx = (ushort)Marshal.ReadInt16(pEntry, typeOffset);
                    }
                    if (hRealThread != IntPtr.Zero && hv == hRealThread) {
                        threadTypeIdx = (ushort)Marshal.ReadInt16(pEntry, typeOffset);
                    }
                    if (procTypeIdx != 0 && threadTypeIdx != 0) break;
                }
            }
        }

        Dictionary<int, IntPtr> opened = new Dictionary<int, IntPtr>();
        Dictionary<int, uint> readerAccess = new Dictionary<int, uint>();
        Dictionary<int, string> readerNativePaths = new Dictionary<int, string>();

        for (long i = 0; i < handleCount; i++) {
            IntPtr pEntry = new IntPtr(buffer.ToInt64() + headerSize + (i * entrySize));
            ushort tIdx = (ushort)Marshal.ReadInt16(pEntry, typeOffset);
            bool isProc = (procTypeIdx != 0 && tIdx == procTypeIdx);
            bool isThread = (threadTypeIdx != 0 && tIdx == threadTypeIdx);
            if (procTypeIdx != 0 && !isProc && !isThread) { continue; }

            uint access = (uint)Marshal.ReadInt32(pEntry, ptr * 3);
            if (isProc) {
                if ((access & (PROCESS_VM_READ | PROCESS_VM_WRITE | 0x0008 | 0x0040)) == 0U && (access & 0x1F0000) == 0U) { continue; }
            } else if (isThread) {
                if ((access & (0x0008 | 0x0010 | 0x0002 | 0x0200)) == 0U && (access & 0x1F0000) == 0U) { continue; }
            } else {
                if ((access & (PROCESS_VM_READ | PROCESS_VM_WRITE | 0x0008)) == 0U) { continue; }
            }

            int ownerPid = (int)((ptr == 8) ? Marshal.ReadInt64(pEntry, ptr) : Marshal.ReadInt32(pEntry, ptr));
            if (ownerPid <= 4 || ownerPid == myPid || targets.Contains(ownerPid)) { continue; }

            IntPtr owner;
            if (!opened.TryGetValue(ownerPid, out owner)) {
                owner = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, false, ownerPid);
                if (owner == IntPtr.Zero) {
                    owner = OpenProcess(PROCESS_DUP_HANDLE, false, ownerPid);
                }
                opened[ownerPid] = owner;
            }
            if (owner == IntPtr.Zero) { continue; }

            IntPtr handleValue = Marshal.ReadIntPtr(pEntry, ptr * 2);
            IntPtr dup = IntPtr.Zero;
            if (!DuplicateHandle(owner, handleValue, self, out dup, PROCESS_QUERY_LIMITED_INFORMATION, false, 0U) || dup == IntPtr.Zero) {
                if (!DuplicateHandle(owner, handleValue, self, out dup, 0U, false, DUPLICATE_SAME_ACCESS) || dup == IntPtr.Zero) {
                    continue;
                }
            }
            try {
                int objPid = GetProcessId(dup);
                if (objPid == 0) {
                    objPid = GetProcessIdOfThread(dup);
                }
                if (objPid != 0 && targets.Contains(objPid)) {
                    uint prev;
                    if (readerAccess.TryGetValue(ownerPid, out prev)) {
                        readerAccess[ownerPid] = prev | access;
                    } else {
                        readerAccess[ownerPid] = access;
                    }
                    if (!readerNativePaths.ContainsKey(ownerPid)) {
                        string np = "";
                        if (owner != IntPtr.Zero) {
                            StringBuilder sb = new StringBuilder(1024);
                            uint sz = (uint)sb.Capacity;
                            if (QueryFullProcessImageNameW(owner, 1  , sb, ref sz)) {
                                np = sb.ToString();
                            }
                        }
                        readerNativePaths[ownerPid] = np;
                    }
                }
            } catch { } finally {
                CloseHandle(dup);
            }
        }

        foreach (KeyValuePair<int, IntPtr> kv in opened) {
            if (kv.Value != IntPtr.Zero) { CloseHandle(kv.Value); }
        }
        foreach (KeyValuePair<int, uint> kv in readerAccess) {
            string np = "";
            readerNativePaths.TryGetValue(kv.Key, out np);
            results.Add(kv.Key.ToString() + "|0x" + kv.Value.ToString("X8") + "|" + (np ?? ""));
        }
    } catch {
        return null;
    } finally {
        if (hProbe != IntPtr.Zero) { CloseHandle(hProbe); }
        if (hRealThread != IntPtr.Zero) { CloseHandle(hRealThread); }
        Marshal.FreeHGlobal(buffer);
    }
    return results.ToArray();
}

public static string GetNativeProcessPath(int pid) {
    EnableDebugPrivilege();
    IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
    if (h == IntPtr.Zero) return "";
    try {
        StringBuilder sb = new StringBuilder(1024);
        uint sz = (uint)sb.Capacity;
        if (QueryFullProcessImageNameW(h, 1  , sb, ref sz)) {
            return sb.ToString();
        }
        return "";
    } catch { return ""; }
    finally { CloseHandle(h); }
}

public static int[] FindRobloxMemoryReaders(int[] targetPids) {
    string[] detailed = FindRobloxMemoryReadersDetailed(targetPids);
    if (detailed == null) return null;
    List<int> pids = new List<int>();
    foreach (string item in detailed) {
        int idx = item.IndexOf('|');
        int p;
        if (idx > 0 && int.TryParse(item.Substring(0, idx), out p)) {
            pids.Add(p);
        }
    }
    return pids.ToArray();
}

public static string[] ScanKernelCheatDevices() {
    List<string> hits = new List<string>();
    uint size = 262144;
    IntPtr mem = Marshal.AllocHGlobal((int)size * 2);
    try {
        uint ret = QueryDosDeviceW(null, mem, size);
        if (ret > 0) {
            long ptr = mem.ToInt64();
            string[] cheatPatterns = new string[] {
                "kdmapper", "drvmap", "kdu", "capcom", "physmem", "atszio", "dbutil_2_3",
                "gdrv", "gdrv2", "mhyprot", "echodrv", "asnbypass", "speedmem2",
                "rtcore64", "blackbone", "dbk64", "dbk32", "rw_driver",
                "km_driver", "kernelcheat", "robloxkernel", "xenokernel", "valexkernel",
                "solarakernel", "aimbotdriver", "hyperion_bypass", "byfron_bypass",
                "winio", "glckio", "asrdrv", "eneio"
            };

            while (true) {
                string s = Marshal.PtrToStringUni((IntPtr)ptr);
                if (string.IsNullOrEmpty(s)) break;
                string lower = s.ToLowerInvariant();
                foreach (string cp in cheatPatterns) {
                    if (lower == cp || lower.Contains(cp) || (cp == "echodrv" && (lower == "echo" || lower.StartsWith("echo_")))) {
                        hits.Add("DEVICE|" + s + "|" + cp);
                        break;
                    }
                }
                ptr += (s.Length + 1) * 2;
            }
        }
    } finally {
        Marshal.FreeHGlobal(mem);
    }
    return hits.ToArray();
}

public static string[] ScanRobloxThreadsAndHooks(int pid) {
    List<string> alerts = new List<string>();
    Process proc;
    try { proc = Process.GetProcessById(pid); } catch { alerts.Add("SCAN_STATUS|UNAVAILABLE|Roblox closed during the check"); return alerts.ToArray(); }

    int threadTotal = 0, contextRead = 0;
    IntPtr hProc = OpenProcess(0x1000   | 0x0010  , false, pid);
    if (hProc == IntPtr.Zero) hProc = OpenProcess(0x1000, false, pid);
    if (hProc == IntPtr.Zero) { alerts.Add("SCAN_STATUS|UNAVAILABLE|Windows refused access to Roblox"); return alerts.ToArray(); }

    IntPtr ctxBuf = Marshal.AllocHGlobal(1232);
    try {
        foreach (ProcessThread t in proc.Threads) {
            threadTotal++;
            IntPtr hT = OpenThread(0x0040   | 0x0008  , false, (uint)t.Id);
            if (hT == IntPtr.Zero) hT = OpenThread(0x0040, false, (uint)t.Id);
            if (hT != IntPtr.Zero) {
                IntPtr startAddr = IntPtr.Zero;
                int retLen;
                int status = NtQueryInformationThread(hT, 9  , out startAddr, IntPtr.Size, out retLen);
                if (status == 0 && startAddr != IntPtr.Zero) {
                    MEMORY_BASIC_INFORMATION mbi;
                    if (VirtualQueryEx(hProc, startAddr, out mbi, (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))) != 0) {
                        if (mbi.Type == 0x20000   && (mbi.Protect == 0x20 || mbi.Protect == 0x40 || mbi.Protect == 0x10 || mbi.Protect == 0x80)) {
                            alerts.Add("INJECTED_THREAD|TID:" + t.Id + "|0x" + startAddr.ToInt64().ToString("X") + "|MEM_PRIVATE|0x" + mbi.Protect.ToString("X"));
                        }
                    }
                }

                Marshal.WriteInt32(ctxBuf, 0x30, 0x00100010  );
                if (GetThreadContext(hT, ctxBuf)) {
                    contextRead++;
                    ulong dr0 = (ulong)Marshal.ReadInt64(ctxBuf, 0x48);
                    ulong dr1 = (ulong)Marshal.ReadInt64(ctxBuf, 0x50);
                    ulong dr2 = (ulong)Marshal.ReadInt64(ctxBuf, 0x58);
                    ulong dr3 = (ulong)Marshal.ReadInt64(ctxBuf, 0x60);
                    ulong dr7 = (ulong)Marshal.ReadInt64(ctxBuf, 0x70);
                    if ((dr7 & 0xFF) != 0 || dr0 != 0 || dr1 != 0 || dr2 != 0 || dr3 != 0) {
                        alerts.Add("HW_BREAKPOINT|TID:" + t.Id + "|DR0:0x" + dr0.ToString("X") + "|DR1:0x" + dr1.ToString("X") + "|DR2:0x" + dr2.ToString("X") + "|DR3:0x" + dr3.ToString("X") + "|DR7:0x" + dr7.ToString("X"));
                    }
                }

                CloseHandle(hT);
            }
        }
    } catch (Exception ex) {
        alerts.Add("SCAN_STATUS|PARTIAL|" + ex.Message.Replace("|", " "));
    } finally {
        Marshal.FreeHGlobal(ctxBuf);
        CloseHandle(hProc);
    }
    if (contextRead * 2 < threadTotal || threadTotal == 0) alerts.Add("SCAN_STATUS|PARTIAL|Only " + contextRead + " of " + threadTotal + " threads could be read");
    return alerts.ToArray();
}
'@ -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Get-RobloxTargetIds {
    $ids = New-Object 'System.Collections.Generic.List[int]'
    $processes = @([Diagnostics.Process]::GetProcessesByName('RobloxPlayerBeta'))
    foreach ($process in $processes) {
        try { $ids.Add([int]$process.Id) } finally { $process.Dispose() }
    }
    foreach ($id in $script:RenamedRobloxIds) {
        if ($ids.Contains([int]$id)) { continue }
        try { $process = [Diagnostics.Process]::GetProcessById($id); $ids.Add([int]$id); $process.Dispose() } catch {}
    }
    return $ids.ToArray()
}

function Resolve-ProcessIdentity {
    param([int]$TargetPid)

    try {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$TargetPid" -ErrorAction Stop | Select-Object -First 1
        if ($p -and $p.Name) {
            $path = [string]$p.ExecutablePath
            if (-not $path -and ('RoR.ExternalScan' -as [type])) {
                try { $path = [RoR.ExternalScan]::GetNativeProcessPath($TargetPid) } catch {}
            }
            return @{ Name = [string]$p.Name; Path = $path }
        }
    } catch {}
    try {
        $p = Get-Process -Id $TargetPid -ErrorAction Stop
        $path = ''
        try { $path = [string]$p.Path } catch {}
        if (-not $path -and ('RoR.ExternalScan' -as [type])) {
            try { $path = [RoR.ExternalScan]::GetNativeProcessPath($TargetPid) } catch {}
        }
        return @{ Name = "$($p.ProcessName).exe"; Path = $path }
    } catch {}
    if ('RoR.ExternalScan' -as [type]) {
        try {
            $np = [RoR.ExternalScan]::GetNativeProcessPath($TargetPid)
            if ($np) {
                $leaf = [System.IO.Path]::GetFileName($np)
                return @{ Name = $leaf; Path = $np }
            }
        } catch {}
    }
    if ($path -and $path -match '^\\Device\\HarddiskVolume') { $dosPath = Convert-DevicePathToDosPath -RawPath $path; if ($dosPath) { $path = $dosPath } }
    return @{ Name = "PID $TargetPid"; Path = '' }
}

function Get-ProcessForensicDetails {
    param(
        [int]$TargetPid,
        [string]$NativePath = ''
    )

    $details = [ordered]@{
        Pid                = $TargetPid
        Name               = "PID $TargetPid"
        Path               = ''
        NativePath         = $NativePath
        IsUnpluggedUsb     = $false
        IsRemovableUsb     = $false
        UnpluggedVolume    = ''
        UnpluggedDesc      = ''
        CommandLine        = ''
        ParentPid          = 0
        ParentName         = ''
        Services           = @()
        ForeignModules     = @()
        UnsignedModules    = @()
        ModuleSignatureEvidence = @()
        ExecutableSignatureEvidence = $null
        ModuleSignatureScope = 'observed loaded/mapped DLL files'
        ModuleSignatureIncomplete = $false
        MemoryOnlyImageCount = 0
        UnlinkedModules    = @()
        PrivateExecRegions = @()
        InspectionNotes    = @()
        SignatureStatus    = 'Unknown'
        Signer             = ''
    }

    try { [RoR.ExternalScan]::EnableDebugPrivilege() } catch {}

    if (-not $details.NativePath -and ('RoR.ExternalScan' -as [type])) {
        try { $details.NativePath = [RoR.ExternalScan]::GetNativeProcessPath($TargetPid) } catch {}
    }

    try {
        $cimProc = Get-CimInstance Win32_Process -Filter "ProcessId=$TargetPid" -ErrorAction Stop | Select-Object -First 1
        if ($cimProc) {
            if ($cimProc.Name) { $details.Name = [string]$cimProc.Name }
            if ($cimProc.ExecutablePath) { $details.Path = [string]$cimProc.ExecutablePath }
            if ($cimProc.CommandLine) { $details.CommandLine = [string]$cimProc.CommandLine }
            if ($cimProc.ParentProcessId) {
                $details.ParentPid = [int]$cimProc.ParentProcessId
                try {
                    $pParent = Get-Process -Id $details.ParentPid -ErrorAction Stop
                    $details.ParentName = "$($pParent.ProcessName).exe"
                } catch {
                    $details.ParentName = "PID $($details.ParentPid)"
                }
            }
        }
    } catch {}

    if (-not $details.Path) {
        try {
            $p = Get-Process -Id $TargetPid -ErrorAction Stop
            if ($details.Name -eq "PID $TargetPid") { $details.Name = "$($p.ProcessName).exe" }
            $details.Path = [string]$p.Path
        } catch {}
    }

    $vMap = Get-MountedVolumeMap
    $histMap = Get-HistoricalVolumeMap

    if ($details.NativePath -match '^(\\Device\\HarddiskVolume\d+)\\(.+)$') {
        $vKey = $matches[1].ToLowerInvariant()
        $vRel = $matches[2]
        if ($vMap.ContainsKey($vKey)) {
            $mounted = $vMap[$vKey]
            if ($mounted.DriveType -eq 'Removable') {
                $details.IsRemovableUsb = $true
            }
            if (-not $details.Path) {
                $details.Path = Join-Path $mounted.Root $vRel
            }
        } else {
            $details.IsUnpluggedUsb = $false
            $details.UnpluggedVolume = $vKey
            if ($histMap.ContainsKey($vKey)) {
                $details.UnpluggedDesc = " [$($histMap[$vKey])]"
            }
            if (-not $details.Path) {
                $details.Path = $details.NativePath
            }
            $details.SignatureStatus = 'Unavailable (path cannot be accessed)'
        }
    }

    if ($details.Path -match '^([A-Za-z]:)\\' -and (-not $details.IsUnpluggedUsb)) {
        $driveRoot = "$($matches[1])\"
        if (-not (Test-Path -LiteralPath $driveRoot -ErrorAction SilentlyContinue)) {
            $details.IsUnpluggedUsb = $false
            $details.SignatureStatus = 'Unavailable (path cannot be accessed)'
        } else {
            try {
                $dInfo = [System.IO.DriveInfo]::new($driveRoot)
                if ($dInfo.DriveType -eq [System.IO.DriveType]::Removable) {
                    $details.IsRemovableUsb = $true
                }
            } catch {}
        }
    }

    if ($details.Name -eq "PID $TargetPid") {
        if ($details.Path) {
            $details.Name = [System.IO.Path]::GetFileName($details.Path)
        } elseif ($details.NativePath) {
            $details.Name = [System.IO.Path]::GetFileName($details.NativePath)
        }
    }

    try {
        $svcs = @(Get-CimInstance Win32_Service -Filter "ProcessId=$TargetPid" -ErrorAction Stop)
        foreach ($s in $svcs) {
            $details.Services += "$($s.Name) ($($s.DisplayName))"
        }
    } catch {}

    if ($details.Path -and (Test-Path -LiteralPath $details.Path)) {
        try {
            $sigInfo = Get-FileSignatureAssessment -Path $details.Path
            $details.ExecutableSignatureEvidence = Get-AppFileSignatureEvidence -Path $details.Path -Assessment $sigInfo
            if ($sigInfo.IsSelfSigned) {
                $details.SignatureStatus = "Self-Signed ($($sigInfo.Status))"
            } elseif ($sigInfo.Status -eq 'Valid' -and -not $sigInfo.IsShippedRoot) {
                $details.SignatureStatus = "UntrustedRoot ($($sigInfo.Status))"
            } else {
                $details.SignatureStatus = [string]$sigInfo.Status
            }
            if ($sigInfo.Signer) { $details.Signer = $sigInfo.Signer }
        } catch {}
    }

    if (-not $details.ExecutableSignatureEvidence) {
        $details.ExecutableSignatureEvidence = Get-AppFileSignatureEvidence -Path $details.Path -Assessment @{Status='NotFound'}
    }
    $mainExePath = [string]$details.Path
    $mainExeDir = if ($mainExePath) { [System.IO.Path]::GetDirectoryName($mainExePath) } else { '' }
    $procNameLower = ($details.Name -replace '\.exe$', '').ToLower()

    $pebModules = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $allModulePaths = New-Object 'System.Collections.Generic.List[string]'
    $seenModulePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    try {
        $proc = Get-Process -Id $TargetPid -ErrorAction Stop
        foreach ($mod in $proc.Modules) {
            $modPath = [string]$mod.FileName
            if (-not [string]::IsNullOrWhiteSpace($modPath)) {
                [void]$pebModules.Add($modPath)
                if ($seenModulePaths.Add($modPath)) {
                    $allModulePaths.Add($modPath)
                }
            }
        }
        if ($pebModules.Count -eq 0) { throw 'Loaded-module snapshot returned no file paths' }
    } catch {
        $details.ModuleSignatureIncomplete = $true
        $details.InspectionNotes += 'Loaded-module enumeration incomplete; signature counts cover observed files only'
    }

    $rawVad = @()
    try {
        $vadResult = [RoR.ExternalScan]::ScanProcessVirtualMemory($TargetPid)
        $rawVad = @($vadResult)
        if ($null -eq $vadResult) {
            $details.ModuleSignatureIncomplete = $true
            $details.InspectionNotes += 'Mapped-image inspection unavailable; signature counts cover observed files only'
        }
        foreach ($record in $rawVad) {
            if ($record -like 'SCAN_STATUS|*') {
                $details.ModuleSignatureIncomplete = $true
                $statusParts = $record -split '\|',3
                if ($statusParts.Count -ge 3) { $details.InspectionNotes += $statusParts[2] }
            }
        }
    } catch { $details.ModuleSignatureIncomplete = $true; $details.InspectionNotes += 'Process memory inspection unavailable' }
    $hasJitEngine = $false

    foreach ($entry in $rawVad) {
        if ($entry -like 'IMAGE|*') {
            $vadPath = $entry.Substring(6)
            if (-not [string]::IsNullOrWhiteSpace($vadPath)) {
                if ($seenModulePaths.Add($vadPath)) {
                    $allModulePaths.Add($vadPath)
                }
                if (-not (Test-Path -LiteralPath $vadPath -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
                if ($pebModules.Count -gt 0 -and (-not $pebModules.Contains($vadPath)) -and ($vadPath -match '(?i)\.dll$')) {
                    $isUnderWin = $vadPath.StartsWith($env:SystemRoot, [System.StringComparison]::OrdinalIgnoreCase)
                    $isSameAppDir = ($mainExeDir -and $vadPath.StartsWith($mainExeDir, [System.StringComparison]::OrdinalIgnoreCase))
                    $isDefDir = ($vadPath -like "$env:ProgramData\Microsoft\Windows Defender\Platform\*")
                    if ((-not $isUnderWin) -and (-not $isSameAppDir) -and (-not $isDefDir)) {
                        $vSig = $null
                        try { $vSig = Get-AuditAuthenticodeSignature -LiteralPath $vadPath -ErrorAction Stop } catch {}
                        if ((-not $vSig) -or $vSig.Status -ne 'Valid' -or (Test-UserLandProcessPath -ExecutablePath $vadPath) -or (Get-MatchedCheatKeyword -Text $vadPath)) {
                            $details.UnlinkedModules += $vadPath
                        }
                    }
                }
            }
        }
    }

    foreach ($modPath in $allModulePaths) {
        if ($modPath -match '(?i)\\(clr|coreclr|mscorwks|chakra|jscript9)\.dll$') {
            $hasJitEngine = $true
        }

        if ($mainExePath -and [string]::Equals($modPath, $mainExePath, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($modPath -match '(?i)\.exe$') {
            $details.ModuleSignatureEvidence += Get-AppFileSignatureEvidence -Path $modPath
            continue
        }

        if (-not (Test-Path -LiteralPath $modPath -PathType Leaf -ErrorAction SilentlyContinue)) {
            $details.ModuleSignatureEvidence += Get-AppFileSignatureEvidence -Path $modPath -Assessment @{Status='NotFound'}
            continue
        }
        $modLeaf = [System.IO.Path]::GetFileName($modPath)
        if ($modLeaf -ieq [string]$details.Name) { continue }

        $isUnderWinDir = $modPath.StartsWith($env:SystemRoot, [System.StringComparison]::OrdinalIgnoreCase)
        $isDefenderDir = ($modPath -like "$env:ProgramData\Microsoft\Windows Defender\Platform\*" -or $modPath -like "$env:ProgramFiles\Windows Defender\*")

        $modSig = $null
        try { $modSig = Get-AuditAuthenticodeSignature -LiteralPath $modPath -ErrorAction Stop } catch {}
        $fileEvidence = Get-AppFileSignatureEvidence -Path $modPath -Assessment $modSig
        $details.ModuleSignatureEvidence += $fileEvidence
        if ($fileEvidence.Category -eq 'Unsigned') { $details.UnsignedModules += $modPath }
        $status = if ($modSig) { [string]$modSig.Status } else { 'Unknown' }
        $subj = if ($modSig -and $modSig.SignerCertificate) { [string]$modSig.SignerCertificate.Subject } elseif ($fileEvidence.Category -eq 'Unsigned') { 'Unsigned' } else { 'Unavailable' }
        $isMsSigned = ($status -eq 'Valid' -and ($subj -match 'Microsoft Windows|Microsoft Corporation'))
        $isRobloxSigned = ($status -eq 'Valid' -and ($subj -match 'Roblox Corporation'))

        if ((($isUnderWinDir -or $isDefenderDir) -and $isMsSigned) -or $isRobloxSigned) {
            continue
        }

        $isUserland = (Test-UserLandProcessPath -ExecutablePath $modPath)
        $hasModKw = [bool](Get-MatchedCheatKeyword -Text $modPath)

        if ((-not $isUserland) -and (-not $hasModKw) -and $status -eq 'Valid' -and ($isMsSigned -or (Test-SignedByShippedRoot -Path $modPath))) {
            continue
        }

        if ($procNameLower -in @('robloxplayerbeta', 'robloxcrashhandler', 'robloxplayerlauncher', 'bloxstrap', 'fishstrap', 'lunarstrap') -or $details.Name -match '(?i)roblox') {
            $isRobloxDir = ($mainExeDir -and $modPath.StartsWith($mainExeDir, [System.StringComparison]::OrdinalIgnoreCase))
            if ((-not $hasModKw) -and ($isRobloxSigned -or $isRobloxDir -or ($modPath -match '(?i)\\(Roblox|Bloxstrap|Fishstrap)\\Versions\\'))) {
                continue
            }
        }

        if ($status -ne 'Valid' -or $isUserland -or $hasModKw) {
            $details.ForeignModules += @{
                Name   = $modLeaf
                Path   = $modPath
                Status = $status
                Signer = $subj
            }

        }
    }

    foreach ($entry in $rawVad) {
        if ($entry -like 'PRIVEXEC|*') {
            $parts = $entry -split '\|', 5
            if ($parts.Count -ge 5) {
                $prot = $parts[1]
                $baseHex = $parts[2]
                $regSize = $parts[3]
                $tag = $parts[4]
                if ($tag -eq 'MANUAL_MAP_PE') { $details.MemoryOnlyImageCount++ }
                if ($tag -in @('MANUAL_MAP_PE', 'UNBACKED_RX_EXEC')) {
                    $details.PrivateExecRegions += "$tag ($prot at $baseHex, $regSize bytes)"
                } elseif ($tag -eq 'RWX_SHELLCODE' -and (-not $hasJitEngine)) {
                    $details.PrivateExecRegions += "$tag ($prot at $baseHex, $regSize bytes)"
                }
            }
        }
    }

    return $details
}

function Get-ServiceRootCauseDescription {
    param([string[]]$ServiceNames)

    $causes = New-Object System.Collections.Generic.List[string]
    foreach ($s in @($ServiceNames)) {
        $sLower = ($s -split ' ')[0].ToLower()
        switch ($sLower) {
            'winmgmt'              { $causes.Add('WMI Process Queries (hardware/performance metrics)') }
            'themes'               { $causes.Add('Desktop Window Theming (DWM visual styles & window composition)') }
            'sysmain'              { $causes.Add('Superfetch / RAM Cache (automatic memory page optimization)') }
            'audiosrv'             { $causes.Add('Windows Audio Engine (per-app volume mixer & session tracking)') }
            'audioendpointbuilder' { $causes.Add('Audio Device Management (active audio endpoints)') }
            'schedule'             { $causes.Add('Task Scheduler (background OS system maintenance)') }
            'appinfo'              { $causes.Add('Application Information (UAC application execution & elevation)') }
            'shellhwdetection'     { $causes.Add('Shell Hardware Detection (device/media monitoring)') }
            'diagtrack'            { $causes.Add('Diagnostic Telemetry (system diagnostic sampling)') }
            'bits'                 { $causes.Add('BITS (background system update transfer)') }
            'wsearch'              { $causes.Add('Windows Search (indexing desktop application metadata)') }
            'wersvc'               { $causes.Add('Windows Error Reporting (crash dump preparation)') }
            'usermgr'              { $causes.Add('User Manager (desktop user session handling)') }
            'usermanager'          { $causes.Add('User Manager (desktop user session handling)') }
            'usosvc'               { $causes.Add('Update Orchestrator (Windows update coordinator)') }
            'wpnservice'           { $causes.Add('Push Notifications (Windows notification system)') }
            'gpsvc'                { $causes.Add('Group Policy (system policy enforcement)') }
            'seclogon'             { $causes.Add('Secondary Logon (run-as credential helper)') }
            'lanmanserver'         { $causes.Add('Server Service (network resource sharing)') }
            'iphlpsvc'             { $causes.Add('IP Helper (network protocol management)') }
            'wlidsvc'              { $causes.Add('Microsoft Account Sign-in (live identity session helper)') }
            'dusmsvc'              { $causes.Add('Data Usage (network traffic monitoring)') }
            'dps'                  { $causes.Add('Diagnostic Policy Service (system health & performance diagnostics)') }
            'wscsvc'               { $causes.Add('Security Center (Windows security monitoring)') }
            'coremessagingregistrar' { $causes.Add('Core Messaging (XAML UI event dispatcher)') }
            'sens'                 { $causes.Add('System Event Notification (OS system events)') }
            'nsi'                  { $causes.Add('Network Store Interface (network state tracking)') }
            'netman'               { $causes.Add('Network Connections (adapter monitoring)') }
            'dnscache'             { $causes.Add('DNS Client (domain name resolution cache)') }
            'dhcp'                 { $causes.Add('DHCP Client (IP address lease management)') }
            'wuauserv'             { $causes.Add('Windows Update (OS security updates)') }
            'bfe'                  { $causes.Add('Base Filtering Engine (Windows firewall engine)') }
            'mpssvc'               { $causes.Add('Windows Defender Firewall (network packet filtering)') }
            'pcasvc'               { $causes.Add('Program Compatibility Assistant (Windows process execution & telemetry monitoring)') }
        }
    }

    if ($causes.Count -eq 0) { return 'Standard Windows background service operation' }
    return (($causes | Select-Object -Unique) -join '; ')
}

function Get-RobloxVersionInfo {
    $result = [pscustomobject]@{
        Installed      = $false
        IsRunning      = $false
        Pid            = 0
        Path           = ''
        FileVersion    = ''
        ProductVersion = ''
        VersionHash    = ''
        Is64Bit        = $false
    }

    try {
        $proc = Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($proc -and $proc.Path -and (Test-Path -LiteralPath $proc.Path -PathType Leaf)) {
            $result.IsRunning = $true
            $result.Pid       = [int]$proc.Id
            $result.Path      = [string]$proc.Path
        }
    } catch {}

    if (-not $result.Path) {
        $searchDirs = @(
            (Join-Path $env:LOCALAPPDATA 'Roblox\Versions'),
            (Join-Path $env:LOCALAPPDATA 'Bloxstrap\Versions'),
            (Join-Path $env:LOCALAPPDATA 'Fishstrap\Versions')
        )
        $candidates = @()
        foreach ($dir in $searchDirs) {
            if (Test-Path -LiteralPath $dir -PathType Container) {
                try {
                    $found = Get-ChildItem -LiteralPath $dir -Filter 'RobloxPlayerBeta.exe' -Recurse -File -ErrorAction SilentlyContinue
                    if ($found) { $candidates += $found }
                } catch {}
            }
        }
        if ($candidates.Count -gt 0) {
            $latest = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $result.Path = $latest.FullName
        }
    }

    if (-not $result.Path -or -not (Test-Path -LiteralPath $result.Path -PathType Leaf)) {
        return $result
    }

    $result.Installed = $true
    try {
        $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($result.Path)
        $result.FileVersion    = [string]$fvi.FileVersion
        $result.ProductVersion = [string]$fvi.ProductVersion
    } catch {}

    $parent = Split-Path -Path $result.Path -Parent
    if ($parent) {
        $result.VersionHash = Split-Path -Path $parent -Leaf
    }

    try {
        $bytes = [System.IO.File]::ReadAllBytes($result.Path)
        $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
        $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
        $result.Is64Bit = ($machine -eq 0x8664)
    } catch {}

    return $result
}

function Get-RobloxVersionAlerts {
    $alerts = @()
    $v = Get-RobloxVersionInfo

    if (-not $v.Installed) {
        $alerts += "WARNING: Roblox installation not found in %LocalAppData%"
        return $alerts
    }

    $arch = if ($v.Is64Bit) { "x64" } else { "x86" }
    $runTag = if ($v.IsRunning) { " (ACTIVE - PID $($v.Pid))" } else { " (Inactive/Last Installed)" }

    $alerts += "INFO: Client Status$runTag"
    $alerts += "SUCCESS: Build Hash -> $($v.VersionHash)"
    $alerts += "SUCCESS: File Version -> $($v.FileVersion) ($arch)"
    if ($v.ProductVersion -and ($v.ProductVersion -ne $v.FileVersion)) {
        $alerts += "INFO: Product Version -> $($v.ProductVersion)"
    }
    $alerts += "INFO: Executable -> $($v.Path)"

    return $alerts
}

function Initialize-TournamentExternalScanApi {
    if ('RoR.TournamentExternalScan' -as [type]) { return $true }
    try {
        Add-Type -Namespace RoR -Name TournamentExternalScan -UsingNamespace System.Text, System.Collections.Generic -MemberDefinition @'
[DllImport("user32.dll")]
private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
[DllImport("user32.dll")]
private static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll", SetLastError = true)]
private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint dwAffinity);
[DllImport("user32.dll", SetLastError = true)]
private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
[DllImport("ntdll.dll")]
private static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returnLength);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr tgtProc, out IntPtr tgtHandle, uint access, bool inherit, uint options);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll", SetLastError = true)]
private static extern int GetProcessId(IntPtr h);
[DllImport("kernel32.dll")]
private static extern IntPtr GetCurrentProcess();

private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

private const int SystemExtendedHandleInformation = 0x40;
private const uint PROCESS_DUP_HANDLE = 0x0040;
private const uint PROCESS_VM_READ = 0x0010;
private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
public static bool LastMemoryScanIncomplete { get; private set; }
private const uint DUPLICATE_SAME_ACCESS = 0x0002;

[StructLayout(LayoutKind.Sequential)]
private struct CAPTURE_RECT {
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
}
[DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
private static extern int GetCaptureWindowLong(IntPtr hWnd, int index);
[DllImport("user32.dll", SetLastError = true)]
private static extern bool GetWindowRect(IntPtr hWnd, out CAPTURE_RECT rect);
[DllImport("user32.dll")]
private static extern int GetSystemMetrics(int index);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetWindowTextLengthW(IntPtr hWnd);
[DllImport("dwmapi.dll")]
private static extern int DwmGetWindowAttribute(IntPtr hWnd, uint attribute, out int value, int valueSize);

private static readonly object CaptureScanLock = new object();
private static List<string> _captureDetailedHits;
private static HashSet<IntPtr> _captureSeenWindows;
private static EnumWindowsProc _captureCallback;
private static CAPTURE_RECT _captureDesktop;
private static HashSet<int> _captureTargetIds;
private static List<CAPTURE_RECT> _captureTargetRects;
private static HashSet<int> _captureTargetsWithGeometry;
public static int LastCaptureTargetGeometryFailures { get; private set; }
public static bool LastCaptureScanIncomplete { get; private set; }
public static int LastCaptureWindowsChecked { get; private set; }
public static int LastCaptureAffinityQueriesSucceeded { get; private set; }
public static int LastCaptureLayeredQueryFailures { get; private set; }
public static int LastCaptureCallbackFailures { get; private set; }

private static string EncodeCaptureText(string value) {
    return Convert.ToBase64String(Encoding.UTF8.GetBytes(value ?? ""));
}

private static bool CaptureTargetGeometryCallback(IntPtr hWnd, IntPtr lParam) {
    try {
        uint owner;
        if (hWnd == IntPtr.Zero || GetWindowThreadProcessId(hWnd, out owner) == 0 || owner == 0 || owner > int.MaxValue || !_captureTargetIds.Contains((int)owner)) return true;
        if (!IsWindowVisible(hWnd)) return true;
        int cloaked;
        if (DwmGetWindowAttribute(hWnd, 14  , out cloaked, sizeof(int)) != 0 || cloaked != 0) return true;
        CAPTURE_RECT rect;
        if (!GetWindowRect(hWnd, out rect) || (long)rect.Right - rect.Left < 100 || (long)rect.Bottom - rect.Top < 100) return true;
        if (rect.Right <= _captureDesktop.Left || rect.Left >= _captureDesktop.Right || rect.Bottom <= _captureDesktop.Top || rect.Top >= _captureDesktop.Bottom) return true;
        _captureTargetRects.Add(rect);
        _captureTargetsWithGeometry.Add((int)owner);
    } catch { LastCaptureScanIncomplete = true; }
    return true;
}

private static bool CaptureRectOverlapsTarget(CAPTURE_RECT candidate) {
    double width = (double)((long)candidate.Right - candidate.Left);
    double height = (double)((long)candidate.Bottom - candidate.Top);
    if (width < 100 || height < 100) return false;
    double area = width * height;
    foreach (CAPTURE_RECT target in _captureTargetRects) {
        long overlapWidth = Math.Min((long)candidate.Right, target.Right) - Math.Max((long)candidate.Left, target.Left);
        long overlapHeight = Math.Min((long)candidate.Bottom, target.Bottom) - Math.Max((long)candidate.Top, target.Top);
        if (overlapWidth > 0 && overlapHeight > 0 && (double)overlapWidth * overlapHeight >= area * 0.60) return true;
    }
    return false;
}

private static bool CaptureWindowCallback(IntPtr hWnd, IntPtr lParam) {
    try {
        if (hWnd == IntPtr.Zero || !_captureSeenWindows.Add(hWnd)) return true;
        LastCaptureWindowsChecked++;
        uint owner;
        if (GetWindowThreadProcessId(hWnd, out owner) == 0 || owner == 0) {
            LastCaptureCallbackFailures++;
            LastCaptureScanIncomplete = true;
            return true;
        }
        uint style = unchecked((uint)GetCaptureWindowLong(hWnd, -20  ));
        bool layered = (style & 0x00080000U  ) != 0;
        uint affinity;
        bool affinityKnown = GetWindowDisplayAffinity(hWnd, out affinity);
        if (affinityKnown) LastCaptureAffinityQueriesSucceeded++;
        else if (layered) {
            LastCaptureLayeredQueryFailures++;
            LastCaptureScanIncomplete = true;
        }
        bool visible = IsWindowVisible(hWnd);
        int cloaked = -1;
        try {
            int value;
            if (DwmGetWindowAttribute(hWnd, 14  , out value, sizeof(int)) == 0) cloaked = value;
        } catch { }
        CAPTURE_RECT rect;
        bool rectKnown = GetWindowRect(hWnd, out rect);
        long width = (long)rect.Right - rect.Left;
        long height = (long)rect.Bottom - rect.Top;
        bool meaningfulRect = rectKnown && width >= 80 && height >= 80;
        bool onDesktop = meaningfulRect && rect.Right > _captureDesktop.Left && rect.Left < _captureDesktop.Right && rect.Bottom > _captureDesktop.Top && rect.Top < _captureDesktop.Bottom;
        bool overlayStyle = visible && cloaked <= 0 && onDesktop &&
            (style & 0x00000008U  ) != 0 && layered &&
            (style & 0x00000020U  ) != 0;
        bool compositionStyle = visible && cloaked <= 0 && onDesktop &&
            (style & 0x00000008U  ) != 0 &&
            (style & 0x00200000U  ) != 0 &&
            (style & 0x00000020U  ) != 0;
        bool relatedOverlayStyle = visible && cloaked == 0 && onDesktop &&
            owner <= int.MaxValue && !_captureTargetIds.Contains((int)owner) &&
            (style & 0x00000008U  ) != 0 &&
            (layered || (style & 0x00200000U  ) != 0) &&
            CaptureRectOverlapsTarget(rect);
        string reason = affinityKnown && affinity != 0 ? "CAPTURE_AFFINITY" :
            (overlayStyle ? "OVERLAY_STYLE" : (compositionStyle ? "COMPOSITION_STYLE" :
            (relatedOverlayStyle ? "RELATED_OVERLAY_STYLE" : null)));
        if (reason == null) return true;

        int titleLength = Math.Min(Math.Max(GetWindowTextLengthW(hWnd), 0) + 1, 2048);
        StringBuilder title = new StringBuilder(Math.Max(titleLength, 2));
        GetWindowTextW(hWnd, title, title.Capacity);
        StringBuilder cls = new StringBuilder(256);
        GetClassNameW(hWnd, cls, cls.Capacity);
        _captureDetailedHits.Add("WINDOW|" + owner + "|0x" + hWnd.ToInt64().ToString("X") + "|" +
            (affinityKnown ? affinity.ToString() : "-1") + "|" + (visible ? "1" : "0") + "|" + cloaked + "|0x" + style.ToString("X8") + "|" +
            rect.Left + "|" + rect.Top + "|" + rect.Right + "|" + rect.Bottom + "|" + EncodeCaptureText(title.ToString()) + "|" + EncodeCaptureText(cls.ToString()) + "|" + reason);
    } catch {
        LastCaptureCallbackFailures++;
        LastCaptureScanIncomplete = true;
    }
    return true;
}

public static string[] FindCaptureProtectedWindowsDetailed() {
    return FindCaptureProtectedWindowsForTargets(null);
}

public static string[] FindCaptureProtectedWindowsForTargets(int[] targetPids) {
    lock (CaptureScanLock) {
        LastCaptureScanIncomplete = false;
        LastCaptureWindowsChecked = 0;
        LastCaptureAffinityQueriesSucceeded = 0;
        LastCaptureLayeredQueryFailures = 0;
        LastCaptureCallbackFailures = 0;
        LastCaptureTargetGeometryFailures = 0;
        _captureDetailedHits = new List<string>();
        _captureSeenWindows = new HashSet<IntPtr>();
        _captureTargetIds = new HashSet<int>();
        _captureTargetRects = new List<CAPTURE_RECT>();
        _captureTargetsWithGeometry = new HashSet<int>();
        if (targetPids != null) foreach (int pid in targetPids) if (pid > 0) _captureTargetIds.Add(pid);
        try {
            _captureDesktop = new CAPTURE_RECT();
            _captureDesktop.Left = GetSystemMetrics(76  );
            _captureDesktop.Top = GetSystemMetrics(77  );
            _captureDesktop.Right = checked(_captureDesktop.Left + GetSystemMetrics(78  ));
            _captureDesktop.Bottom = checked(_captureDesktop.Top + GetSystemMetrics(79  ));
            if (_captureTargetIds.Count > 0) {
                EnumWindowsProc targetCallback = new EnumWindowsProc(CaptureTargetGeometryCallback);
                if (!EnumWindows(targetCallback, IntPtr.Zero)) LastCaptureScanIncomplete = true;
                foreach (int pid in _captureTargetIds) if (!_captureTargetsWithGeometry.Contains(pid)) LastCaptureTargetGeometryFailures++;
                if (LastCaptureTargetGeometryFailures > 0) LastCaptureScanIncomplete = true;
                GC.KeepAlive(targetCallback);
            }
            _captureCallback = new EnumWindowsProc(CaptureWindowCallback);
            if (!EnumWindows(_captureCallback, IntPtr.Zero)) {
                LastCaptureScanIncomplete = true;
                return null;
            }
        } catch {
            LastCaptureScanIncomplete = true;
            return null;
        }
        return _captureDetailedHits.ToArray();
    }
}

public static string[] FindCaptureProtectedWindows() {
    string[] detailed = FindCaptureProtectedWindowsDetailed();
    if (detailed == null) return null;
    List<string> legacy = new List<string>();
    foreach (string record in detailed) {
        string[] parts = record.Split('|');
        if (parts.Length != 14 || parts[13] != "CAPTURE_AFFINITY") continue;
        string title = Encoding.UTF8.GetString(Convert.FromBase64String(parts[11]));
        string cls = Encoding.UTF8.GetString(Convert.FromBase64String(parts[12]));
        legacy.Add(parts[1] + "|" + parts[3] + "|" + title + "|" + cls);
    }
    return legacy.ToArray();
}

public static int LastAccessHandlesInspected { get; private set; }
public static int LastAccessObjectMatches { get; private set; }
public static int LastAccessFallbackMatches { get; private set; }
public static int LastAccessDeniedOwners { get; private set; }
public static int LastAccessDuplicateFailures { get; private set; }

public static string[] FindRobloxProcessAccessDetailed(int[] targetPids) {
    return ScanRobloxProcessAccess(targetPids, 0x007AU);
}

public static string[] FindRobloxMemoryReadersDetailed(int[] targetPids) {
    return ScanRobloxProcessAccess(targetPids, PROCESS_VM_READ);
}

private static string[] ScanRobloxProcessAccess(int[] targetPids, uint capabilityMask) {
    LastMemoryScanIncomplete = false;
    LastAccessHandlesInspected = LastAccessObjectMatches = LastAccessFallbackMatches = 0;
    LastAccessDeniedOwners = LastAccessDuplicateFailures = 0;
    if (targetPids == null || targetPids.Length == 0) return new string[0];
    HashSet<int> targets = new HashSet<int>();
    foreach (int pid in targetPids) if (pid > 4) targets.Add(pid);
    if (targets.Count == 0) return new string[0];
    Dictionary<string, uint> observedAccess = new Dictionary<string, uint>();
    Dictionary<string, int> observedCount = new Dictionary<string, int>();
    Dictionary<int, IntPtr> opened = new Dictionary<int, IntPtr>();
    Dictionary<int, IntPtr> targetProbes = new Dictionary<int, IntPtr>();
    Dictionary<long, int> targetObjects = new Dictionary<long, int>();
    IntPtr self = GetCurrentProcess();
    int myPid = GetProcessId(self);
    IntPtr probe = IntPtr.Zero;
    IntPtr buffer = IntPtr.Zero;
    try {
        probe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, myPid);
        int targetProbeAttempts = 0;
        foreach (int target in targets) {
            if (targetProbeAttempts++ >= 64) { LastMemoryScanIncomplete = true; break; }
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, target);
            if (handle == IntPtr.Zero) { LastMemoryScanIncomplete = true; continue; }
            bool verified = false;
            try { verified = GetProcessId(handle) == target; } catch { }
            if (!verified) { CloseHandle(handle); LastMemoryScanIncomplete = true; continue; }
            targetProbes[target] = handle;
        }
        int length = 0x20000;
        int needed = 0;
        int status = unchecked((int)0xC0000004);
        for (int tries = 0; tries < 16; tries++) {
            buffer = Marshal.AllocHGlobal(length);
            status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, length, out needed);
            if (status != unchecked((int)0xC0000004)) break;
            Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero;
            long nextLength = Math.Max((long)needed, (long)length * 2) + 0x10000;
            if (nextLength > 268435456L) return null;
            length = (int)nextLength;
        }
        if (status != 0 || buffer == IntPtr.Zero) return null;
        int ptr = IntPtr.Size;
        int headerSize = ptr * 2;
        int entrySize = ptr * 3 + 16;
        int typeOffset = ptr * 3 + 6;
        if (needed < headerSize || needed > length) return null;
        long handleCount = Marshal.ReadIntPtr(buffer).ToInt64();
        if (handleCount < 0 || handleCount > (needed - headerSize) / entrySize) return null;

        Dictionary<long, int> probeTargets = new Dictionary<long, int>();
        foreach (KeyValuePair<int, IntPtr> pair in targetProbes) probeTargets[pair.Value.ToInt64()] = pair.Key;
        ushort processType = 0;
        for (long i = 0; i < handleCount; i++) {
            int offset = checked((int)(headerSize + i * entrySize));
            if (Marshal.ReadIntPtr(buffer, offset + ptr).ToInt64() != myPid) continue;
            long value = Marshal.ReadIntPtr(buffer, offset + ptr * 2).ToInt64();
            if ((probe != IntPtr.Zero && value == probe.ToInt64()) || probeTargets.ContainsKey(value)) {
                ushort type = unchecked((ushort)Marshal.ReadInt16(buffer, offset + typeOffset));
                if (type != 0) { processType = type; break; }
            }
        }
        if (processType == 0) LastMemoryScanIncomplete = true;
        if (processType != 0) {
            for (long i = 0; i < handleCount; i++) {
                int offset = checked((int)(headerSize + i * entrySize));
                if (Marshal.ReadIntPtr(buffer, offset + ptr).ToInt64() != myPid) continue;
                if (unchecked((ushort)Marshal.ReadInt16(buffer, offset + typeOffset)) != processType) continue;
                long value = Marshal.ReadIntPtr(buffer, offset + ptr * 2).ToInt64();
                int target;
                if (!probeTargets.TryGetValue(value, out target)) continue;
                long objectAddress = Marshal.ReadIntPtr(buffer, offset).ToInt64();
                if (objectAddress == 0) continue;
                int previous;
                if (targetObjects.TryGetValue(objectAddress, out previous) && previous != target) {
                    targetObjects.Clear(); LastMemoryScanIncomplete = true; break;
                }
                targetObjects[objectAddress] = target;
            }
        }
        bool allTargetObjectsKnown = targetObjects.Count == targets.Count;
        for (long i = 0; i < handleCount; i++) {
            int offset = checked((int)(headerSize + i * entrySize));
            ushort type = unchecked((ushort)Marshal.ReadInt16(buffer, offset + typeOffset));
            if (processType != 0 && type != processType) continue;
            long rawPid = Marshal.ReadIntPtr(buffer, offset + ptr).ToInt64();
            if (rawPid <= 4 || rawPid > int.MaxValue) continue;
            int ownerPid = (int)rawPid;
            if (ownerPid == myPid || targets.Contains(ownerPid)) continue;
            uint access = unchecked((uint)Marshal.ReadInt32(buffer, offset + ptr * 3));
            if ((access & capabilityMask) == 0) continue;
            LastAccessHandlesInspected++;
            int objectPid = 0;
            long objectAddress = Marshal.ReadIntPtr(buffer, offset).ToInt64();
            if (processType != 0 && objectAddress != 0 && targetObjects.TryGetValue(objectAddress, out objectPid)) {
                LastAccessObjectMatches++;
            } else {
                if (processType != 0 && objectAddress != 0 && allTargetObjectsKnown) continue;
                IntPtr owner;
                if (!opened.TryGetValue(ownerPid, out owner)) {
                    owner = OpenProcess(PROCESS_DUP_HANDLE, false, ownerPid);
                    opened[ownerPid] = owner;
                    if (owner == IntPtr.Zero) LastAccessDeniedOwners++;
                }
                if (owner == IntPtr.Zero) { LastMemoryScanIncomplete = true; continue; }
                IntPtr handleValue = Marshal.ReadIntPtr(buffer, offset + ptr * 2);
                IntPtr duplicate = IntPtr.Zero;
                try {
                    bool sameAccess = DuplicateHandle(owner, handleValue, self, out duplicate, 0U, false, DUPLICATE_SAME_ACCESS);
                    if (!sameAccess || duplicate == IntPtr.Zero) {
                        if (duplicate != IntPtr.Zero) { CloseHandle(duplicate); duplicate = IntPtr.Zero; }
                        if (!DuplicateHandle(owner, handleValue, self, out duplicate, PROCESS_QUERY_LIMITED_INFORMATION, false, 0U) || duplicate == IntPtr.Zero) {
                            LastAccessDuplicateFailures++; LastMemoryScanIncomplete = true; continue;
                        }
                    }
                    objectPid = GetProcessId(duplicate);
                    if (objectPid == 0 && sameAccess) {
                        CloseHandle(duplicate); duplicate = IntPtr.Zero;
                        if (DuplicateHandle(owner, handleValue, self, out duplicate, PROCESS_QUERY_LIMITED_INFORMATION, false, 0U) && duplicate != IntPtr.Zero) objectPid = GetProcessId(duplicate);
                    }
                    if (objectPid == 0) {
                        if (processType != 0) LastMemoryScanIncomplete = true;
                        continue;
                    }
                    if (!targets.Contains(objectPid)) continue;
                    LastAccessFallbackMatches++;
                } finally { if (duplicate != IntPtr.Zero) CloseHandle(duplicate); }
            }
            if (!targets.Contains(objectPid)) continue;
            string key = ownerPid.ToString() + "|" + objectPid.ToString();
            uint previousAccess; observedAccess.TryGetValue(key, out previousAccess);
            observedAccess[key] = previousAccess | access;
            int previousCount; observedCount.TryGetValue(key, out previousCount);
            observedCount[key] = previousCount + 1;
        }
        List<string> result = new List<string>();
        foreach (KeyValuePair<string, uint> pair in observedAccess) result.Add(pair.Key + "|0x" + pair.Value.ToString("X8") + "|" + observedCount[pair.Key]);
        result.Sort(StringComparer.Ordinal);
        return result.ToArray();
    } catch { return null; }
    finally {
        foreach (KeyValuePair<int, IntPtr> pair in opened) if (pair.Value != IntPtr.Zero) CloseHandle(pair.Value);
        foreach (KeyValuePair<int, IntPtr> pair in targetProbes) if (pair.Value != IntPtr.Zero) CloseHandle(pair.Value);
        if (probe != IntPtr.Zero) CloseHandle(probe);
        if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
    }
}

public static int[] FindRobloxMemoryReaders(int[] targetPids) {
    string[] details = FindRobloxMemoryReadersDetailed(targetPids);
    if (details == null) return null;
    HashSet<int> owners = new HashSet<int>();
    foreach (string record in details) {
        int delimiter = record.IndexOf('|'); int owner;
        if (delimiter > 0 && int.TryParse(record.Substring(0, delimiter), out owner)) owners.Add(owner);
    }
    List<int> result = new List<int>(owners); result.Sort(); return result.ToArray();
}

'@ -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Get-ExternalProcessEvidenceCore {
    param([int]$TargetPid)
    try {
        $details = Get-ProcessForensicDetails -TargetPid $TargetPid
        if ($details) { return $details }
    } catch {}
    $identity = Resolve-ProcessIdentity -TargetPid $TargetPid
    return @{
        Name = $identity.Name; Path = $identity.Path; SignatureStatus = 'Unavailable'
        Signer = ''; ParentName = ''; ParentPid = 0; CommandLine = ''
        Services = @(); ForeignModules = @(); UnlinkedModules = @(); PrivateExecRegions = @()
        InspectionNotes = @('Detailed process inspection was unavailable')
    }
}

function Test-AppHasCorroboratingTamperEvidence {
    param([System.Collections.IDictionary]$Details)
    if ($null -eq $Details) { return $false }
    if (@($Details['UnlinkedModules'] | Where-Object { $_ }).Count -gt 0) { return $true }
    if (@($Details['UnsignedModules'] | Where-Object { $_ }).Count -gt 0) { return $true }
    if (@($Details['PrivateExecRegions'] | Where-Object { [string]$_ -like '*MANUAL_MAP_PE*' }).Count -gt 0) { return $true }
    if ($Details.Contains('MemoryOnlyImageCount') -and [int]$Details['MemoryOnlyImageCount'] -gt 0) { return $true }
    foreach ($module in @($Details['ModuleSignatureEvidence'])) {
        if ($null -eq $module) { continue }
        $category = if ($module -is [Collections.IDictionary]) { [string]$module['Category'] } else {
            $property = $module.PSObject.Properties['Category']
            if ($property) { [string]$property.Value } else { '' }
        }
        if ($category -in @('Unsigned','Invalid')) { return $true }
    }
    foreach ($module in @($Details['ForeignModules'])) {
        if ($null -eq $module) { continue }
        $status = if ($module -is [Collections.IDictionary]) { [string]$module['Status'] } else {
            $property = $module.PSObject.Properties['Status']
            if ($property) { [string]$property.Value } else { '' }
        }
        if ($status -match '^(?i)(NotSigned|HashMismatch|NotTrusted|Self-Signed|UntrustedRoot)') { return $true }
    }
    return $false
}

function Test-ExpectedUtilityWindowIdentity {
    param([System.Collections.IDictionary]$Window,[System.Collections.IDictionary]$Details)
    if ($null -eq $Window -or $null -eq $Details) { return $false }
    if (-not $Window.Contains('Visible') -or [bool]$Window['Visible']) { return $false }
    if ([string]$Window['Reason'] -ne 'CAPTURE_AFFINITY' -or [long]$Window['Affinity'] -notin @(1,17)) { return $false }
    if ([string]$Details['SignatureStatus'] -ne 'Valid' -or (Test-AppHasCorroboratingTamperEvidence -Details $Details)) { return $false }
    $name = ([string]$Details['Name']).ToLowerInvariant()
    $path = ([string]$Details['Path']).Replace('/','\')
    if (-not $path -or [IO.Path]::GetFileName($path) -ine $name -or $path -match '(?:^|\\)\.{1,2}(?:\\|$)') { return $false }
    $signer = [string]$Details['Signer']
    $class = [string]$Window['Class']
    $programFiles = ([string]$env:ProgramFiles).TrimEnd('\')
    $localAppData = ([string]$env:LOCALAPPDATA).TrimEnd('\')
    $appData = ([string]$env:APPDATA).TrimEnd('\')

    if ($name -in @('amdow.exe','amdw.exe') -and $class -ieq 'AMDDVROVERLAYWINDOWCLASS' -and
        $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?Advanced Micro Devices(?:,? Inc\.?)?(?:"|,|$)') {
        return ($programFiles -and ($path -ieq "$programFiles\AMD\CNext\CNext\$name" -or $path -ieq "$programFiles\AMD\CNext\$name"))
    }
    if ($name -eq 'spotify.exe' -and $class -ieq 'Win32OverlayHost' -and [string]$Window['Title'] -ieq 'Desktop Window Manager' -and
        $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?Spotify AB(?:"|,|$)') {
        return (($appData -and $path -ieq "$appData\Spotify\Spotify.exe") -or ($localAppData -and $path -ieq "$localAppData\Spotify\Spotify.exe"))
    }
    if ($name -eq 'codex-computer-use-swift.exe' -and $class -ieq 'CodexComputerUseSwiftOverlay' -and
        $signer -match '(?i)(?:^|,\s*)(?:CN|O)=(?:"OpenAI(?: OpCo)?(?:,? (?:Inc\.?|LLC))?"|OpenAI(?: OpCo)?(?:,? (?:Inc\.?|LLC))?)(?:,|$)') {
        $root = "$localAppData\OpenAI\Codex\runtimes\"
        return ($localAppData -and $path.StartsWith($root,[StringComparison]::OrdinalIgnoreCase) -and
            $path.Substring($root.Length) -match '^(?i)cua_node\\[^\\]+\\bin\\node_modules\\@oai\\sky\\bin\\windows\\swift\\(?:x64|arm64)\\codex-computer-use-swift\.exe$')
    }
    return $false
}

function Test-ExpectedReaderIdentity {
    param(
        [System.Collections.IDictionary]$Details,
        [bool]$HasCaptureProtectedWindow = $false,
        [bool]$HasExpectedUtilityWindow = $false
    )
    if ($null -eq $Details -or [string]$Details['SignatureStatus'] -ne 'Valid') { return $false }
    if ($HasCaptureProtectedWindow -and -not $HasExpectedUtilityWindow) { return $false }
    if (Test-AppHasCorroboratingTamperEvidence -Details $Details) { return $false }
    $name = ([string]$Details['Name'] -replace '\.exe$','').ToLowerInvariant()
    $path = ([string]$Details['Path']).Replace('/','\')
    if (-not $path -or [IO.Path]::GetFileNameWithoutExtension($path) -ine $name -or $path -match '(?:^|\\)\.{1,2}(?:\\|$)') { return $false }
    $signer = [string]$Details['Signer']
    $windows = ([string]$env:SystemRoot).TrimEnd('\')
    $programFiles = ([string]$env:ProgramFiles).TrimEnd('\')
    $programData = ([string]$env:ProgramData).TrimEnd('\')
    $localAppData = ([string]$env:LOCALAPPDATA).TrimEnd('\')
    $appData = ([string]$env:APPDATA).TrimEnd('\')
    if ($windows -and $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?Microsoft (?:Windows(?: Publisher)?|Corporation)(?:"|,|$)') {
        if ($name -eq 'svchost') {
            return ([string]$Details['ParentName'] -ieq 'services.exe' -and ($path -ieq "$windows\System32\svchost.exe" -or $path -ieq "$windows\SysWOW64\svchost.exe"))
        }
        if ($name -eq 'explorer') { return $path -ieq "$windows\explorer.exe" }
        if ($name -eq 'wmiprvse') { return ($path -ieq "$windows\System32\wbem\wmiprvse.exe" -or $path -ieq "$windows\SysWOW64\wbem\wmiprvse.exe") }
        if ($name -in @('procexp','procexp64') -or $script:OwnViewerNames -contains "$name.exe") { return ((Get-FileIdentityText -Path $path) -match '(?i)\bprocexp') }
        if ($name -in @('taskmgr','dwm','perfmon','resmon','audiodg','ctfmon','werfault','csrss','lsass','wininit','services','searchindexer','nissrv','securityhealthservice','mpdefendercoreservice')) {
            return ($path -ieq "$windows\System32\$name.exe" -or $path -ieq "$windows\SysWOW64\$name.exe")
        }
        if ($name -eq 'msmpeng') {
            return (($programData -and $path -match ('^(?i)'+[regex]::Escape("$programData\Microsoft\Windows Defender\Platform\")+'[^\\]+\\MsMpEng\.exe$')) -or
                ($programFiles -and $path -ieq "$programFiles\Windows Defender\MsMpEng.exe"))
        }
    }
    if ($name -in @('robloxplayerbeta','robloxcrashhandler','robloxplayerlauncher') -and $localAppData -and
        $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?Roblox Corporation(?:"|,|$)') {
        return ($path -match ('^(?i)'+[regex]::Escape("$localAppData\")+'(?:Roblox|Bloxstrap|Fishstrap)\\Versions\\'+'[^\\]+\\'+[regex]::Escape($name)+ '\.exe$'))
    }
    if ($name -in @('obs64','obs32') -and $programFiles -and $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?(?:OBS Project|Hugh Bailey|Open Source Developer, Hugh Bailey)') {
        return ($path -match ('^(?i)'+[regex]::Escape("$programFiles\obs-studio\bin\")+'(?:64bit|32bit)\\obs(?:64|32)\.exe$'))
    }
    if ($name -eq 'spotify' -and $signer -match '(?i)(?:^|,\s*)(?:CN|O)="?Spotify AB(?:"|,|$)') {
        return (($appData -and $path -ieq "$appData\Spotify\Spotify.exe") -or ($localAppData -and $path -ieq "$localAppData\Spotify\Spotify.exe"))
    }
    return $false
}

function Get-RobloxReaderReviewReasons {
    param([System.Collections.IDictionary]$Details)
    if ($null -eq $Details) { return }
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    $seenReasons = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $unlinkedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $field = {
        param($Item,[string]$Name)
        if ($null -eq $Item) { return $null }
        if ($Item -is [Collections.IDictionary]) {
            if ($Item.Contains($Name)) { return $Item[$Name] }
            return $null
        }
        $property = $Item.PSObject.Properties[$Name]
        if ($property) { return $property.Value }
        return $null
    }
    $privatePeCount = @($Details['PrivateExecRegions'] | Where-Object { [string]$_ -like '*MANUAL_MAP_PE*' }).Count
    [int]$reportedPeCount = 0
    if ($Details.Contains('MemoryOnlyImageCount')) { [void][int]::TryParse([string]$Details['MemoryOnlyImageCount'],[ref]$reportedPeCount) }
    if ($privatePeCount -gt 0 -or $reportedPeCount -gt 0) {
        $reasons.Add('Validated PE image headers observed in private executable memory; the mapped code requires review')
    }
    $hostStatus = [string]$Details['SignatureStatus']
    $hostEvidenceStatus = [string](& $field $Details['ExecutableSignatureEvidence'] 'Status')
    if ($hostStatus -eq 'HashMismatch' -or $hostEvidenceStatus -eq 'HashMismatch') {
        $reasons.Add('Host executable signature reports a hash mismatch; this is file-signature evidence, not proof of a memory read')
    }
    foreach ($path in @($Details['UnlinkedModules'])) {
        if (-not [string]::IsNullOrWhiteSpace([string]$path)) { [void]$unlinkedPaths.Add(([string]$path).Replace('/','\').Trim()) }
    }
    foreach ($module in @(@($Details['ModuleSignatureEvidence']) + @($Details['ForeignModules']))) {
        if ($null -eq $module) { continue }
        $path = [string](& $field $module 'Path')
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        $key = $path.Replace('/','\').Trim()
        $safePath = $path -replace '[\x00-\x1F\x7F-\x9F]', ' '
        $status = [string](& $field $module 'Status')
        $category = [string](& $field $module 'Category')
        if ($status -eq 'HashMismatch') {
            if ($seenReasons.Add("hash|$key")) { $reasons.Add("Module signature reports a hash mismatch -> $safePath") }
        } elseif ($unlinkedPaths.Contains($key) -and ($category -in @('Unsigned','Invalid') -or $status -in @('NotSigned','NotTrusted'))) {
            if ($seenReasons.Add("mapped|$key")) { $reasons.Add("Mapped DLL is absent from the module snapshot and has an unsigned or invalid/untrusted backing-file signature -> $safePath") }
        }
    }
    return $reasons.ToArray()
}

function Get-RobloxReaderAssessment {
    param(
        [uint32]$AccessMask,
        [System.Collections.IDictionary]$Details,
        [string[]]$ReviewReasons = @(),
        [bool]$HasCaptureProtectedWindow = $false,
        [bool]$PolicyIdentityVerified = $false
    )
    $status = [string]$Details['SignatureStatus']
    $path = ([string]$Details['Path']).Replace('/','\')
    $base = ([string]$Details['Name'] -replace '\.exe$','').ToLowerInvariant()
    $canTouchMemory = ($AccessMask -band 0x3A) -ne 0
    if (-not $canTouchMemory) {
        if ($ReviewReasons.Count -gt 0) { return @{ Level = 'WARNING'; Why = 'this program needs a review, but the handle cannot read or change memory' } }
        return @{ Level = 'INFO'; Why = 'the handle cannot read or change memory' }
    }
    if ($script:UntrustedHandleHolderNames -contains $base) { return @{ Level = 'FAILURE'; Why = 'a script host, debugger or memory tool has no reason to open Roblox memory' } }
    if ($ReviewReasons.Count -gt 0) { return @{ Level = 'FAILURE'; Why = 'the program with memory access shows signs of tampering' } }
    if ($PolicyIdentityVerified) { return @{ Level = 'INFO'; Why = 'verified Windows, Roblox or recording program in its normal location' } }
    if ($HasCaptureProtectedWindow) { return @{ Level = 'FAILURE'; Why = 'the program can access Roblox memory and hides a window from recordings' } }
    if ($status -eq 'Valid') { return @{ Level = 'WARNING'; Why = 'signed program that is not on the expected list; staff should recognise it' } }
    $local = ([string]$env:LOCALAPPDATA).TrimEnd('\')
    if ($status -eq 'NotSigned' -and $local -and ($path -ieq "$local\Bloxstrap\Bloxstrap.exe" -or $path -ieq "$local\Fishstrap\Fishstrap.exe")) {
        return @{ Level = 'WARNING'; Why = 'unsigned Roblox launcher in its normal location' }
    }
    if ($path -and $status -in @('UnknownError','Unknown','Error','Incompatible','NotSupportedFileFormat')) { return @{ Level = 'WARNING'; Why = "its signature could not be checked ($status)" } }
    if (-not $path) { return @{ Level = 'FAILURE'; Why = 'the program with memory access could not be identified' } }
    return @{ Level = 'FAILURE'; Why = "the program with memory access is not validly signed ($status)" }
}

function Get-ExternalSignatureDisplay {
    param([int]$ProcessId, [System.Collections.IDictionary]$Details)
    if ($Details.Contains('SignatureDisplay')) { return $Details['SignatureDisplay'] }

    $paths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $executable = [string]$Details['Path']
    if ($executable -like '\Device\*') {
        $resolved = Convert-DevicePathToDosPath -RawPath $executable
        if ($resolved) { $executable = $resolved }
    }
    if ($executable) { [void]$paths.Add($executable) }
    $incomplete = $false
    $process = $null
    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        $modules = @($process.Modules)
        if (!$modules.Count) { $incomplete = $true }
        foreach ($module in $modules) {
            if ($module.FileName) { [void]$paths.Add($module.FileName) }
            else { $incomplete = $true }
        }
    } catch { $incomplete = $true }
    finally { if ($process) { $process.Dispose() } }

    $mappedPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($mappedPath in @($Details['UnlinkedModules'])) {
        if (!$mappedPath) { continue }
        [void]$mappedPaths.Add($mappedPath)
        [void]$paths.Add($mappedPath)
    }

    $signed = 0
    $invalid = 0
    $unavailable = 0
    $unsigned = foreach ($path in ($paths | Sort-Object)) {
        switch ((Get-AppFileSignatureEvidence -Path $path).Category) {
            'Signed' { $signed++ }
            'Unsigned' {
                $kind = switch ([IO.Path]::GetExtension($path)) {
                    '.dll' { 'DLL' }
                    '.exe' { 'EXE' }
                    default { 'module' }
                }
                $origin = if ($mappedPaths.Contains($path)) { 'Mapped outside module list' }
                    elseif ($path -eq $executable) { 'Process image' }
                    else { 'Loaded' }
                "  |-> ${origin} ${kind}: $([IO.Path]::GetFileName($path)) [Unsigned] -> $path"
            }
            'Invalid' { $invalid++ }
            default { $unavailable++ }
        }
    }
    $summary = "[$signed/$($paths.Count)] signed"
    if ($invalid) { $summary += ", $invalid invalid/untrusted" }
    if ($unavailable) { $summary += ", $unavailable unavailable" }
    if ($incomplete) { $summary += ', module inventory incomplete' }
    $display = @{ Summary = $summary; Lines = @($unsigned) }
    $Details['SignatureDisplay'] = $display
    return $display
}

function Format-RobloxReaderEvidence {
    param(
        [int]$ProcessId,
        [int]$TargetProcessId,
        [uint32]$AccessMask,
        [int]$HandleCount,
        [System.Collections.IDictionary]$Details,
        [bool]$HasCaptureProtectedWindow = $false,
        [bool]$PolicyIdentityVerified = $false
    )
    $rights = @()
    if (($AccessMask -band 0x0002) -ne 0) { $rights += 'PROCESS_CREATE_THREAD' }
    if (($AccessMask -band 0x0010) -ne 0) { $rights += 'PROCESS_VM_READ' }
    if (($AccessMask -band 0x0020) -ne 0) { $rights += 'PROCESS_VM_WRITE' }
    if (($AccessMask -band 0x0008) -ne 0) { $rights += 'PROCESS_VM_OPERATION' }
    if (($AccessMask -band 0x0040) -ne 0) { $rights += 'PROCESS_DUP_HANDLE' }
    if (($AccessMask -band 0x0400) -ne 0) { $rights += 'PROCESS_QUERY_INFORMATION' }
    if (($AccessMask -band 0x1000) -ne 0) { $rights += 'PROCESS_QUERY_LIMITED_INFORMATION' }
    $target = if ($TargetProcessId -gt 0) { "RobloxPlayerBeta.exe (PID $TargetProcessId)" } else { 'RobloxPlayerBeta.exe (target PID unavailable)' }
    $reviewReasons = @(Get-RobloxReaderReviewReasons -Details $Details)
    $assessment = Get-RobloxReaderAssessment -AccessMask $AccessMask -Details $Details -ReviewReasons $reviewReasons -HasCaptureProtectedWindow $HasCaptureProtectedWindow -PolicyIdentityVerified $PolicyIdentityVerified
    $level = $assessment.Level
    $kind=if(($AccessMask -band 0x10) -ne 0){'Roblox memory-read-capable handle observed'}else{'Roblox process-access capability observed'}
    $signatureDisplay = Get-ExternalSignatureDisplay -ProcessId $ProcessId -Details $Details
    $entry = "${level}: ${kind}: $($Details['Name']) (PID $ProcessId) $($signatureDisplay.Summary) -> $($Details['Path'])"
    if($PolicyIdentityVerified){$entry+="`n  |-> Policy context: expected signed executable identity; handle evidence is still reported."}
    $entry += "`n  |-> Why: $($assessment.Why)."
    $accessLabel = 'Observed access'
    $entry += "`n  |-> ${accessLabel}: an open process handle was verified to reference $target."
    $countText = if ($HandleCount -gt 0) { [string]$HandleCount } else { 'unavailable' }
    $entry += "`n  |-> Original granted access: 0x$($AccessMask.ToString('X8')) [$($rights -join ', ')]; verified handles: $countText"
    if ($Details.Contains('StartTimeTicks') -and [long]$Details['StartTimeTicks'] -gt 0) { $entry += "`n  |-> Process instance: $($Details['StartTimeTicks'])" }
    if (-not $PolicyIdentityVerified -and $Details['ParentName']) { $entry += "`n  |-> Parent process: $($Details['ParentName']) (PID $($Details['ParentPid']))" }
    if (-not $PolicyIdentityVerified -and $Details['CommandLine']) {
        $command = [string]$Details['CommandLine'] -replace '[\r\n\x00-\x1F\x7F]', ' '
        if ($command.Length -gt 240) { $command = $command.Substring(0,240) + '...' }
        $entry += "`n  |-> Command line: $command"
    }
    if (-not $PolicyIdentityVerified -and @($Details['Services']).Count -gt 0) {
        $entry += "`n  |-> Hosted services: $(@($Details['Services']) -join '; ')"
        $entry += "`n  |-> Hosted-service roles (context only): $(Get-ServiceRootCauseDescription -ServiceNames @($Details['Services']))"
        $entry += "`n  |-> A process handle does not identify which hosted service opened it."
    }
    foreach ($line in $signatureDisplay.Lines) { $entry += "`n$line" }
    if (-not $PolicyIdentityVerified -and @($Details['PrivateExecRegions']).Count -gt 0) {
        $entry += "`n  |-> Private executable memory: $(@($Details['PrivateExecRegions'] | Select-Object -First 5) -join '; ')"
        $entry += "`n  |-> Runtime-generated code can also produce private executable regions."
    }
    foreach ($reason in $reviewReasons) { $entry += "`n  |-> Additional evidence requiring review: $reason" }
    if ($HasCaptureProtectedWindow) { $entry += "`n  |-> Correlation: this same process also owns a capture-protected window; this alone does not establish memory-reading activity." }
    foreach ($note in @($Details['InspectionNotes'] | Select-Object -First 3)) {
        if ($note) { $entry += "`n  |-> Inspection limit: $note" }
    }
    $entry += "`n  |-> Access permissions are observed; actual read/write/thread activity, purpose, and cheating cannot be established from this snapshot alone."
    return $entry
}

function ConvertFrom-CaptureEvidenceRecord {
    param([string]$Record)
    if ($Record -like 'WINDOW|*') {
        $parts = $Record -split '\|'
        if ($parts.Count -ne 14) { throw 'Malformed detailed window record' }
        [int]$owner = 0; [long]$affinity = 0; [long]$style = 0; [long]$hwnd = 0
        [int]$visible = 0; [int]$cloaked = 0
        if (-not [int]::TryParse($parts[1],[ref]$owner) -or $owner -le 0 -or
            -not [long]::TryParse(($parts[2] -replace '^0x',''),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$hwnd) -or
            -not [long]::TryParse($parts[3],[ref]$affinity) -or $affinity -lt -1 -or $affinity -gt [uint32]::MaxValue -or
            -not [int]::TryParse($parts[4],[ref]$visible) -or $visible -notin @(0,1) -or
            -not [int]::TryParse($parts[5],[ref]$cloaked) -or
            -not [long]::TryParse(($parts[6] -replace '^0x',''),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$style)) { throw 'Invalid window metadata' }
        $rect = @()
        foreach ($index in 7..10) { [int]$coordinate = 0; if (-not [int]::TryParse($parts[$index],[ref]$coordinate)) { throw 'Invalid window bounds' }; $rect += $coordinate }
        $title = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[11])) -replace '[\r\n\x00-\x1F\x7F]',' '
        $class = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[12])) -replace '[\r\n\x00-\x1F\x7F]',' '
        if ($parts[13] -notin @('CAPTURE_AFFINITY','OVERLAY_STYLE','COMPOSITION_STYLE','RELATED_OVERLAY_STYLE')) { throw 'Unknown window evidence reason' }
        if ($parts[13] -eq 'CAPTURE_AFFINITY' -and $affinity -le 0) { throw 'Capture affinity not present' }
        return @{ ProcessId=$owner; Hwnd=('0x'+$hwnd.ToString('X')); Affinity=$affinity; Visible=($visible -eq 1); Cloaked=$cloaked; Style=$style; Rect=($rect -join ','); Title=$title; Class=$class; Reason=$parts[13] }
    }
    $match = [regex]::Match($Record,'^(\d+)\|(\d+)\|(.*)\|([^|]*)$',[Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $match.Success) { throw 'Malformed legacy window record' }
    [int]$owner = 0; [long]$affinity = 0
    if (-not [int]::TryParse($match.Groups[1].Value,[ref]$owner) -or $owner -le 0 -or -not [long]::TryParse($match.Groups[2].Value,[ref]$affinity)) { throw 'Invalid legacy window metadata' }
    return @{ ProcessId=$owner; Hwnd='unavailable'; Affinity=$affinity; Visible=$true; Cloaked=-1; Style=0; Rect='unavailable'; Title=($match.Groups[3].Value -replace '[\r\n\x00-\x1F\x7F]',' '); Class=$match.Groups[4].Value; Reason='CAPTURE_AFFINITY' }
}

function Get-ProtectedWindowAssessment {
    param([System.Collections.IDictionary]$Window,[System.Collections.IDictionary]$Details,[bool]$HasRobloxHandle = $false)
    $status = [string]$Details['SignatureStatus']
    $path = ([string]$Details['Path']).Replace('/','\')
    $base = ([string]$Details['Name'] -replace '\.exe$','').ToLowerInvariant()
    $hidden = $Window['Reason'] -eq 'CAPTURE_AFFINITY' -and [long]$Window['Affinity'] -in @(1,17)
    $tampered = Test-AppHasCorroboratingTamperEvidence -Details $Details
    $unsigned = $status -match '^(?i)(NotSigned|HashMismatch|NotTrusted|NotFound|Self-Signed|UntrustedRoot)'
    if (-not $hidden) {
        if ($HasRobloxHandle -and $unsigned) { return @{ Level = 'FAILURE'; Why = 'unsigned program draws an overlay and has access to Roblox memory' } }
        return @{ Level = 'WARNING'; Why = 'overlay-style window; many normal programs use these' }
    }
    if (Test-ExpectedUtilityWindowIdentity -Window $Window -Details $Details) { return @{ Level = 'INFO'; Why = 'known helper window of a verified program' } }
    if ($status -eq 'Valid' -and -not $tampered) {
        $windows = ([string]$env:SystemRoot).TrimEnd('\')
        $isWindowsApp = $windows -and $path.StartsWith("$windows\", [StringComparison]::OrdinalIgnoreCase) -and [string]$Details['Signer'] -match '(?i)Microsoft (Windows|Corporation)'
        if ($isWindowsApp -and $script:CaptureWindowAllowlist -contains $base) { return @{ Level = 'INFO'; Why = 'Windows system window' } }
        return @{ Level = 'WARNING'; Why = 'signed program hides this window from recordings; password managers and chat apps do this too' }
    }
    return @{ Level = 'FAILURE'; Why = "a program that is not validly signed or shows tampering hides a window from recordings ($status)" }
}

function Format-CaptureWindowEvidence {
    param(
        [System.Collections.IDictionary]$Window,
        [System.Collections.IDictionary]$Details,
        [bool]$HasRobloxHandle = $false
    )
    $state=if ($Window['Visible']) { 'Visible' } else { 'Hidden' }
    if ($Window['Cloaked'] -gt 0) { $state+=', DWM cloaked' }
    $affinity=[long]$Window['Affinity']
    $label=switch ($affinity) {
        1 { 'WDA_MONITOR (0x1)' }; 17 { 'WDA_EXCLUDEFROMCAPTURE (0x11)' }
        0 { 'WDA_NONE (0x0)' }; -1 { 'query unavailable' }
        default { 'affinity=0x'+$affinity.ToString('X') }
    }
    $header=if ($Window['Reason'] -eq 'CAPTURE_AFFINITY') { 'Capture-protected window detected' } elseif ($Window['Reason'] -eq 'COMPOSITION_STYLE') { 'Composition-style overlay candidate detected' } elseif ($Window['Reason'] -eq 'RELATED_OVERLAY_STYLE') { 'Overlay candidate overlapping Roblox detected' } else { 'Overlay-style window candidate detected' }
    $assessment = Get-ProtectedWindowAssessment -Window $Window -Details $Details -HasRobloxHandle $HasRobloxHandle
    $level = $assessment.Level
    $signatureDisplay = Get-ExternalSignatureDisplay -ProcessId $Window.ProcessId -Details $Details
    $entry = "${level}: ${header}: $($Details['Name']) (PID $($Window['ProcessId'])) $($signatureDisplay.Summary) -> $($Details['Path'])`n  |-> HWND $($Window['Hwnd']); $state; $label; ExStyle 0x$(([long]$Window['Style']).ToString('X'))`n  |-> Window: '$($Window['Title'])'; class '$($Window['Class'])'"
    $entry += "`n  |-> Why: $($assessment.Why)."
    foreach ($line in $signatureDisplay.Lines) { $entry += "`n$line" }
    return $entry
}

function Get-CaptureWindowEvidenceAlerts {
    if (-not (Initialize-TournamentExternalScanApi)) { return 'WARNING: Capture-protected window scan unavailable' }
    $raw = $null
    try {
        if ([RoR.TournamentExternalScan].GetMethod('FindCaptureProtectedWindowsForTargets')) {
            $raw = [RoR.TournamentExternalScan]::FindCaptureProtectedWindowsForTargets([int[]]@(Get-RobloxTargetIds))
        } elseif ([RoR.TournamentExternalScan].GetMethod('FindCaptureProtectedWindowsDetailed')) {
            $raw = [RoR.TournamentExternalScan]::FindCaptureProtectedWindowsDetailed()
        } else { $raw = [RoR.TournamentExternalScan]::FindCaptureProtectedWindows() }
    } catch {}
    if ($null -eq $raw) { return 'WARNING: Capture-protected window scan unavailable; results are incomplete' }
    $messages = @(); $cache = @{}
    foreach ($record in @($raw)) {
        try { $window = ConvertFrom-CaptureEvidenceRecord -Record $record } catch { $messages += 'WARNING: Malformed capture-protected window result; results are incomplete'; continue }
        if ($window.ProcessId -eq $PID -or $window.Affinity -eq 0 -and $window.Reason -eq 'CAPTURE_AFFINITY') { continue }
        if (-not $cache.ContainsKey($window.ProcessId)) { $cache[$window.ProcessId] = Get-ExternalProcessEvidence -TargetPid $window.ProcessId }
        $messages += Format-CaptureWindowEvidence -Window $window -Details $cache[$window.ProcessId]
    }
    if ([RoR.TournamentExternalScan].GetProperty('LastCaptureScanIncomplete') -and [RoR.TournamentExternalScan]::LastCaptureScanIncomplete) {
        $messages += 'WARNING: Capture-protected window inspection incomplete; some affinity queries, window callbacks, or Roblox window geometry were unavailable'
    }
    if ($messages.Count -eq 0) { return 'SUCCESS: No capture-affinity protection or overlay-style candidates observed in inspected desktop windows' }
    if([RoR.TournamentExternalScan].GetProperty('LastCaptureTargetGeometryFailures') -and [RoR.TournamentExternalScan]::LastCaptureTargetGeometryFailures -gt 0){
        $messages+="INFO: Roblox overlay-overlap coverage unavailable for $([RoR.TournamentExternalScan]::LastCaptureTargetGeometryFailures) target process(es); minimized or hidden game windows can cause this. Capture-affinity inspection remains separate."
    }
    return $messages
}

function Get-LiveExternalProcessEvidence {
    param([int]$TargetPid)
    $details = @{
        Name="PID $TargetPid"; Path=''; SignatureStatus='Unavailable'; Signer=''
        ParentName=''; ParentPid=0; CommandLine=''; Services=@(); ForeignModules=@(); UnlinkedModules=@()
        PrivateExecRegions=@(); InspectionNotes=@(); QuickInspection=$true; StartTimeTicks=0L
    }
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($TargetPid)
        $details.Name = $process.ProcessName + '.exe'
        try { $details.Path = [string]$process.MainModule.FileName } catch {}
        try { $details.StartTimeTicks = $process.StartTime.ToUniversalTime().Ticks } catch {}
    } catch {} finally { if ($process) { $process.Dispose() } }
    if (-not $details.Path -and ('RoR.ExternalScan' -as [type])) {
        try {
            $native = [string][RoR.ExternalScan]::GetNativeProcessPath($TargetPid)
            $dos = if ($native -like '\Device\*') { Convert-DevicePathToDosPath -RawPath $native } else { $native }
            $details.Path = if ($dos) { [string]$dos } else { $native }
        } catch {}
    }
    if ($details.Path) {
        $signature = Get-FileSignatureAssessment -Path $details.Path
        $details.Signer = [string]$signature.Signer
        $details.SignatureStatus = if ($signature.IsSelfSigned) { "Self-Signed ($($signature.Status))" }
            elseif ($signature.Status -eq 'Valid' -and -not $signature.IsShippedRoot) { "UntrustedRoot ($($signature.Status))" }
            else { [string]$signature.Status }
    }
    return $details
}

$script:LiveReaderEvidence = @{}
function Get-LiveReaderEvidence {
    param([int]$TargetPid)
    $key = Get-StartupProcessCacheKey -TargetPid $TargetPid
    if (-not $key) { return (Get-LiveExternalProcessEvidence -TargetPid $TargetPid) }
    $entry = $script:LiveReaderEvidence[$key]
    if ($entry -and ([DateTime]::UtcNow - $entry.Checked).TotalMinutes -lt 5) { return $entry.Details }
    $details = Get-ExternalProcessEvidence -TargetPid $TargetPid
    if ($script:LiveReaderEvidence.Count -ge 256) { $script:LiveReaderEvidence.Clear() }
    $script:LiveReaderEvidence[$key] = @{ Details = $details; Checked = [DateTime]::UtcNow }
    return $details
}

function Test-LiveScanDue {
    param([System.Collections.IDictionary]$Schedule,[string]$Name,[long]$IntervalMilliseconds,[long]$NowMilliseconds)
    if ($null -eq $Schedule -or $IntervalMilliseconds -le 0 -or $NowMilliseconds -lt 0) { return $false }
    if ($Schedule.Contains($Name) -and $NowMilliseconds -lt [long]$Schedule[$Name]) { return $false }
    $Schedule[$Name] = $NowMilliseconds + $IntervalMilliseconds
    return $true
}

$script:ReportedExternalFindings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

function Get-ExternalFindingIdentity {
    param([string]$Message)
    if ($Message -match '^(FAILURE|WARNING|INFO): (Capture-protected window detected|(?:Overlay-style window|Composition-style overlay) candidate detected|Overlay candidate overlapping Roblox detected): [^\r\n]*? \(PID (\d+)\)') {
        $level, $kind, $owner = $Matches[1], $Matches[2], $Matches[3]
        if ($Message -match '(?m)^\s*\|-> HWND ([^;]+);[^;]*; ([^;]+);') {
            return "window|$level|$kind|$owner|$($Matches[1])|$($Matches[2])"
        }
    }
    if ($Message -match '^(FAILURE|WARNING|INFO): (Roblox memory-read-capable handle observed|Roblox process-access capability observed): [^\r\n]*? \(PID (\d+)\)') {
        $level, $kind, $owner = $Matches[1], $Matches[2], $Matches[3]
        $target = [regex]::Match($Message, 'reference RobloxPlayerBeta\.exe \(PID (\d+)\)').Groups[1].Value
        $mask = [regex]::Match($Message, 'Original granted access: (0x[0-9a-fA-F]+)').Groups[1].Value
        return "access|$level|$kind|$owner|$target|$mask"
    }
}

function Invoke-LiveObservationScan {
    param([string]$Name,[string]$Category,[scriptblock]$Producer,[string]$LogFile)
    $sets = Get-Variable -Name LiveObservationSets -Scope Script -ErrorAction SilentlyContinue
    if (-not $sets) { $script:LiveObservationSets = @{} }
    $health = Get-Variable -Name LiveScanHealth -Scope Script -ErrorAction SilentlyContinue
    if (-not $health) { $script:LiveScanHealth = @{} }
    $current = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $incomplete = $false
    try {
        $lines = @(& $Producer)
        if ($lines.Count -eq 0) { $incomplete = $true; $lines = @("WARNING: $Name live inspection incomplete; no result was returned") }
        foreach ($line in $lines) {
            if ([string]::IsNullOrWhiteSpace([string]$line) -or $line -like 'SUCCESS*') { continue }
            if ($line -match '(?i)^(WARNING|FAILURE|INFO):.*(inspection incomplete|scan unavailable|inspection unavailable|could not|tracking failed|coverage incomplete|coverage is incomplete|partial inspection|comparison incomplete|no native entrypoints|no clean result)') { $incomplete = $true }
            if ($Category -eq 'external') {
                $identity = Get-ExternalFindingIdentity -Message $line
                if ($identity -and -not $script:ReportedExternalFindings.Add($identity)) { continue }
            }
            $displayLine = ConvertTo-LiveMonitorMessage -Message ([string]$line)
            if ([string]::IsNullOrWhiteSpace($displayLine)) { continue }
            [void]$current.Add((Get-AlertDedupKey -Category $Category -Message $displayLine))
            Write-MonitorAlertOnce -Category $Category -Message $displayLine -LogFile $LogFile
        }
        if ($script:LiveObservationSets.ContainsKey($Name)) {
            foreach ($old in $script:LiveObservationSets[$Name]) {
                if (-not $current.Contains($old)) {
                    if ($incomplete) { [void]$current.Add($old) }
                    else { [void]$script:MonitorSeenKeys.Remove($old) }
                }
            }
        }
        $script:LiveObservationSets[$Name] = $current
        $script:LiveScanHealth[$Name] = @{LastCompletedUtc=[DateTime]::UtcNow;Incomplete=$incomplete;Error=''}
        $area = Get-MonitorArea -Category $Category
        if ($area -ne 'External & Overlay' -or @(Get-RobloxTargetIds).Count -gt 0) {
            Set-MonitorAreaState -Area $area -State 'RAN'
            if ($incomplete) { Set-MonitorAreaState -Area $area -State 'PARTIAL' }
        }
    } catch {
        $script:LiveScanHealth[$Name] = @{LastCompletedUtc=[DateTime]::UtcNow;Incomplete=$true;Error=[string]$_.Exception.Message}
        Write-MonitorAlertOnce -Category ($Category+'Coverage') -Message "WARNING: $Name live check failed; this cycle is incomplete ($($_.Exception.Message))" -LogFile $LogFile -Level WARN
    }
}

function Invoke-LiveDetectionChecks {
    param([System.Collections.IDictionary]$Schedule,[long]$NowMilliseconds,[string]$LogFile)
    if (Test-LiveScanDue -Schedule $Schedule -Name 'ReadersCapture' -IntervalMilliseconds 2000 -NowMilliseconds $NowMilliseconds) {
        Invoke-LiveObservationScan -Name 'ReadersCapture' -Category 'external' -Producer { Get-ExternalCheatHits -Quick } -LogFile $LogFile
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'PowerShellCommands' -IntervalMilliseconds 10000 -NowMilliseconds $NowMilliseconds) {
        Invoke-LiveObservationScan -Name 'PowerShellCommands' -Category 'pshost' -Producer { @(Get-PowerShellHostIntegrityAlerts -Quick | Where-Object { $_ -notlike 'INFO*' }) } -LogFile $LogFile
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'NativeHooks' -IntervalMilliseconds 10000 -NowMilliseconds $NowMilliseconds) {
        Invoke-LiveObservationScan -Name 'NativeHooks' -Category 'pshost' -Producer {
            $results = @(Get-NtdllSyscallIntegrityAlerts)
            $injectionFindings = @($results | Where-Object { $_ -like 'FAILURE:*' })
            if ($injectionFindings.Count -gt 0) { $injectionFindings }
            elseif (@($results | Where-Object { $_ -match '^INFO:.*injection inspection.*(incomplete|unavailable|could not|requires)' }).Count -gt 0) { 'INFO: PowerShell injection inspection incomplete; no injection finding established' }
            else { 'SUCCESS: No correlated PowerShell injection indicators observed in this snapshot' }
        } -LogFile $LogFile
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'KeyAuthConnections' -IntervalMilliseconds 15000 -NowMilliseconds $NowMilliseconds) {
        Invoke-LiveObservationScan -Name 'KeyAuthConnections' -Category 'keyauth' -Producer {
            $snapshot = Get-KeyAuthNetworkSnapshot -Quick
            if ($snapshot.Messages.Count -gt 0) { $snapshot.Messages | ForEach-Object { $_ -replace ';\s*remaining TTL [^;]+','' } } else { 'SUCCESS: No cached KeyAuth endpoints observed in this live snapshot' }
        } -LogFile $LogFile
    }
}

function Get-ExternalCheatHits {
    param([switch]$Quick)
    if (-not (Initialize-TournamentExternalScanApi)) { return 'WARNING: External scan unavailable' }
    try { if(Initialize-ExternalScanApi){[RoR.ExternalScan]::EnableDebugPrivilege()} } catch {}
    $messages = @(); $cache = @{}; $readers = @(); $windows = @(); $readerOwners = @{}; $protectedOwners = @{}
    $targets = @(); $targetEnumerationFailed = $false
    try { $targets = @(Get-RobloxTargetIds) }
    catch { $targetEnumerationFailed = $true; $messages += 'WARNING: Roblox target enumeration unavailable; memory-handle results are incomplete' }
    if ($targets.Count -gt 0) {
        $rawReaders = $null
        try {
            if ([RoR.TournamentExternalScan].GetMethod('FindRobloxProcessAccessDetailed')) {
                $rawReaders = [RoR.TournamentExternalScan]::FindRobloxProcessAccessDetailed([int[]]$targets)
            } elseif ([RoR.TournamentExternalScan].GetMethod('FindRobloxMemoryReadersDetailed')) {
                $rawReaders = [RoR.TournamentExternalScan]::FindRobloxMemoryReadersDetailed([int[]]$targets)
            } else {
                $legacy = [RoR.TournamentExternalScan]::FindRobloxMemoryReaders([int[]]$targets)
                if ($null -ne $legacy) { $rawReaders = [string[]]@($legacy | ForEach-Object { "$_|0|0x00000010|0" }) }
            }
        } catch {}
        if ($null -eq $rawReaders) { $messages += 'WARNING: Roblox memory-handle scan unavailable; results are incomplete' }
        else {
            foreach ($record in @($rawReaders)) {
                $parts = ([string]$record) -split '\|',4
                [int]$ownerId = 0; [int]$targetId = 0; [int]$count = 0; [uint32]$access = 0
                if ($parts.Count -ne 4 -or -not [int]::TryParse($parts[0],[ref]$ownerId) -or -not [int]::TryParse($parts[1],[ref]$targetId) -or
                    -not [uint32]::TryParse(($parts[2] -replace '^0x',''),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$access) -or
                    -not [int]::TryParse($parts[3],[ref]$count) -or $count -lt 0 -or ($access -band 0x7A) -eq 0 -or ($targetId -gt 0 -and $targets -notcontains $targetId)) {
                    $messages += 'WARNING: Malformed Roblox memory-handle result; results are incomplete'; continue
                }
                if ($ownerId -le 4 -or $ownerId -eq $PID) { continue }
                if(($access -band 0x10) -ne 0){$readerOwners[$ownerId] = $true}
                $readers += @{ ProcessId=$ownerId; Target=$targetId; Access=$access; Count=$count }
            }
            if ([RoR.TournamentExternalScan]::LastMemoryScanIncomplete) { $messages += 'WARNING: Some process handles could not be inspected; Roblox memory-handle results are incomplete' }
        }
    } elseif (-not $targetEnumerationFailed) { $messages += 'INFO: RobloxPlayerBeta is not running; memory-handle scan skipped' }

    $rawWindows = $null
    try {
        if ([RoR.TournamentExternalScan].GetMethod('FindCaptureProtectedWindowsForTargets')) { $rawWindows = [RoR.TournamentExternalScan]::FindCaptureProtectedWindowsForTargets([int[]]$targets) }
        elseif ([RoR.TournamentExternalScan].GetMethod('FindCaptureProtectedWindowsDetailed')) { $rawWindows = [RoR.TournamentExternalScan]::FindCaptureProtectedWindowsDetailed() }
        else { $rawWindows = [RoR.TournamentExternalScan]::FindCaptureProtectedWindows() }
    } catch {}
    if ($null -eq $rawWindows) { $messages += 'WARNING: Capture-protected window scan unavailable; results are incomplete' }
    else {
        foreach ($record in @($rawWindows)) {
            try { $window = ConvertFrom-CaptureEvidenceRecord -Record $record } catch { $messages += 'WARNING: Malformed capture-protected window result; results are incomplete'; continue }
            if ($window.ProcessId -eq $PID -or ($window.Affinity -eq 0 -and $window.Reason -eq 'CAPTURE_AFFINITY')) { continue }
            $windows += ,$window
            if ($window.Reason -eq 'CAPTURE_AFFINITY') { $protectedOwners[$window.ProcessId] = $true }
        }
        if ([RoR.TournamentExternalScan].GetProperty('LastCaptureScanIncomplete') -and [RoR.TournamentExternalScan]::LastCaptureScanIncomplete) {
            $messages += "WARNING: Capture-protected window inspection incomplete; checked $([RoR.TournamentExternalScan]::LastCaptureWindowsChecked) windows, affinity query succeeded for $([RoR.TournamentExternalScan]::LastCaptureAffinityQueriesSucceeded); layered query failures $([RoR.TournamentExternalScan]::LastCaptureLayeredQueryFailures), callback failures $([RoR.TournamentExternalScan]::LastCaptureCallbackFailures)"
        }
    }
    foreach ($reader in $readers) {
        $ownerId = $reader.ProcessId
        if (-not $cache.ContainsKey($ownerId)) { $cache[$ownerId] = if ($Quick) { Get-LiveReaderEvidence -TargetPid $ownerId } else { Get-ExternalProcessEvidence -TargetPid $ownerId } }
        $diag = $cache[$ownerId]
        $name = ([string]$diag['Name'] -replace '\.exe$','').ToLowerInvariant()
        $ownerProtectedWindows = @($windows | Where-Object { $_.ProcessId -eq $ownerId -and $_.Reason -eq 'CAPTURE_AFFINITY' })
        $expectedUtilityWindows = $ownerProtectedWindows.Count -gt 0
        foreach ($ownerWindow in $ownerProtectedWindows) {
            if (-not (Test-ExpectedUtilityWindowIdentity -Window $ownerWindow -Details $diag)) { $expectedUtilityWindows = $false; break }
        }
        $policyVerified=Test-ExpectedReaderIdentity -Details $diag -HasCaptureProtectedWindow ($protectedOwners.ContainsKey($ownerId)) -HasExpectedUtilityWindow $expectedUtilityWindows
        $messages += Format-RobloxReaderEvidence -ProcessId $ownerId -TargetProcessId $reader.Target -AccessMask $reader.Access -HandleCount $reader.Count -Details $diag -HasCaptureProtectedWindow ($protectedOwners.ContainsKey($ownerId)) -PolicyIdentityVerified $policyVerified
    }
    foreach ($window in $windows) {
        if (-not $cache.ContainsKey($window.ProcessId)) { $cache[$window.ProcessId] = if ($Quick) { Get-LiveExternalProcessEvidence -TargetPid $window.ProcessId } else { Get-ExternalProcessEvidence -TargetPid $window.ProcessId } }
        $messages += Format-CaptureWindowEvidence -Window $window -Details $cache[$window.ProcessId] -HasRobloxHandle ($readerOwners.ContainsKey($window.ProcessId))
    }
    if($targets.Count -gt 0 -and [RoR.TournamentExternalScan].GetProperty('LastAccessObjectMatches')) {
        $messages+="INFO: Roblox access-scan coverage: inspected $([RoR.TournamentExternalScan]::LastAccessHandlesInspected) handle entries; target-object matches $([RoR.TournamentExternalScan]::LastAccessObjectMatches), fallback matches $([RoR.TournamentExternalScan]::LastAccessFallbackMatches), denied owners $([RoR.TournamentExternalScan]::LastAccessDeniedOwners), duplicate failures $([RoR.TournamentExternalScan]::LastAccessDuplicateFailures)"
    }
    if([RoR.TournamentExternalScan].GetProperty('LastCaptureTargetGeometryFailures') -and [RoR.TournamentExternalScan]::LastCaptureTargetGeometryFailures -gt 0){
        $messages+="INFO: Roblox overlay-overlap coverage unavailable for $([RoR.TournamentExternalScan]::LastCaptureTargetGeometryFailures) target process(es); minimized or hidden game windows can cause this. Capture-affinity inspection remains separate."
    }
    if ($messages.Count -eq 0) { return 'SUCCESS: No external/overlay cheat detected' }
    return @($messages | Select-Object -Unique)
}

$script:LogonTime = $null

function Get-LogonTime {
    if ($script:LogonTime) { return $script:LogonTime }
    try {
        $exp = Get-Process -Name explorer -ErrorAction Stop | Sort-Object StartTime | Select-Object -First 1
        if ($exp -and $exp.StartTime) { $script:LogonTime = $exp.StartTime; return $script:LogonTime }
    } catch {}
    try {
        $script:LogonTime = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {
        $script:LogonTime = (Get-Date).AddHours(-12)
    }
    if (-not $script:LogonTime) { $script:LogonTime = (Get-Date).AddHours(-12) }
    return $script:LogonTime
}

function Get-BootTime {
    try { return (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { return $null }
}

function Get-BamEntries {
    $entries = @()
    $volMap = Get-MountedVolumeMap
    $histVolMap = Get-HistoricalVolumeMap
    $unpluggedUsb = Get-UnpluggedUsbDrives
    $seenRaw = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    if ('RoR.IntegrityScan' -as [type]) {
        try {
            foreach ($entryStr in @([RoR.IntegrityScan]::ReadBamDamEntries())) {
                $parts = $entryStr -split '\|', 3
                if ($parts.Count -ge 3) {
                    $sidName = $parts[0]
                    $valueName = $parts[1]
                    $ticks = 0L
                    [void][long]::TryParse($parts[2], [ref]$ticks)
                    if (-not $seenRaw.Add("$sidName|$valueName")) { continue }

                    $ranAt = if ($ticks -gt 0) { [DateTime]::new($ticks) } else { $null }
                    $resolved = $null
                    $unmountedVol = $false
                    $removableVol = $false
                    $diskDesc = ''

                    if ($valueName -match '^(\\Device\\HarddiskVolume\d+)\\(.+)$') {
                        $vKey = $matches[1].ToLowerInvariant()
                        $vRel = $matches[2]
                        if ($volMap.Count -gt 0 -and $volMap.ContainsKey($vKey)) {
                            $resolved = Join-Path $volMap[$vKey].Root $vRel
                            if ($volMap[$vKey].VolumeLabel) { $diskDesc = " [Disk: '$($volMap[$vKey].VolumeLabel)']" }
                            if ($volMap[$vKey].DriveType -eq 'Removable') { $removableVol = $true }
                        } else {
                            $unmountedVol = $true
                            if ($histVolMap.ContainsKey($vKey)) {
                                $diskDesc = " [$($histVolMap[$vKey])]"
                            } else {
                                $diskDesc = " [UNMOUNTED VOLUME: $vKey]"
                            }
                        }
                    } elseif ($valueName -match '^([A-Za-z]:)\\') {
                        $drv = $matches[1].ToUpperInvariant()
                        $resolved = $valueName
                        if ($unpluggedUsb.ContainsKey($drv)) {
                            $unmountedVol = $true
                            $removableVol = $true
                            $diskDesc = " [UNPLUGGED USB: $($unpluggedUsb[$drv].Device) ($drv)]"
                        } elseif ($volMap.ContainsKey($drv.ToLowerInvariant())) {
                            if ($volMap[$drv.ToLowerInvariant()].DriveType -eq 'Removable') { $removableVol = $true }
                        }
                    }

                    $entries += [pscustomobject]@{
                        Raw             = $valueName
                        Path            = $resolved
                        Leaf            = (Split-Path -Leaf $valueName)
                        Time            = $ranAt
                        Sid             = $sidName
                        UnmountedVolume = $unmountedVol
                        RemovableDrive  = $removableVol
                        DiskDesc        = $diskDesc
                    }
                }
            }
        } catch {}
    }

    if ($entries.Count -eq 0) {
        $roots = @(
            'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
            'SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'
        )
        foreach ($root in $roots) {
            try {
                $rootKey = Open-LocalMachineRegistryKey -SubKeyPath $root
                if (-not $rootKey) { continue }
                foreach ($sidName in $rootKey.GetSubKeyNames()) {
                    if ($sidName -eq 'S-1-5-18') { continue }
                    $sidKey = $rootKey.OpenSubKey($sidName)
                    if (-not $sidKey) { continue }
                    foreach ($valueName in $sidKey.GetValueNames()) {
                        if (-not $valueName -or $valueName -notmatch '\\') { continue }
                        if (-not $seenRaw.Add("$sidName|$valueName")) { continue }
                        $raw = $sidKey.GetValue($valueName)
                        if (-not ($raw -is [byte[]]) -or $raw.Length -lt 8) { continue }
                        $ranAt = $null
                        try { $ranAt = [DateTime]::FromFileTime([BitConverter]::ToInt64($raw, 0)) } catch {}
                        $resolved = $null
                        $unmountedVol = $false
                        $removableVol = $false
                        $diskDesc = ''
                        if ($valueName -match '^(\\Device\\HarddiskVolume\d+)\\(.+)$') {
                            $vKey = $matches[1].ToLowerInvariant()
                            $vRel = $matches[2]
                            if ($volMap.Count -gt 0 -and $volMap.ContainsKey($vKey)) {
                                $resolved = Join-Path $volMap[$vKey].Root $vRel
                                if ($volMap[$vKey].VolumeLabel) { $diskDesc = " [Disk: '$($volMap[$vKey].VolumeLabel)']" }
                                if ($volMap[$vKey].DriveType -eq 'Removable') { $removableVol = $true }
                            } else {
                                $unmountedVol = $true
                                if ($histVolMap.ContainsKey($vKey)) {
                                    $diskDesc = " [$($histVolMap[$vKey])]"
                                }
                            }
                        } elseif ($valueName -match '^([A-Za-z]:)\\') {
                            $drv = $matches[1].ToUpperInvariant()
                            $resolved = $valueName
                            if ($unpluggedUsb.ContainsKey($drv)) {
                                $unmountedVol = $true
                                $removableVol = $true
                                $diskDesc = " [UNPLUGGED USB: $($unpluggedUsb[$drv].Device) ($drv)]"
                            }
                        }
                        $entries += [pscustomobject]@{
                            Raw             = $valueName
                            Path            = $resolved
                            Leaf            = (Split-Path -Leaf $valueName)
                            Time            = $ranAt
                            Sid             = $sidName
                            UnmountedVolume = $unmountedVol
                            RemovableDrive  = $removableVol
                            DiskDesc        = $diskDesc
                        }
                    }
                    $sidKey.Close()
                }
                $rootKey.Close()
            } catch {}
        }
    }
    return $entries
}

function Get-SessionExecutableSignatureLabel {
    param(
        [string]$Path,
        [string]$RawPath,
        [bool]$UnmountedVolume = $false
    )

    if ($UnmountedVolume) { return 'Signature unavailable (volume not mounted)' }
    $resolvedPath = $Path
    if ([string]::IsNullOrWhiteSpace($resolvedPath)) {
        $resolvedPath = Convert-DevicePathToDosPath -RawPath $RawPath
    }
    if ([string]::IsNullOrWhiteSpace($resolvedPath)) {
        return 'Signature unavailable (path unresolved)'
    }
    try {
        $file = Get-Item -LiteralPath $resolvedPath -ErrorAction Stop
        if ($file.PSIsContainer) { return 'Signature unavailable (not a file)' }
    } catch [System.UnauthorizedAccessException] {
        return 'Signature unavailable (access denied)'
    } catch [System.Management.Automation.ItemNotFoundException] {
        return 'Signature unavailable (file missing)'
    } catch {
        return 'Signature unavailable (file inaccessible)'
    }
    try {
        $sig = Get-AuditAuthenticodeSignature -LiteralPath $resolvedPath -ErrorAction Stop
        $status = [string]$sig.Status
        switch ($status) {
            'Valid'                    { return 'Signed (valid)' }
            'NotSigned'                { return 'Unsigned' }
            'HashMismatch'             { return 'Invalid signature (HashMismatch)' }
            'NotTrusted'               { return 'Untrusted signature (NotTrusted)' }
            'NotSupportedFileFormat'   { return 'Signature unavailable (unsupported file format)' }
            'Incompatible'             { return 'Signature unavailable (incompatible signature)' }
            default {
                if (-not $status) { return 'Signature unavailable (unknown status)' }
                return "Signature unavailable ($status)"
            }
        }
    } catch {
        return 'Signature unavailable (verification failed)'
    }
}

function Get-SessionSummaryAlerts {
    $alerts = @()
    $logon = Get-LogonTime
    $boot = Get-BootTime
    $alerts += "INFO: User logon (explorer.exe start) -> $(Get-Date $logon -Format 'yyyy-MM-dd HH:mm:ss')"
    if ($boot) { $alerts += "INFO: Last boot -> $(Get-Date $boot -Format 'yyyy-MM-dd HH:mm:ss')" }
    try {
        $install = (Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallDate -ErrorAction Stop)
        $installDate = [DateTimeOffset]::FromUnixTimeSeconds([int64]$install).LocalDateTime
        $alerts += "INFO: Windows installed -> $(Get-Date $installDate -Format 'yyyy-MM-dd')"
        if ($installDate -gt (Get-Date).AddDays(-14)) {
            $alerts += "WARNING: Windows was installed less than 14 days ago (fresh install wipes execution history)"
        }
    } catch {}

    $recent = @(Get-BamEntries | Where-Object { $_.Time -and $_.Time -ge $logon -and $_.Raw -notmatch '(?i)\\windows\\' } |
        Sort-Object Time -Descending)
    if ($recent.Count -eq 0) {
        $alerts += 'INFO: No non-Windows executables recorded since logon'
    } else {
        $shown = 0
        $sessionSignatures = @{}
        foreach ($e in $recent) {
            if ($shown -ge 25) { $alerts += "INFO: ... and $($recent.Count - 25) more"; break }
            $signatureKey = "$($e.Path)|$($e.Raw)|$([bool]$e.UnmountedVolume)"
            if (-not $sessionSignatures.ContainsKey($signatureKey)) {
                $sessionSignatures[$signatureKey] = Get-SessionExecutableSignatureLabel -Path $e.Path -RawPath $e.Raw -UnmountedVolume ([bool]$e.UnmountedVolume)
            }
            $alerts += "INFO: Ran $(Get-Date $e.Time -Format 'HH:mm:ss') [$($sessionSignatures[$signatureKey])] -> $($e.Raw)"
            $shown++
        }
    }
    return $alerts
}

function Get-TestSigningAlerts {
    $alerts = @()
    if (Initialize-ExternalScanApi) {
        try {
            $ciOpts = [RoR.ExternalScan]::QueryKernelCodeIntegrity()
            if ($ciOpts -ne 0xFFFFFFFF) {
                if (($ciOpts -band 0x01) -eq 0) {
                    $alerts += 'FAILURE: Kernel Driver Signature Enforcement (DSE) is DISABLED in live kernel memory (NtQuery 0x67)'
                }
                if (($ciOpts -band 0x02) -ne 0) {
                    $alerts += 'FAILURE: Kernel Test Signing is ENABLED in live kernel memory (NtQuery 0x67)'
                }
                if (($ciOpts -band 0x80) -ne 0) {
                    $alerts += 'WARNING: Kernel Debugging is ENABLED in live kernel memory (NtQuery 0x67)'
                }
            }
        } catch {}
    }
    try {
        $out = & "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -and $out -match 'denied|privilege') {
            if ($alerts.Count -eq 0) {
                $alerts += 'WARNING: Could not read boot configuration (run as Administrator)'
            }
        } else {
            if ($out -match '(?im)^\s*testsigning\s+Yes' -and -not ($alerts | Where-Object { $_ -match 'Test Signing is ENABLED' })) {
                $alerts += 'FAILURE: Test signing is ENABLED (unsigned drivers can load)'
            }
            if ($out -match '(?im)^\s*nointegritychecks\s+Yes') { $alerts += 'FAILURE: Driver integrity checks are DISABLED (nointegritychecks)' }
            if ($out -match '(?im)^\s*debug\s+Yes' -and -not ($alerts | Where-Object { $_ -match 'Kernel Debugging' })) {
                $alerts += 'WARNING: Kernel debugging is enabled'
            }
            if ($out -match '(?im)^\s*hypervisorlaunchtype\s+Off') { $alerts += 'INFO: Hypervisor launch is Off (Memory Integrity cannot run)' }
        }
    } catch {
        if ($alerts.Count -eq 0) { $alerts += 'WARNING: Could not query boot configuration' }
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: Test signing off, driver signature enforcement on (verified via Kernel NtQuery 0x67)' }
    return $alerts
}

function Get-PrefetchHealthAlerts {
    $alerts = @()
    $prefetchPath = "$env:WINDIR\Prefetch"
    $isAdmin = Test-Admin

    if (-not (Test-Path -LiteralPath $prefetchPath)) {
        $alerts += 'FAILURE: Prefetch folder is missing'
    } else {
        $count = 0
        $accessDenied = $false
        try { $count = @(Get-ChildItem -LiteralPath $prefetchPath -Filter '*.pf' -ErrorAction Stop).Count } catch {
            if (-not $isAdmin -or $_.Exception.Message -match '(?i)denied|unauthorized') { $accessDenied = $true }
        }
        if ($accessDenied -or ($count -eq 0 -and -not $isAdmin)) {
            $alerts += 'WARNING: Prefetch folder unreadable (run as Administrator)'
        } elseif ($count -eq 0) {
            $alerts += 'FAILURE: Prefetch folder is empty (execution history wiped or prefetch disabled)'
        } elseif ($count -lt 20) {
            $alerts += "WARNING: Only $count prefetch files present (recently cleaned?)"
        } else {
            $alerts += "INFO: $count prefetch files present"
        }
        try {
            $newest = Get-ChildItem -LiteralPath $prefetchPath -Filter '*.pf' -ErrorAction Stop |
                Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($newest -and $newest.LastWriteTime -lt (Get-Date).AddHours(-6)) {
                $alerts += "WARNING: Newest prefetch file is from $(Get-Date $newest.LastWriteTime -Format 'yyyy-MM-dd HH:mm') (prefetch may be off)"
            }
        } catch {}
    }

    try {
        $ep = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -Name EnablePrefetcher -ErrorAction Stop
        if ([int]$ep -eq 0) { $alerts += 'FAILURE: EnablePrefetcher is 0 (prefetch logging turned off)' }
        elseif ([int]$ep -eq 2) { $alerts += 'WARNING: EnablePrefetcher is 2 (boot-only; application prefetch off)' }
    } catch {
        $alerts += 'WARNING: EnablePrefetcher value unreadable'
    }

    try {
        $svc = Get-Service -Name SysMain -ErrorAction Stop
        if ($svc.Status -ne 'Running') { $alerts += "FAILURE: SysMain service is $($svc.Status) (prefetch/superfetch not recording)" }
        if ($svc.StartType -eq 'Disabled') { $alerts += 'FAILURE: SysMain service is Disabled' }
    } catch {
        $alerts += 'WARNING: SysMain service not found'
    }

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: Prefetch enabled and recording') + $alerts
    }
    return $alerts
}

function Get-BamServiceAlerts {
    $alerts = @()
    $isAdmin = Test-Admin
    try {
        $svc = Get-Service -Name bam -ErrorAction Stop
        if ($svc.Status -ne 'Running') { $alerts += "FAILURE: BAM service is $($svc.Status) (execution history not recording)" }
        if ($svc.StartType -eq 'Disabled') { $alerts += 'FAILURE: BAM service start type is Disabled' }
    } catch {
        $alerts += 'FAILURE: BAM service not found'
    }
    try {
        $dam = Get-Service -Name dam -ErrorAction Stop
        if ($dam.Status -ne 'Running') { $alerts += "INFO: DAM service is $($dam.Status) (normal on desktops)" }
    } catch {}
    try {
        $start = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\bam' -Name Start -ErrorAction Stop
        if ([int]$start -eq 4) { $alerts += 'FAILURE: BAM driver Start=4 (disabled in registry)' }
    } catch {}
    $entryCount = @(Get-BamEntries).Count
    if ($entryCount -eq 0 -and -not $isAdmin) { $alerts += 'WARNING: BAM execution history unreadable (run as Administrator)' }
    elseif ($entryCount -eq 0) { $alerts += 'FAILURE: BAM execution history is empty' }
    else { $alerts += "INFO: $entryCount BAM/DAM entries" }

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: BAM service running and recording') + $alerts
    }
    return $alerts
}

function Get-UsnJournalState {
    param([string]$Drive = $env:SystemDrive)
    $state = @{ Present = $false; JournalId = $null; Created = $null; Error = $null }
    try {
        $out = & "$env:SystemRoot\System32\fsutil.exe" usn queryjournal $Drive 2>&1 | Out-String
        if ($out -match '(?i)not active|no.*journal') { $state.Error = 'not active'; return $state }
        if ($out -match '(?im)^\s*Usn Journal ID\s*:\s*0x([0-9a-f]+)') {
            $state.Present = $true
            $state.JournalId = $matches[1]
            try { $state.Created = [DateTime]::FromFileTime([Convert]::ToInt64($matches[1], 16)) } catch {}
        } elseif ($out -match '(?i)denied|privilege') {
            $state.Error = 'access denied'
        } else {
            $state.Error = 'unparsed'
        }
    } catch {
        $state.Error = $_.Exception.Message
    }
    return $state
}

function Get-UsnJournalAlerts {
    $alerts = @()
    $state = Get-UsnJournalState
    if ($state.Error -eq 'not active') {
        $alerts += "FAILURE: USN change journal is not present on $env:SystemDrive (deleted)"
        return $alerts
    }
    if ($state.Error -eq 'access denied') {
        $alerts += 'WARNING: USN journal unreadable (run as Administrator)'
        return $alerts
    }
    if (-not $state.Present) {
        $alerts += 'WARNING: USN journal state could not be determined'
        return $alerts
    }
    $boot = Get-BootTime
    if ($state.Created) {
        $alerts += "INFO: USN journal created $(Get-Date $state.Created -Format 'yyyy-MM-dd HH:mm:ss')"
        if ($boot -and $state.Created -gt $boot.AddMinutes(10)) {
            $alerts += "FAILURE: USN journal was recreated after boot ($(Get-Date $boot -Format 'HH:mm:ss')) - journal was deleted this session"
        } elseif ($state.Created -gt (Get-Date).AddDays(-2)) {
            $alerts += 'WARNING: USN journal is less than 2 days old'
        }
    }
    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: USN change journal present and intact') + $alerts
    }
    return $alerts
}

function Get-ClockChangeAlerts {
    param([datetime]$Since = (Get-LogonTime))
    $alerts = @()
    $found = $false

    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4616; StartTime = $Since } -ErrorAction Stop | ForEach-Object {
            $msg = [string]$_.Message
            if ($msg -match '(?i)svchost\.exe|w32time|VBoxService|vmtoolsd') { return }
            $delta = $null
            if ($msg -match '(?s)Previous Time:\s*\S*\s*([\d:\-T\.Z ]+?)\s*New Time:\s*\S*\s*([\d:\-T\.Z ]+?)\s') {
                try { $delta = ([datetime]$matches[2]) - ([datetime]$matches[1]) } catch {}
            }
            if ($delta -and [math]::Abs($delta.TotalSeconds) -lt 60) { return }
            $proc = ''
            if ($msg -match '(?m)Process Name:\s*(.+)$') { $proc = $matches[1].Trim() }
            $found = $true
            $alerts += "WARNING: System time changed at $(Get-Date $_.TimeCreated -Format 'HH:mm:ss') by $proc"
        }
    } catch {
        if ($_.Exception.Message -notmatch '(?i)no events were found') {
            $alerts += 'INFO: Security log unreadable for time-change events (run as Administrator)'
        }
    }

    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $Since } -ErrorAction Stop | ForEach-Object {
            $msg = [string]$_.Message
            if ($msg -match '(?i)synchroni[sz]') { return }
            if ($msg -match '(?i)Process:\s*''[^'']*\\(svchost|VBoxService|vmtoolsd)\.exe') { return }
            if ($msg -match '(?i)Time Delta:\s*(-?\d+)\s*ms' -and [math]::Abs([int64]$matches[1]) -lt 60000) { return }
            $proc = 'unknown process'
            if ($msg -match '(?i)Process:\s*''([^'']+)''') { $proc = Split-Path -Leaf $matches[1] }
            $delta = ''
            if ($msg -match '(?i)Time Delta:\s*(-?\d+)\s*ms') { $delta = " by $([math]::Round([int64]$matches[1] / 1000))s" }
            $found = $true
            $alerts += "WARNING: System time changed$delta at $(Get-Date $_.TimeCreated -Format 'HH:mm:ss') by $proc"
        }
    } catch {}

    if (-not $found -and -not ($alerts | Where-Object { $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: No manual system clock changes since logon') + $alerts
    }
    return @($alerts | Select-Object -Unique)
}

$script:AntiForensicCommandPatterns = @(
    @{ Level = 'FAILURE'; Label = 'event log cleared';        Pattern = 'wevtutil\s+(cl|clear-log)|Clear-EventLog|Limit-EventLog' },
    @{ Level = 'FAILURE'; Label = 'shadow copies deleted';    Pattern = 'vssadmin.*delete\s+shadows|shadowcopy\s+delete|Win32_ShadowCopy.*Delete' },
    @{ Level = 'FAILURE'; Label = 'USN journal deleted';      Pattern = 'fsutil\s+usn\s+deletejournal' },
    @{ Level = 'FAILURE'; Label = 'prefetch wiped';           Pattern = '(Remove-Item|del |rd |rmdir|erase )[^\r\n]*prefetch' },
    @{ Level = 'FAILURE'; Label = 'BAM history wiped';        Pattern = '(reg\s+delete|Remove-Item|Remove-ItemProperty)[^\r\n]*\\bam\\' },
    @{ Level = 'FAILURE'; Label = 'Defender disabled';        Pattern = 'Set-MpPreference[^\r\n]*-Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring)\s+\$?true' },
    @{ Level = 'FAILURE'; Label = 'test signing enabled';     Pattern = 'bcdedit[^\r\n]*testsigning\s+on|nointegritychecks\s+on' },
    @{ Level = 'WARNING'; Label = 'Defender exclusion added'; Pattern = 'Add-MpPreference[^\r\n]*-Exclusion' },
    @{ Level = 'WARNING'; Label = 'encoded command';          Pattern = '-(EncodedCommand|enc)\s+[A-Za-z0-9+/=]{20,}' },
    @{ Level = 'WARNING'; Label = 'permissions changed';      Pattern = 'icacls[^\r\n]*(prefetch|\\bam|eventlog|winevt)' }
)

function Select-ForeignScriptEvents {
    param([object[]]$Events)
    $own = @{}
    foreach ($entry in $Events) {
        if ($PSCommandPath -and $entry.File -ieq $PSCommandPath) { $own[$entry.Id] = $true }
        elseif ($entry.Total -ge 15 -and $entry.File -match '(?i)\.ps1$' -and $entry.Text -match 'function Get-CommandHistoryAlerts|AntiForensicCommandPatterns = @') { $own[$entry.Id] = $true }
    }
    foreach ($entry in $Events) { if (-not $own.ContainsKey($entry.Id)) { $entry.Text } }
}

function Get-CommandHistoryAlerts {
    $alerts = @()
    $sources = @()

    $historyFile = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $historyFile) {
        try {
            $lines = @(Get-Content -LiteralPath $historyFile -ErrorAction Stop | Select-Object -Last 2000)
            $sources += @{ Name = 'PowerShell history'; Lines = $lines }
        } catch {}
    } else {
        $alerts += 'INFO: No PowerShell history file (never used interactively, or cleared)'
    }

    try {
        $since = (Get-LogonTime).AddDays(-14)
        $evLines = @(Select-ForeignScriptEvents -Events @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -MaxEvents 1500 -ErrorAction Stop |
            ForEach-Object { $p = $_.Properties; [pscustomobject]@{ Total = [int]$p[1].Value; Text = [string]$p[2].Value; Id = [string]$p[3].Value; File = [string]$p[4].Value } }))
        if ($evLines.Count -gt 0) { $sources += @{ Name = 'PowerShell script log'; Lines = $evLines } }
    } catch {}

    foreach ($src in $sources) {
        foreach ($rule in $script:AntiForensicCommandPatterns) {
            $hits = @($src.Lines | Where-Object { $_ -match "(?i)$($rule.Pattern)" } | Select-Object -Unique | Select-Object -First 3)
            foreach ($hit in $hits) {
                $snippet = ($hit -replace '\s+', ' ').Trim()
                if ($snippet.Length -gt 140) { $snippet = $snippet.Substring(0, 140) + '...' }
                $alerts += "$($rule.Level): $($rule.Label) in $($src.Name) -> $snippet"
            }
        }
    }

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: No anti-forensic commands in command history') + $alerts
    }
    return @($alerts | Select-Object -Unique)
}

$script:VulnerableDriverTiers = @{
    'iqvw64e.sys'       = 'FAILURE'; 'iqvw64.sys'   = 'FAILURE'; 'gdrv.sys'         = 'WARNING'; 'gdrv2.sys'       = 'WARNING'; 'dbutil_2_3.sys' = 'WARNING'
    'mhyprot2.sys' = 'FAILURE'; 'mhyprot3.sys'   = 'FAILURE'; 'capcom.sys'    = 'FAILURE'
    'physmem.sys'       = 'FAILURE'; 'hw.sys'       = 'FAILURE'; 'speedfan.sys'     = 'WARNING'; 'viragt64.sys' = 'FAILURE'
    'tfsysmon.sys'      = 'FAILURE'; 'amsdk.sys'    = 'WARNING'; 'adv64drv.sys'     = 'FAILURE'; 'bs_def64.sys' = 'WARNING'
    'bs_hwmio64.sys'    = 'WARNING'; 'iomap64.sys'  = 'WARNING'; 'asupio.sys'       = 'WARNING'; 'ucorew64.sys' = 'FAILURE'
    'winio64.sys'       = 'WARNING'; 'inpoutx64.sys' = 'WARNING'; 'dbk64.sys'       = 'FAILURE'; 'dbk32.sys'    = 'FAILURE'
    'kevp64.sys'        = 'FAILURE'; 'procexp152.sys' = 'SKIP';   'blackbone.sys'   = 'FAILURE'; 'echo.sys'     = 'WARNING'
    'echodrv.sys'       = 'WARNING'; 'asnbypass.sys' = 'FAILURE'; 'speedmem2.sys'   = 'FAILURE'; 'atszio64.sys' = 'WARNING'
    'msio64.sys'        = 'WARNING'; 'ntiolib_x64.sys' = 'WARNING'
    'rtcore64.sys'      = 'WARNING'; 'winring0x64.sys' = 'WARNING'; 'winring0.sys' = 'WARNING'; 'ene.sys'      = 'WARNING'
    'eneio64.sys'       = 'WARNING'; 'enetechio64.sys' = 'WARNING'; 'asio.sys'      = 'WARNING'; 'asio2.sys'    = 'WARNING'
    'asio3.sys'         = 'WARNING'; 'aswarpot.sys' = 'WARNING'; 'directio64.sys'   = 'WARNING'; 'cpuz141.sys' = 'WARNING'
    'atillk64.sys'      = 'WARNING'; 'amifldrv64.sys' = 'WARNING'; 'gmer64.sys'     = 'WARNING'; 'zam64.sys'   = 'WARNING'
    'zamguard64.sys'    = 'WARNING'; 'kprocesshacker.sys' = 'WARNING'; 'throttlestop.sys' = 'WARNING'; 'nvoclock.sys' = 'WARNING'
}

$script:InputDriverServices = @(
    @{ Service = 'ViGEmBus';      Level = 'WARNING'; Label = 'ViGEmBus virtual gamepad driver' },
    @{ Service = 'HidHide';       Level = 'WARNING'; Label = 'HidHide input-hiding driver' },
    @{ Service = 'WinIo';         Level = 'WARNING'; Label = 'WinIo direct hardware access driver' },
    @{ Service = 'interception'; Level = 'WARNING'; Label = 'Interception input driver' }
)
$script:FpgaPciVendorIds = @{
    '10EE' = 'Xilinx'; '1172' = 'Altera/Intel FPGA'; '1204' = 'Lattice'; '11AA' = 'Microsemi/Actel'; '1D0F' = 'Amazon (Xilinx-based)'
}

function Get-InputAndDmaDeviceAlerts {
    $alerts = @()

    try {
        Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.DeviceID -like 'PCI\VEN_*' } | ForEach-Object {
            if ($_.DeviceID -match '^PCI\\VEN_([0-9A-Fa-f]{4})') {
                $ven = $matches[1].ToUpper()
                if ($script:FpgaPciVendorIds.ContainsKey($ven)) {
                    $alerts += "FAILURE: FPGA PCIe device present ($($script:FpgaPciVendorIds[$ven])) -> $($_.Name) [$($_.DeviceID)]"
                }
            }
        }
    } catch {
        $alerts += 'WARNING: Could not enumerate PCI devices'
    }

    try {
        $pciKey = Open-LocalMachineRegistryKey -SubKeyPath 'SYSTEM\CurrentControlSet\Enum\PCI'
        if ($pciKey) {
            foreach ($sub in $pciKey.GetSubKeyNames()) {
                if ($sub -match '^VEN_([0-9A-Fa-f]{4})') {
                    $ven = $matches[1].ToUpper()
                    if ($script:FpgaPciVendorIds.ContainsKey($ven) -and -not ($alerts -match [regex]::Escape($sub))) {
                        $alerts += "WARNING: FPGA PCIe device ($($script:FpgaPciVendorIds[$ven])) was installed previously -> $sub"
                    }
                }
            }
            $pciKey.Close()
        }
    } catch {}

    $alerts += @(Get-InputDriverAlerts)

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) { $alerts += 'SUCCESS: No matching DMA hardware observations in inspected sources' }
    return @($alerts | Select-Object -Unique)
}

$script:WellKnownCaPattern = '(?i)DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|AAA Certificate|Entrust|Go ?Daddy|Starfield|Baltimore|VeriSign|Thawte|GeoTrust|Symantec|ISRG|Let.s Encrypt|Amazon|Google Trust|GTS Root|Apple|Certum|QuoVadis|IdenTrust|DST Root|SwissSign|T-TeleSec|Actalis|Buypass|D-TRUST|SSL\.com|Cybertrust|Network Solutions|Trustwave|SecureTrust|Secure Global|AffirmTrust|XRamp|Certigna|CFCA|TWCA|Hongkong Post|e-Szigno|NetLock|OISTE|WISeKey|Security Communication|Staat der Nederlanden|Izenpe|emSign|GDCA|Chambers|TrustCor|Hellenic|Atos|ANF|Camerfirma|HARICA|Telia|Sonera|Microsec|E-Tugra|TunTrust|vTrus|BJCA|Kaspersky|ESET|Avast|AVG|Bitdefender|Norton|McAfee|Fortinet|Sophos|Zscaler|Cisco|Palo Alto|Trend Micro|Malwarebytes|Adobe|Mozilla|VMware|Oracle|Intel|NVIDIA|AMD|Dell|Hewlett|HP Inc|Lenovo|ASUS|Acer|Samsung|Valve|Epic Games|Discord|Roblox|Logitech|Razer|Corsair|Steelseries|NordVPN'

function Get-RootCertificateAlerts {
    $alerts = @()
    $stores = @(
        @{ Path = 'Cert:\CurrentUser\Root';              Label = 'user root' },
        @{ Path = 'Cert:\LocalMachine\Root';             Label = 'machine root' },
        @{ Path = 'Cert:\CurrentUser\TrustedPublisher';  Label = 'user trusted publisher' },
        @{ Path = 'Cert:\LocalMachine\TrustedPublisher'; Label = 'machine trusted publisher' }
    )
    $unlisted = @{}
    foreach ($cert in @(Get-UnlistedAuthRootCertificates)) {
        if (-not $cert -or $unlisted.ContainsKey($cert.Thumbprint)) { continue }
        $unlisted[$cert.Thumbprint] = $true
        $alerts += "WARNING: Certificate in the Windows third-party root store is not on Microsoft's signed list (added by hand, or an old entry Microsoft removed) -> $($cert.Subject) [$($cert.Thumbprint)]"
    }
    foreach ($store in $stores) {
        $certs = @()
        try { $certs = @(Get-ChildItem -Path $store.Path -ErrorAction Stop) }
        catch { $alerts += "WARNING: The $($store.Label) certificate store could not be read"; continue }
        if ($certs.Count -eq 0 -and $store.Path -like '*LocalMachine\Root') { $alerts += 'WARNING: The machine root certificate store is empty or could not be read' }
        foreach ($cert in $certs) {
            if (-not (Test-UserInstalledRootThumbprint -Thumbprint $cert.Thumbprint)) { continue }
            if ($unlisted.ContainsKey($cert.Thumbprint)) { continue }
            $subject = [string]$cert.Subject
            $short = $subject
            if ($subject -match 'CN=([^,]+)') { $short = $matches[1] }
            $when = Get-Date $cert.NotBefore -Format 'yyyy-MM-dd'
            $tpShort = if ($cert.Thumbprint.Length -ge 8) { $cert.Thumbprint.Substring(0, 8) } else { $cert.Thumbprint }
            $desc = "'$short' ($($store.Label) store, issued $when, ${tpShort}...)"

            $isSelfSigned = Test-IsSelfSignedCertificate -Certificate $cert
            $hasCodeSign = $false
            try {
                if ($cert.EnhancedKeyUsageList) {
                    $hasCodeSign = [bool]($cert.EnhancedKeyUsageList | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.3' -or $_.FriendlyName -match '(?i)code signing' })
                }
            } catch {}

            $chainRoot = if ($store.Path -like '*TrustedPublisher') { Get-SignatureRootThumbprint -Certificate $cert } else { $null }
            if ($chainRoot -and $chainRoot -ne $cert.Thumbprint -and -not (Test-UserInstalledRootThumbprint -Thumbprint $chainRoot)) {
                $alerts += "INFO: Publisher certificate issued by a trusted authority $desc"
            } elseif ($subject -match '(?i)microsoft') {
                $alerts += "FAILURE: Forged Microsoft certificate in $($store.Label) store $desc"
            } elseif ($subject -match $script:WellKnownCaPattern) {
                $alerts += "INFO: Non-default root certificate $desc"
            } elseif ($isSelfSigned -and $hasCodeSign) {
                $privTag = if ($cert.HasPrivateKey) { ' [Private Key Installed]' } else { '' }
                $alerts += "FAILURE: Self-signed Code Signing certificate installed in $($store.Label) store (DSE / Anti-Cheat Bypass)$privTag $desc"
            } elseif ($isSelfSigned) {
                $privTag = if ($cert.HasPrivateKey) { ' [Private Key Installed]' } else { '' }
                $alerts += "WARNING: Self-signed certificate installed in $($store.Label) store$privTag $desc"
            } elseif ($store.Label -like 'user*') {
                $alerts += "WARNING: User certificate installed in $($store.Label) store $desc"
            } else {
                $alerts += "WARNING: Unknown root certificate installed in $($store.Label) store $desc"
            }
        }
    }

    foreach ($pStore in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
        try {
            $myCerts = @(Get-ChildItem -Path $pStore -ErrorAction SilentlyContinue)
            foreach ($mc in $myCerts) {
                if (Test-IsSelfSignedCertificate -Certificate $mc) {
                    $hasCodeSign = $false
                    try {
                        if ($mc.EnhancedKeyUsageList) {
                            $hasCodeSign = [bool]($mc.EnhancedKeyUsageList | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.3' -or $_.FriendlyName -match '(?i)code signing' })
                        }
                    } catch {}
                    if ($hasCodeSign) {
                        $sName = $mc.Subject; if ($sName -match 'CN=([^,]+)') { $sName = $matches[1] }
                        if ($mc.Subject -match $script:WellKnownCaPattern) {
                            $alerts += "INFO: Vendor certificate located in $pStore -> '$sName' (Private Key: $($mc.HasPrivateKey), Thumbprint: $($mc.Thumbprint.Substring(0,8))...)"
                        } else {
                            $trustedHere = @('Cert:\CurrentUser\Root','Cert:\LocalMachine\Root','Cert:\CurrentUser\TrustedPublisher','Cert:\LocalMachine\TrustedPublisher' | Where-Object { Test-Path -LiteralPath "$_\$($mc.Thumbprint)" }).Count -gt 0
                            $level = if ($trustedHere) { 'FAILURE' } else { 'WARNING' }
                            $alerts += "${level}: Self-signed code signing certificate located in $pStore -> '$sName' (Private Key: $($mc.HasPrivateKey), Thumbprint: $($mc.Thumbprint.Substring(0,8))...)"
                        }
                    }
                }
            }
        } catch {}
    }

    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: No unauthorized self-signed or user-installed root certificates') + $alerts
    }
    return @($alerts | Select-Object -Unique)
}

function Get-RootCertificateThumbprintSet {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @('Cert:\CurrentUser\Root', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\AuthRoot', 'Cert:\CurrentUser\AuthRoot', 'Cert:\CurrentUser\TrustedPublisher', 'Cert:\LocalMachine\TrustedPublisher')) {
        try { Get-ChildItem -Path $p -ErrorAction Stop | ForEach-Object { [void]$set.Add("$p|$($_.Thumbprint)|$($_.Subject)") } } catch {}
    }
    return ,$set
}

function Resolve-AddressToModule {
    param([int]$ProcessId, [long]$Address)

    try {
        $p = Get-Process -Id $ProcessId -ErrorAction Stop
        foreach ($m in $p.Modules) {
            $base = $m.BaseAddress.ToInt64()
            $end = $base + $m.ModuleMemorySize
            if ($Address -ge $base -and $Address -lt $end) {
                $off = $Address - $base
                return "$($m.ModuleName)+0x$($off.ToString('X'))"
            }
        }
    } catch {}
    return "0x$($Address.ToString('X'))"
}

function Get-RobloxPrivateMemoryAlerts {
    param(
        [int]$ProcessId,
        [string[]]$MemoryRecords = @(),
        [string[]]$ThreadRecords = @()
    )

    $alerts = @()
    $regions = @()
    $seenRegions = @{}
    foreach ($record in $MemoryRecords) {
        if ($record -like 'SCAN_STATUS|*') {
            $parts = $record -split '\|', 3
            $reason = if ($parts.Count -ge 3) { $parts[2] -replace '[\r\n\x00-\x1F]', ' ' } else { 'reason unavailable' }
            $alerts += "WARNING: Roblox private-memory scan incomplete (PID $ProcessId): $reason"
            continue
        }
        if ($record -notlike 'PRIVEXEC|*') { continue }
        $parts = $record -split '\|', 5
        [uint64]$start = 0
        [uint64]$size = 0
        $valid = ($parts.Count -eq 5)
        if ($valid) {
            $valid = ($parts[1] -in @('RX', 'RWX')) -and ($parts[2] -match '^0x[0-9A-Fa-f]+$')
        }
        if ($valid) {
            $valid = [uint64]::TryParse(($parts[2] -replace '^0x', ''), [Globalization.NumberStyles]::HexNumber, [Globalization.CultureInfo]::InvariantCulture, [ref]$start)
            $valid = $valid -and [uint64]::TryParse($parts[3], [ref]$size)
        }
        if (-not $valid -or $size -eq 0 -or $start -gt ([uint64]::MaxValue - $size)) {
            $alerts += "WARNING: Roblox private-memory scan incomplete (PID $ProcessId): malformed executable-region record"
            continue
        }
        $key = $start.ToString('X')
        if ($seenRegions.ContainsKey($key)) { continue }
        $seenRegions[$key] = $true
        $regions += [pscustomobject]@{
            Start = $start; Size = $size; End = ($start + $size)
            Address = ('0x' + $key); Protection = $parts[1]
            HasPeHeader = ($parts[4] -eq 'MANUAL_MAP_PE')
        }
    }

    if ($regions.Count -gt 0) {
        $bytes = ($regions | Measure-Object -Property Size -Sum).Sum
        $kb = [math]::Round($bytes / 1024, 1)
        $peCount = @($regions | Where-Object { $_.HasPeHeader }).Count
        $rwxCount = @($regions | Where-Object { $_.Protection -eq 'RWX' }).Count
        $entry = "WARNING: Private executable memory detected in Roblox (PID $ProcessId): $kb KB across $($regions.Count) regions"
        $entry += "`n  |-> Validated PE-header regions: $peCount; RWX regions: $rwxCount"
        foreach ($region in ($regions | Sort-Object Start | Select-Object -First 5)) {
            $kind = if ($region.HasPeHeader) { ', validated PE headers' } else { '' }
            $entry += "`n  |-> $($region.Address): $($region.Size) bytes, $($region.Protection)$kind"
        }
        if ($regions.Count -gt 5) { $entry += "`n  |-> $($regions.Count - 5) additional regions" }
        $entry += "`n  |-> Runtime-generated code can also use private executable pages. Storage source is not established."
        $alerts += $entry
        if ($peCount -gt 0) {
            $alerts += "WARNING: Possible manually mapped PE image detected in Roblox private executable memory (PID $ProcessId); $peCount region(s) have validated PE headers"
        }
    }

    $seenThreads = @{}
    foreach ($record in $ThreadRecords) {
        if ($record -like 'SCAN_STATUS|*') {
            $parts = $record -split '\|', 3
            $reason = if ($parts.Count -ge 3) { $parts[2] -replace '[\r\n\x00-\x1F]', ' ' } else { 'reason unavailable' }
            $alerts += "WARNING: Roblox thread-start scan incomplete (PID $ProcessId): $reason"
            continue
        }
        if ($record -notlike 'UNBACKED_THREAD|*') { continue }
        $parts = $record -split '\|', 4
        [uint64]$address = 0
        if ($parts.Count -ne 4 -or $parts[1] -notmatch '^TID \d+$' -or $parts[2] -notmatch '^0x[0-9A-Fa-f]+$' -or $parts[3] -ne 'MEM_PRIVATE') { $alerts += "WARNING: Roblox thread-start scan incomplete (PID $ProcessId): malformed thread record"; continue }
        if (-not [uint64]::TryParse(($parts[2] -replace '^0x', ''), [Globalization.NumberStyles]::HexNumber, [Globalization.CultureInfo]::InvariantCulture, [ref]$address)) { $alerts += "WARNING: Roblox thread-start scan incomplete (PID $ProcessId): malformed thread record"; continue }
        $key = "$($parts[1])|$address"
        if ($seenThreads.ContainsKey($key)) { continue }
        $seenThreads[$key] = $true
        $region = $regions | Where-Object { $address -ge $_.Start -and $address -lt $_.End } | Select-Object -First 1
        if (-not $region) {
            $alerts += "WARNING: Thread start address reported in private Roblox memory (PID $ProcessId, $($parts[1]), $($parts[2])); executable-region correlation unavailable"
            continue
        }
        if ($region.HasPeHeader) {
            $alerts += "FAILURE: Roblox thread start address points into private executable memory whose allocation or region has validated PE image headers (PID $ProcessId, $($parts[1]), $($parts[2]), region $($region.Address)); possible mapped-code injection requires review"
        } else {
            $alerts += "WARNING: Roblox thread start address points into private executable memory (PID $ProcessId, $($parts[1]), $($parts[2]), $($region.Protection)); origin is unknown"
        }
    }
    return @($alerts | Select-Object -Unique)
}

function Get-RobloxModuleAlerts {
    $alerts = @()
    $procs = @()
    try { $procs = @(Get-Process -Name RobloxPlayerBeta -ErrorAction Stop) } catch {}
    if ($procs.Count -eq 0) { return @('INFO: Roblox is not running - loaded-module check skipped') }

    $vMap = Get-MountedVolumeMap
    $unpluggedUsb = Get-UnpluggedUsbDrives
    $apiReady = Initialize-ExternalScanApi
    $checked = 0
    foreach ($proc in $procs) {
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $pebSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $signatureEvidence = New-Object 'System.Collections.Generic.List[object]'
        $assessments = @{}
        $signatureIncomplete = $false
        $memoryOnlyCount = 0
        $mainPath = ''
        try { $mainPath = [string]$proc.Path } catch {}
        $modules = $null
        try {
            $modules = $proc.Modules
            if (-not $modules) { throw 'Loaded-module snapshot returned no file paths' }
        } catch {
            $signatureIncomplete = $true
            $alerts += "WARNING: Could not list modules of RobloxPlayerBeta (PID $($proc.Id)): $($_.Exception.Message)"
        }
        if ($modules) {
            foreach ($m in $modules) {
                $file = [string]$m.FileName
                if (-not $file) { continue }
                [void]$pebSet.Add($file)
                if (-not $seen.Add($file)) { continue }
                $lower = $file.ToLower()
                if ($lower.StartsWith("$($env:SystemRoot.ToLower())\")) {
                    $windowsSignature = Get-FileSignatureAssessment -Path $file
                    if ($windowsSignature.IsSelfSigned -or ($windowsSignature.Status -eq 'Valid' -and -not $windowsSignature.IsShippedRoot)) {
                        $alerts += "FAILURE: Module in the Windows folder signed by an untrusted certificate is loaded in Roblox [Signer: $($windowsSignature.Signer)] -> $file"
                    } elseif ($windowsSignature.Status -in @('NotSigned','HashMismatch','NotTrusted')) {
                        $alerts += "WARNING: Module in the Windows folder without a valid signature is loaded in Roblox ($($windowsSignature.Status)) -> $file"
                    }
                    continue
                }
                $checked++

                if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction SilentlyContinue)) {
                    $assessments[$file] = @{Status='NotFound'}
                    $signatureEvidence.Add((Get-AppFileSignatureEvidence -Path $file -Assessment $assessments[$file]))
                    $alerts += "WARNING: Loaded module remains mapped in Roblox but its backing file is unavailable (PID $($proc.Id)) -> $file; signature unavailable, storage source not established"
                    continue
                }
                $sig = $null
                $sigInfo = Get-FileSignatureAssessment -Path $file
                $assessments[$file] = $sigInfo
                $fileEvidence = Get-AppFileSignatureEvidence -Path $file -Assessment $sigInfo
                $signatureEvidence.Add($fileEvidence)
                $status = $sigInfo.Status
                $userLand = Test-UserLandProcessPath -ExecutablePath $file
                $kw = Get-MatchedCheatKeyword -Text $file
                $kwTag = if ($kw) { " [$kw]" } else { '' }

                if ($sigInfo.IsSelfSigned) {
                    $alerts += "FAILURE: Module$kwTag signed with SELF-SIGNED certificate loaded in Roblox [Signer: $($sigInfo.Signer)] -> $file"
                } elseif ($status -ne 'Valid') {
                    $entropy = Get-FileEntropy -FilePath $file
                    $label = switch ($fileEvidence.Category) { 'Unsigned' { 'Unsigned' }; 'Invalid' { 'Invalid/untrusted-signature' }; default { 'Signature-unavailable' } }
                    $level = if ($fileEvidence.Category -eq 'Unavailable') { 'WARNING' } else { 'FAILURE' }
                    $alerts += "${level}: $label module$kwTag loaded in Roblox ($status) [Entropy: $entropy] -> $file"
                } elseif (-not $sigInfo.IsShippedRoot) {
                    $alerts += "FAILURE: Module$kwTag signed by an untrusted/user-installed root loaded in Roblox -> $file"
                } elseif ($userLand -and $kw) {
                    $alerts += "$(Get-CheatKeywordLevel $kw): Module [$kw] from a user folder loaded in Roblox -> $file"
                } elseif ($userLand) {
                    $signer = ''
                    if ($sigInfo.Signer -match 'CN=([^,]+)') { $signer = $matches[1] }
                    $alerts += "WARNING: Signed module from a user folder loaded in Roblox ($signer) -> $file"
                }
            }
        }

        if ($apiReady) {
            try {
                $vadEntries = [RoR.ExternalScan]::ScanProcessVirtualMemory([int]$proc.Id)
                if ($null -eq $vadEntries) {
                    $signatureIncomplete = $true
                    $alerts += "WARNING: Roblox memory-region scan unavailable (PID $($proc.Id))"
                } else {
                    $memoryOnlyCount = @($vadEntries | Where-Object { $_ -like 'PRIVEXEC|*|MANUAL_MAP_PE' }).Count
                    if (@($vadEntries | Where-Object { $_ -like 'SCAN_STATUS|*' }).Count -gt 0) { $signatureIncomplete = $true }
                    foreach ($ve in @($vadEntries)) {
                        if ($ve -notlike 'IMAGE|*') { continue }
                        $vPath = $ve.Substring(6)
                        if (-not $vPath) { continue }
                        if ($vPath -match '^\\Device\\') {
                            $dosPath = Convert-DevicePathToDosPath -RawPath $vPath
                            if ($dosPath) { $vPath = $dosPath }
                        }
                        if (-not $vPath.StartsWith("$env:SystemRoot\", [System.StringComparison]::OrdinalIgnoreCase) -and -not $assessments.ContainsKey($vPath)) {
                            $mappedAssessment = $null
                            try { $mappedAssessment = Get-AuditAuthenticodeSignature -LiteralPath $vPath -ErrorAction Stop } catch {}
                            $assessments[$vPath] = $mappedAssessment
                            $signatureEvidence.Add((Get-AppFileSignatureEvidence -Path $vPath -Assessment $mappedAssessment))
                        }
                        if ($vPath -match '(?i)\.exe$') { continue }
                        if (-not (Test-Path -LiteralPath $vPath -PathType Leaf -ErrorAction SilentlyContinue)) {
                            $alerts += "WARNING: Roblox mapped image backing file unavailable (PID $($proc.Id)) -> $vPath; image is still mapped, signature unavailable, storage source not established"
                            continue
                        }
                        if ($vPath.StartsWith("$env:SystemRoot\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                        if ($pebSet.Count -gt 0 -and -not $pebSet.Contains($vPath) -and ($vPath -match '(?i)\.dll$')) {
                            $sig = $assessments[$vPath]
                            $moduleSigner = if ($sig -is [Collections.IDictionary]) { [string]$sig.Signer } elseif ($sig -and $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
                            if ($sig -and $sig.Status -eq 'Valid' -and (Test-SignedByShippedRoot -Path $vPath)) {
                                if ($moduleSigner -match '(?i)(?:CN|O)="?(Roblox|Microsoft|NVIDIA|Discord|Valve|Razer|Logitech|Advanced Micro Devices|Intel)') { continue }
                                $alerts += "WARNING: Signed DLL is mapped in Roblox but missing from its module list -> $vPath"
                                continue
                            }
                            $alerts += "FAILURE: PEB-unlinked hidden DLL injected into Roblox -> $vPath"
                            continue
                        }
                    }
                    try { $script:RobloxMemoryRecords["$($proc.Id)|$($proc.StartTime.Ticks)"] = @($vadEntries) } catch {}
                    $threadEntries = @()
                    try {
                        $threadEntries = [RoR.ExternalScan]::ScanProcessUnbackedThreads([int]$proc.Id)
                        if ($null -eq $threadEntries) { $threadEntries = @('SCAN_STATUS|UNAVAILABLE|Thread scan returned no result') }
                    } catch {
                        $threadEntries = @('SCAN_STATUS|UNAVAILABLE|Thread-start inspection failed')
                    }
                    $alerts += @(Get-RobloxPrivateMemoryAlerts -ProcessId ([int]$proc.Id) -MemoryRecords @($vadEntries) -ThreadRecords @($threadEntries))
                }
            } catch {
                $signatureIncomplete = $true
                $alerts += "WARNING: Roblox memory-region inspection failed (PID $($proc.Id)); results are incomplete"
            }
        } else {
            $signatureIncomplete = $true
            $alerts += "WARNING: Roblox memory-region inspection unavailable (PID $($proc.Id))"
        }
        $executableEvidence = if ($mainPath -and $assessments.ContainsKey($mainPath)) {
            Get-AppFileSignatureEvidence -Path $mainPath -Assessment $assessments[$mainPath]
        } else { Get-AppFileSignatureEvidence -Path $mainPath }
        $summary = Format-AppModuleSignatureSummary -Observations @($signatureEvidence.ToArray()) -ExecutableEvidence $executableEvidence -Scope 'reviewed non-Windows loaded/mapped DLL files' -Incomplete $signatureIncomplete -MemoryOnlyImages $memoryOnlyCount
        $alerts += "INFO: App file signatures: RobloxPlayerBeta (PID $($proc.Id))`n  $summary"
    }
    if ($alerts.Count -eq 0) { $alerts += "SUCCESS: All $checked non-Windows modules in Roblox are validly signed (0 unlinked/manual-mapped DLLs)" }
    return @($alerts | Select-Object -Unique)
}

function Get-RobloxMemoryIntegrityAlerts {
    $alerts = @()
    $procs = @(Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        $alerts += 'INFO: Roblox is not running - memory check skipped'
        return $alerts
    }
    $apiReady = Initialize-ExternalScanApi
    foreach ($proc in $procs) {
        $before = $alerts.Count
        if (-not $apiReady) {
            $alerts += "WARNING: Roblox memory could not be inspected (PID $($proc.Id)); the memory scanner did not load"
            continue
        }
        try {
            if ($apiReady) {
                if ([RoR.ExternalScan]::IsDebuggerAttached([int]$proc.Id)) {
                    $alerts += "FAILURE: Active debugger attached to RobloxPlayerBeta.exe (PID $($proc.Id)) [NtQuery ProcessDebugPort]"
                }
                $thAlerts = [RoR.ExternalScan]::ScanRobloxThreadsAndHooks([int]$proc.Id)
                $hwBpThreads = @()
                $firstHwAlert = $null
                $injectedThreads = @()

                foreach ($ta in $thAlerts) {
                    $tp = $ta -split '\|'
                    if ($tp[0] -eq 'SCAN_STATUS') {
                        $alerts += "WARNING: Roblox thread inspection incomplete (PID $($proc.Id)): $($tp[2])"
                    } elseif ($tp[0] -eq 'INJECTED_THREAD') {
                        $injectedThreads += ,$tp
                    } elseif ($tp[0] -eq 'HW_BREAKPOINT') {
                        $hwBpThreads += $tp[1]
                        if (-not $firstHwAlert) { $firstHwAlert = $tp }
                    }
                }

                if ($hwBpThreads.Count -gt 0) {
                    $dr0Hex = ($firstHwAlert[2] -replace '^DR0:0x', '')
                    $dr1Hex = ($firstHwAlert[3] -replace '^DR1:0x', '')
                    $dr2Hex = ($firstHwAlert[4] -replace '^DR2:0x', '')
                    $dr3Hex = ($firstHwAlert[5] -replace '^DR3:0x', '')
                    $dr7Hex = ($firstHwAlert[6] -replace '^DR7:0x', '')

                    $dr0Val = 0L; [void][long]::TryParse($dr0Hex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dr0Val)
                    $dr1Val = 0L; [void][long]::TryParse($dr1Hex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dr1Val)
                    $dr2Val = 0L; [void][long]::TryParse($dr2Hex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dr2Val)
                    $dr3Val = 0L; [void][long]::TryParse($dr3Hex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dr3Val)

                    $dr0Target = if ($dr0Val -gt 0) { Resolve-AddressToModule -ProcessId $proc.Id -Address $dr0Val } else { 'None' }
                    $dr1Target = if ($dr1Val -gt 0) { Resolve-AddressToModule -ProcessId $proc.Id -Address $dr1Val } else { 'None' }
                    $dr2Target = if ($dr2Val -gt 0) { Resolve-AddressToModule -ProcessId $proc.Id -Address $dr2Val } else { 'None' }
                    $dr3Target = if ($dr3Val -gt 0) { Resolve-AddressToModule -ProcessId $proc.Id -Address $dr3Val } else { 'None' }

                    $allTargets = @($dr0Target, $dr1Target, $dr2Target, $dr3Target) | Where-Object { $_ -ne 'None' }
                    $isHyperionNative = ($allTargets.Count -gt 0)
                    foreach ($t in $allTargets) {
                        if ($t -notmatch '(?i)^(RobloxPlayerBeta|RobloxCrashHandler)') {
                            $isHyperionNative = $false
                            break
                        }
                    }

                    if ($isHyperionNative) {
                        $alerts += "SUCCESS: Roblox Hyperion anti-tamper hardware registers verified across $($hwBpThreads.Count) threads (clean game integrity)"
                    } else {
                        $entry = "FAILURE: Unauthorized hardware execution breakpoint hook active in RobloxPlayerBeta.exe (PID $($proc.Id))"
                        $entry += "`n  |-> Why this was FLAGGED: Hardware debug registers (DR0-DR3) point outside official Roblox code into unauthorized or unbacked memory."
                        if ($dr0Target -ne 'None') { $entry += "`n  |-> Hook Target 1 (DR0): $dr0Target" }
                        if ($dr1Target -ne 'None') { $entry += "`n  |-> Hook Target 2 (DR1): $dr1Target" }
                        if ($dr2Target -ne 'None') { $entry += "`n  |-> Hook Target 3 (DR2): $dr2Target" }
                        if ($dr3Target -ne 'None') { $entry += "`n  |-> Hook Target 4 (DR3): $dr3Target" }
                        $entry += "`n  |-> CPU Debug Control: DR7 = 0x$dr7Hex"
                        $alerts += $entry
                    }
                }

                if ($injectedThreads.Count -gt 0) {
                    $entry = "WARNING: Threads in Roblox started from memory that belongs to no file (PID $($proc.Id)); origin unknown"
                    $entry += "
  |-> Thread count: $($injectedThreads.Count)"
                    foreach ($it in $injectedThreads[0..([Math]::Min(3, $injectedThreads.Count) - 1)]) {
                        $entry += "
  |-> $($it[1]): StartAddress $($it[2]) in $($it[3]) memory"
                    }
                    $alerts += $entry
                }
            }
            if ($proc.Responding -eq $false) {
                $alerts += "WARNING: Roblox process (PID $($proc.Id)) is not responding"
            } elseif (@($alerts | Select-Object -Skip $before | Where-Object { $_ -notlike 'SUCCESS*' }).Count -eq 0) {
                $alerts += "SUCCESS: Roblox process (PID $($proc.Id)): no debugger, injected threads or foreign breakpoints found"
            }
        } catch {
            $alerts += "WARNING: Roblox memory inspection failed (PID $($proc.Id)): $($_.Exception.Message)"
        }
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: Roblox memory integrity verified' }
    return @($alerts | Select-Object -Unique)
}

function Get-CheatPipeMatch {
    param([string]$Name)
    if ($Name -match '(?i)(?<![a-z])(krampus|solara|wavepipe|fluxus|krnl|wearedevs|xeno|synapsez|synapse[ _-]z|valyse|jjsploit|seliware|sirhurt|matcha|oxygenu|celeryapi)(?![a-z])') { return @{ Keyword = $matches[1]; Level = 'FAILURE' } }
    if ($Name -match '(?i)^(celery|velocity|volcano|potassium|hydrogen|valex|lunar|bunni)(?:[ ._-]*(?:pipe|api|executor|\d+))?$') { return @{ Keyword = $matches[1]; Level = 'WARNING' } }
    return $null
}

function Get-RobloxNamedPipeAlerts {
    $alerts = @()
    try {
        foreach ($pipe in [System.IO.Directory]::GetFiles('\\.\pipe\')) {
            $leaf = ([string]$pipe -split '\\')[-1]
            $hit = Get-CheatPipeMatch -Name $leaf
            if ($hit) { $alerts += "$($hit.Level): Named pipe matches a known executor [$($hit.Keyword)]: \\.\pipe\$leaf" }
        }
    } catch {
        return @("WARNING: Named pipes could not be listed ($($_.Exception.Message))")
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No known executor pipes found' }
    return @($alerts | Select-Object -Unique)
}

$script:AllowedFastFlags = @(
    'DFIntCSGLevelOfDetailSwitchingDistance','DFIntCSGLevelOfDetailSwitchingDistanceL12','DFIntCSGLevelOfDetailSwitchingDistanceL23','DFIntCSGLevelOfDetailSwitchingDistanceL34',
    'FFlagHandleAltEnterFullscreenManually','DFFlagTextureQualityOverrideEnabled','DFIntTextureQualityOverride','FIntDebugForceMSAASamples','DFFlagDisableDPIScale',
    'FFlagDebugGraphicsPreferD3D11','FFlagDebugSkyGray','DFFlagDebugPauseVoxelizer','DFIntDebugFRMQualityLevelOverride','FIntFRMMaxGrassDistance','FIntFRMMinGrassDistance',
    'FFlagDebugGraphicsPreferVulkan','FFlagDebugGraphicsPreferOpenGL','FIntGrassMovementReducedMotionFactor'
)
$script:ExploitFastFlagPattern = '(?i)(PhysicsSender|S2PhysicsSenderRate|MaxMissedWorldSteps|SimPrimal|PrimalSolver|SimBlockLargeLocalTool|HipHeightClamp|NetworkOwner|InterpolationFrame|DataSenderRate|TargetTimeDelay|MaxDataPacketPerSend|MegaReplicator|DebugDisplayUntrackedMemory|RaycastWithLargeBox|HumanoidParallel|SolidFloorPercent|UnlockedPhysics)'

function Get-FastFlagTextAlerts {
    param([string]$Text,[string]$Source)
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    try { $flags = @((ConvertFrom-Json -InputObject $Text -ErrorAction Stop).PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' }) }
    catch { return "WARNING: FastFlag file is not readable JSON -> $Source" }
    $other = @()
    foreach ($flag in $flags) {
        if ($script:AllowedFastFlags -contains $flag.Name) { continue }
        if ($flag.Name -match $script:ExploitFastFlagPattern) { "WARNING: FastFlag used for movement or physics exploits: $($flag.Name) = $($flag.Value) -> $Source" }
        else { $other += $flag.Name }
    }
    if ($other.Count -gt 0) {
        $shown = ($other | Select-Object -First 8) -join ', '
        $more = if ($other.Count -gt 8) { " and $($other.Count - 8) more" } else { '' }
        "INFO: $($other.Count) FastFlag(s) outside Roblox's allowed list (Roblox ignores these): $shown$more -> $Source"
    }
}

function Get-FastFlagsAlerts {
    $alerts = @()
    $candidates = @()
    foreach ($launcher in @('Roblox','Bloxstrap','Fishstrap','Voidstrap','Froststrap','Lunarstrap')) {
        $candidates += Join-Path $env:LOCALAPPDATA "$launcher\Versions\*\ClientSettings\ClientAppSettings.json"
        $candidates += Join-Path $env:LOCALAPPDATA "$launcher\Modifications\ClientSettings\ClientAppSettings.json"
    }
    foreach ($file in @(Resolve-Path $candidates -ErrorAction SilentlyContinue)) {
        try { $alerts += @(Get-FastFlagTextAlerts -Text ([System.IO.File]::ReadAllText($file.Path)) -Source $file.Path) }
        catch { $alerts += "WARNING: FastFlag file could not be read -> $($file.Path)" }
    }
    if (-not ($alerts | Where-Object { $_ -like 'WARNING*' })) { $alerts += 'SUCCESS: No exploit-associated FastFlags detected' }
    return $alerts
}

function Get-AntiBypassNetworkAlerts {
    $alerts = @()
    try {
        $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        if (Test-Path $hostsPath) {
            $lines = Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue
            foreach ($line in $lines) {
                $trimmed = $line.Trim()
                if ($trimmed.StartsWith('#') -or -not $trimmed) { continue }
                if ($trimmed -match '(?i)(roblox|rbxcdn|clientsettings|keyauth)') {
                    $alerts += "FAILURE: Hosts file redirection: $trimmed"
                }
            }
        }
        $proxyKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if (Test-Path $proxyKey) {
            $proxyEnabled = (Get-ItemProperty -Path $proxyKey -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
            if ($proxyEnabled -eq 1) {
                $server = (Get-ItemProperty -Path $proxyKey -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
                $alerts += "WARNING: System proxy enabled: $server"
            }
        }
    } catch {}
    if ($alerts.Count -eq 0) {
        $alerts += 'SUCCESS: Network configuration and hosts file clean'
    }
    return $alerts
}

function Get-ArtifactCrossCheckAlerts {
    $alerts = @()
    try {
        $sysMain = Get-Service -Name SysMain -ErrorAction SilentlyContinue
        if ($sysMain -and $sysMain.Status -ne 'Running') {
            return @('INFO: SysMain service is not running - prefetch artifact cross-check skipped')
        }
    } catch {}

    $logon = Get-LogonTime
    $prefetch = @(Get-PrefetchFileNames)
    if ($prefetch.Count -eq 0) { return @('WARNING: No prefetch files to cross-check against BAM') }

    $pfIndex = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($pf in $prefetch) {
        if ($pf -match '^(.+?)-[0-9A-F]{8}\.pf$') { [void]$pfIndex.Add($matches[1]) }
    }

    $recent = @(Get-BamEntries | Where-Object {
        $_.Time -and $_.Time -ge $logon -and $_.Leaf -match '(?i)\.exe$' -and $_.Raw -notmatch '^(?i)(\\Device\\HarddiskVolume\d+|[a-z]:)\\(Windows\\|Program Files\\WindowsApps\\|Program Files( \(x86\))?\\Microsoft\\Edge)'
    })
    $missing = @()
    foreach ($e in $recent) {
        if (Test-OwnTestProgram -Path $e.Raw) { continue }
        if (-not $pfIndex.Contains($e.Leaf)) { $missing += $e }
    }

    if ($recent.Count -gt 0 -and $missing.Count -eq $recent.Count -and $recent.Count -ge 3) {
        $alerts += "FAILURE: None of the $($recent.Count) programs run since logon have a prefetch file (prefetch cleaned or disabled)"
    }
    foreach ($e in ($missing | Sort-Object Time -Descending | Select-Object -First 10)) {
        $alerts += "WARNING: Ran since logon but has no prefetch file -> $($e.Raw) ($(Get-Date $e.Time -Format 'HH:mm:ss'))"
    }
    if ($missing.Count -gt 10) { $alerts += "INFO: ... and $($missing.Count - 10) more without prefetch" }

    if ($alerts.Count -eq 0) { $alerts += "SUCCESS: BAM and prefetch agree for $($recent.Count) programs run since logon" }
    return $alerts
}

function Get-DefenderHistoryAlerts {
    if (-not $script:DefenderAvailable) { return @('WARNING: Defender cmdlets unavailable') }
    $alerts = @()
    try {
        $dets = @(Defender\Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending)
        if ($dets.Count -eq 0) { return @('SUCCESS: No Defender detection history') }
        $names = @{}
        try { Defender\Get-MpThreat -ErrorAction Stop | ForEach-Object { $names[[string]$_.ThreatID] = [string]$_.ThreatName } } catch {}
        $shown = 0
        foreach ($d in $dets) {
            if ($shown -ge 10) { $alerts += "INFO: ... and $($dets.Count - 10) more detections"; break }
            $name = $names[[string]$d.ThreatID]
            if (-not $name) { $name = "ThreatID $($d.ThreatID)" }
            $res = ([string]($d.Resources -join ', ')) -replace '^(file|containerfile|process):_', ''
            $when = Get-Date $d.InitialDetectionTime -Format 'yyyy-MM-dd HH:mm'
            $kw = Get-MatchedCheatKeyword -Text $res
            if ($kw) { $alerts += "WARNING: Defender detected [$kw] $name at $when -> $res" }
            else { $alerts += "INFO: Defender detected $name at $when -> $res" }
            $shown++
        }
        $alerts = @("INFO: $($dets.Count) Defender detections on record") + $alerts
    } catch {
        $alerts += 'WARNING: Could not read Defender detection history'
    }
    return $alerts
}

$script:DnsAllowlistPattern = '(?i)(^|\.)(microsoft\.com|clarity\.ms|msftconnecttest\.com|photonengine\.com|matrix\.org|roblox\.com|rbxcdn\.com|rbx\.com|discord\.com|discordapp\.com|discord\.gg|gstatic\.com|googleapis\.com|cloudflare\.com|akamaized\.net|edgesuite\.net|windowsupdate\.com|live\.com|office\.com|nvidia\.com|amd\.com|intel\.com|steamstatic\.com|steampowered\.com|epicgames\.com|unity3d\.com|spotify\.com|github\.com|githubusercontent\.com)$'

function Get-DnsCacheAlerts {
    $alerts = @()
    try {
        $entries = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry -Unique)
    } catch {
        return @('WARNING: Could not read DNS cache')
    }
    foreach ($hostName in $entries) {
        if (-not $hostName -or $hostName -match $script:DnsAllowlistPattern) { continue }
        $kw = Get-MatchedCheatKeyword -Text $hostName
        if ($kw) { $alerts += "WARNING: DNS cache entry [$kw] -> $hostName" }
    }
    if ($alerts.Count -eq 0) { $alerts += "SUCCESS: No cheat keywords in DNS cache ($($entries.Count) entries)" }
    return @($alerts | Select-Object -Unique)
}

function Convert-RegistryFileTime {
    param($Raw)
    try {
        if ($Raw -is [byte[]] -and $Raw.Length -ge 8) { return [DateTime]::FromFileTime([BitConverter]::ToInt64($Raw, 0)) }
        if ($Raw -is [int64]) { return [DateTime]::FromFileTime($Raw) }
    } catch {}
    return $null
}

function Format-UsbRemovalObservation {
    param($Record, [datetime]$Logon)
    $stamp = ([datetime]$Record.Time).ToString('yyyy-MM-dd HH:mm:ss zzz', [Globalization.CultureInfo]::InvariantCulture)
    $kind = if ($Record.IsStorage) { 'USB storage device' } else { 'USB device' }
    $session = if ($Record.Time -ge $Logon) { 'since logon' } else { 'before current logon' }
    return "INFO: $kind last recorded removal: $stamp (PC local time; $session) -> $($Record.Name) [Device instance: $($Record.Id); source: Windows device LastRemovalDate]. Historical observation only; not proof of physical unplugging or cheating."
}

function Get-UsbHistoryAlerts {
    $alerts = @()
    $logon = Get-LogonTime
    $removed = @()
    $propKey = 'Properties\{83da6326-97a6-4088-9453-a1923f573b29}'
    foreach ($enumRoot in @('SYSTEM\CurrentControlSet\Enum\USBSTOR', 'SYSTEM\CurrentControlSet\Enum\USB')) {
        try {
            $root = Open-LocalMachineRegistryKey -SubKeyPath $enumRoot
            if (-not $root) { continue }
            $isStorage = ($enumRoot -like '*\USBSTOR')
            foreach ($dev in $root.GetSubKeyNames()) {
                if ($enumRoot -like '*\USB' -and $dev -match '(?i)ROOT_HUB|VID_8087|VID_045E&PID_0[0-9A-F]{3}$') { continue }
                $devKey = $root.OpenSubKey($dev)
                if (-not $devKey) { continue }
                foreach ($inst in $devKey.GetSubKeyNames()) {
                    $instKey = $devKey.OpenSubKey($inst)
                    if (-not $instKey) { continue }
                    try {
                        $removalKey = $instKey.OpenSubKey("$propKey\0067")
                        if ($removalKey) {
                            $removedAt = Convert-RegistryFileTime -Raw ($removalKey.GetValue(''))
                            $removalKey.Close()
                            if ($removedAt -and $removedAt.Year -gt 1601 -and $removedAt -le (Get-Date)) {
                                $name = [string]$instKey.GetValue('FriendlyName')
                                if (-not $name) { $name = ([string]$instKey.GetValue('DeviceDesc')) -replace '^@.*;', '' }
                                if (-not $name) { $name = $dev }
                                $removed += [pscustomobject]@{ Name = $name; Time = $removedAt; Id = "$dev\$inst"; IsStorage = $isStorage }
                            }
                        }
                    } catch {}
                    $instKey.Close()
                }
                $devKey.Close()
            }
            $root.Close()
        } catch {}
    }

    foreach ($r in ($removed | Sort-Object Time -Descending | Select-Object -First 15)) {
        $alerts += Format-UsbRemovalObservation -Record $r -Logon $logon
    }
    if ($removed.Count -gt 15) { $alerts += "INFO: Showing the 15 most recent device removal records; $($removed.Count - 15) additional records omitted." }
    if ($removed.Count -eq 0) {
        $alerts += 'INFO: USB device removal history unavailable; no conclusion about unplugging or cheating can be drawn.'
    }
    return @($alerts | Select-Object -Unique)
}

function Get-CpuGpuAlerts {
    $alerts = @()
    try {
        $cpu = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Name
        if ($cpu) { $alerts += "SUCCESS: CPU -> $cpu" }
        $gpus = @(Get-CimInstance Win32_VideoController -ErrorAction Stop | Select-Object -ExpandProperty Name)
        foreach ($gpu in $gpus) { $alerts += "SUCCESS: GPU -> $gpu" }
        if (-not $cpu -or $gpus.Count -eq 0) { $alerts += 'WARNING: CPU or GPU could not be identified' }
    } catch {
        $alerts += 'WARNING: Unable to query CPU/GPU information.'
    }
    return $alerts
}

function Get-DefenderStep1Alerts {
    $alerts = @()
    try {
        if (-not $script:DefenderAvailable) {
            $alerts += 'WARNING: Windows Defender status check unavailable because the Defender module/cmdlets could not be loaded.'
        } else {
            $def = Defender\Get-MpComputerStatus -ErrorAction Stop
            if ($def.RealTimeProtectionEnabled) { $alerts += 'SUCCESS: Real-time protection enabled' }
            else { $alerts += 'FAILURE: Real-time protection disabled' }
            if (-not $def.IsTamperProtected) { $alerts += 'WARNING: Tamper protection disabled' }
            if ($def.AntivirusSignatureAge -gt 7) { $alerts += "WARNING: Defender signatures are $($def.AntivirusSignatureAge) days old" }
        }
    } catch {
        $alerts += "WARNING: Unable to query Defender: $($_.Exception.Message)"
    }
    foreach ($disableKey in @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    )) {
        try {
            $disabled = Get-ItemPropertyValue -Path $disableKey -Name 'DisableAntiSpyware' -ErrorAction Stop
            if ($disabled -eq 1) { $alerts += 'FAILURE: DisableAntiSpyware active' }
        } catch {}
    }
    return $alerts
}

function Get-ExclusionAlerts {
    $alerts=@()
    try {
        $snapshot=Get-DefenderExclusionSnapshot
        foreach ($entry in @($snapshot.Details)) {
            $alerts += "FAILURE: Defender $($entry.Type) exclusion -> $($entry.Value) [sources: $($entry.Sources -join '; ')]"
        }
        if ($snapshot.Incomplete) {
            $alerts += 'WARNING: Defender exclusion inspection incomplete; no claim that all exclusions were enumerated'
            foreach ($note in $snapshot.Notes) { $alerts += "WARNING: $note" }
        } elseif (@($snapshot.Entries).Count -eq 0) { $alerts += 'SUCCESS: No explicit Defender path, process, extension, or IP exclusions observed in readable effective preferences and standard/policy registry views' }
    } catch { $alerts += 'WARNING: Defender exclusions check failed; results are incomplete' }
    return $alerts
}

function Get-DefenderAllowHistoryAlerts {
    $log = 'Microsoft-Windows-Windows Defender/Operational'
    $actionQuery = "*[System[(EventID=1117 or EventID=1007)] and EventData[Data[@Name='Action ID']='6' or Data[@Name='Action Name']='Allow']]"
    $changeQuery = "*[System[EventID=5007]]"
    $reported = @{}
    foreach ($query in @($actionQuery, $changeQuery)) {
        try {
            $events = @(Get-WinEvent -LogName $log -FilterXPath $query -MaxEvents 1000 -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                'WARNING: Defender Allow action or settings history could not be read'
            }
            continue
        }
        foreach ($event in $events) {
            try {
                $fields = @{}
                foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) {
                    $fields[[string]$field.Name] = [string]$field.'#text'
                }
                $name = $fields['Threat Name']
                $id = $fields['Threat ID']
                $evidence = 'recorded an Allow action'
                if ($event.Id -eq 5007) {
                    $change = [regex]::Match($fields['New Value'], '(?i)^\s*(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(?:Policies\\)?Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\(?<id>[1-9]\d*)\s*=\s*(?:0x0*6|6|Allow)\s*$')
                    if (!$change.Success) { continue }
                    $id = $change.Groups['id'].Value
                    $evidence = 'recorded a threat setting change to Allow'
                }
                $threat = if ($name -and $id) { "$name (ThreatID $id)" }
                    elseif ($id) { "ThreatID $id" }
                    elseif ($name) { $name }
                    else { "event record $($event.RecordId)" }
                $key = if ($id) { $id } else { $threat }
                if ($reported.ContainsKey($key)) { continue }
                $reported[$key] = $true
                "WARNING: Defender $evidence for $threat at $($event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')). Historical evidence; current status unverified."
            } catch {
                'WARNING: A Defender Allow history event could not be decoded'
            }
        }
    }
}

function Get-AllowedThreatAlerts {
    $alerts=@()
    try {
        $snapshot=Get-DefenderAllowedThreatSnapshot
        foreach ($entry in @($snapshot.Entries)) { $alerts += "FAILURE: Defender Allow setting or allowed detection -> $entry" }
        foreach ($entry in @($snapshot.HistoryEntries)) { if ($entry) { $alerts += "WARNING: $entry. Current status unverified." } }
        if ($snapshot.Incomplete) {
            $alerts += 'WARNING: Defender allowed-threat inspection incomplete; no clean result can be established'
            foreach ($note in $snapshot.Notes) { $alerts += "WARNING: $note" }
        } elseif (@($snapshot.Entries).Count -eq 0 -and @($snapshot.HistoryEntries).Count -eq 0) {
            if (Test-Admin) { $alerts += 'SUCCESS: No Allow records found in the Defender sources this check can read' }
            else { $alerts += 'WARNING: No Allow records found in readable Defender sources. Rerun as administrator to check protected settings.' }
        }
    } catch { $alerts += 'WARNING: Defender allowed-threat check failed; results are incomplete' }
    $history = @(Get-DefenderAllowHistoryAlerts)
    if ($history.Count) { $alerts = @($alerts | Where-Object { $_ -notlike 'SUCCESS:*' }) + $history }
    return @($alerts | ForEach-Object { $_ -replace '^(SUCCESS|WARNING|FAILURE):\s*', '$1: Allowed Threats | ' })
}

function Get-KeyAuthDnsField {
    param($Record,[string[]]$Names)
    foreach ($name in $Names) {
        if ($Record -is [System.Collections.IDictionary]) {
            if ($Record.Contains($name) -and $null -ne $Record[$name]) { return $Record[$name] }
        } elseif ($Record -and $Record.PSObject.Properties[$name]) {
            return $Record.PSObject.Properties[$name].Value
        }
    }
    return $null
}

function Test-KeyAuthDomainName {
    param([string]$Name)
    $hostName = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    return ($hostName -match '(^|\.)keyauth\.(win|cc|com|uk)$')
}

function Get-KeyAuthDnsEvidence {
    param([object[]]$Entries=@(),[object[]]$Connections=@(),[object[]]$Processes=@())
    $messages=@(); $domains=@{}; $records=@(); $index=@{}; $addressDomains=@{}; $incomplete=$false; $notes=@()
    foreach ($entry in $Entries) {
        $name=[string](Get-KeyAuthDnsField -Record $entry -Names @('Entry','Name','RecordName'))
        $data=[string](Get-KeyAuthDnsField -Record $entry -Names @('Data','RecordData'))
        $name=$name.Trim().TrimEnd('.').ToLowerInvariant(); $data=$data.Trim().TrimEnd('.').ToLowerInvariant()
        if (-not $name -or $name -notmatch '^[a-z0-9_\-.]+$') { continue }
        $ttl=Get-KeyAuthDnsField -Record $entry -Names @('TimeToLive','TTL')
        $typeText=[string](Get-KeyAuthDnsField -Record $entry -Names @('Type','RecordType'))
        $type=switch ($typeText.ToUpperInvariant()) { '1' {1}; 'A' {1}; '28' {28}; 'AAAA' {28}; '5' {5}; 'CNAME' {5}; default {0} }
        $record=@{Name=$name;Data=$data;Ttl=$ttl;Type=$type}
        $records+=,$record
        if (-not $index.ContainsKey($name)) { $index[$name]=@() }
        $index[$name]+=,$record
        if ((Test-KeyAuthDomainName $name) -or ($type -eq 5 -and (Test-KeyAuthDomainName $data))) { $domains[$name]=$true }
    }
    foreach ($origin in @($domains.Keys)) {
        $queue=New-Object 'System.Collections.Generic.Queue[string]'; $queue.Enqueue($origin)
        $visited=@{}; $steps=0
        while ($queue.Count -gt 0 -and $steps -lt 64) {
            $name=$queue.Dequeue(); if ($visited.ContainsKey($name)) { continue }; $visited[$name]=$true; $steps++
            foreach ($record in @($index[$name])) {
                if (-not $record) { continue }
                if ($name -eq $origin) {
                    $suffix=if ($null -ne $record.Ttl) { "; remaining TTL $($record.Ttl)" } else { '' }
                    $messages+="WARNING: KeyAuth-related DNS cache record: $origin -> $($record.Data)$suffix; cached lookup only, originating app and website visit are not established"
                }
                [System.Net.IPAddress]$ip=$null
                if ($record.Type -in @(1,28) -and [System.Net.IPAddress]::TryParse($record.Data,[ref]$ip)) {
                    if (($record.Type -eq 1 -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) -or ($record.Type -eq 28 -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6)) { continue }
                    if ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any)) { continue }
                    $address=$ip.ToString()
                    if (-not $addressDomains.ContainsKey($address)) { $addressDomains[$address]=@{} }
                    $addressDomains[$address][$origin]=$true
                } elseif ($record.Type -eq 5 -and $record.Data -match '^[a-z0-9_\-.]+\.[a-z0-9_-]+$' -and $index.ContainsKey($record.Data)) {
                    $queue.Enqueue($record.Data)
                }
            }
        }
        if ($queue.Count -gt 0) { $incomplete=$true; $notes+='DNS alias chain bound reached'; $messages+='WARNING: KeyAuth DNS alias chain inspection reached its bound; results are incomplete' }
    }
    $processMap=@{}
    foreach ($process in $Processes) {
        [int]$id=0
        if ([int]::TryParse([string](Get-KeyAuthDnsField $process @('ProcessId','Id')),[ref]$id)) { $processMap[$id]=$process }
    }
    foreach ($connection in $Connections) {
        [System.Net.IPAddress]$remote=$null
        $remoteText=[string](Get-KeyAuthDnsField $connection @('RemoteAddress'))
        if (-not [System.Net.IPAddress]::TryParse($remoteText,[ref]$remote) -or -not $addressDomains.ContainsKey($remote.ToString())) { continue }
        [int]$owner=0
        if (-not [int]::TryParse([string](Get-KeyAuthDnsField $connection @('OwningProcess')),[ref]$owner) -or $owner -le 0 -or $owner -eq $PID) { continue }
        $process=$processMap[$owner]
        $name=[string](Get-KeyAuthDnsField $process @('Name','ProcessName'))
        $path=[string](Get-KeyAuthDnsField $process @('ExecutablePath','Path'))
        if (-not $name) { $name='process identity unavailable' }; if (-not $path) { $path='path unavailable' }
        $port=Get-KeyAuthDnsField $connection @('RemotePort')
        $messages+="WARNING: Possible KeyAuth app connection correlation: $name (PID $owner) -> $path; remote $($remote.ToString()):$port, cached domains $(@($addressDomains[$remote.ToString()].Keys) -join ', '); shared IP hosting means this does not prove a KeyAuth request or website visit"
    }
    return @{Messages=@($messages | Select-Object -Unique);Addresses=@($addressDomains.Keys);Domains=@($domains.Keys);Incomplete=$incomplete;Notes=$notes}
}

function Get-KeyAuthNetworkSnapshot {
    param([switch]$Quick)
    try { $entries=@(Get-DnsClientCache -ErrorAction Stop) } catch {
        return @{Messages=@('WARNING: KeyAuth DNS cache inspection unavailable; results are incomplete');Addresses=@();Domains=@();Incomplete=$true;Notes=@('DNS cache inaccessible')}
    }
    $snapshot=Get-KeyAuthDnsEvidence -Entries $entries
    if ($snapshot.Addresses.Count -eq 0) { return $snapshot }
    $connections=@(); $processes=@(); $notes=@()
    try { $connections=@(Get-NetTCPConnection -State Established,SynSent,CloseWait -ErrorAction Stop) } catch { $notes+='Current TCP connections unavailable' }
    if ($connections.Count -gt 0) {
        if ($Quick) {
            $owners = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($connection in $connections) {
                [Net.IPAddress]$address = $null
                [int]$owner = 0
                if (-not [Net.IPAddress]::TryParse([string](Get-KeyAuthDnsField $connection @('RemoteAddress')),[ref]$address) -or $snapshot.Addresses -notcontains $address.ToString()) { continue }
                if (-not [int]::TryParse([string](Get-KeyAuthDnsField $connection @('OwningProcess')),[ref]$owner) -or $owner -le 0 -or $owner -eq $PID -or -not $owners.Add($owner)) { continue }
                $identity = Get-LiveExternalProcessEvidence -TargetPid $owner
                $processes += @{ProcessId=$owner;Name=$identity.Name;ExecutablePath=$identity.Path}
            }
        } else {
            try { $processes=@(Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath -OperationTimeoutSec 10 -ErrorAction Stop) } catch { $notes+='Process attribution unavailable' }
        }
    }
    $snapshot=Get-KeyAuthDnsEvidence -Entries $entries -Connections $connections -Processes $processes
    if ($notes.Count -gt 0) {
        $snapshot.Incomplete=$true; $snapshot.Notes+=@($notes)
        $snapshot.Messages+=@($notes | ForEach-Object { "WARNING: KeyAuth connection correlation incomplete: $_; cached DNS observations retained" })
    }
    return $snapshot
}

function Get-KeyAuthAlerts {
    param([switch]$Quick)

    $alerts = @()
    try {
        try {
            $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            if (Test-Path -LiteralPath $hostsPath) {
                $lines = Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue
                foreach ($line in $lines) {
                    $trimmed = $line.Trim()
                    if ($trimmed.StartsWith('#') -or -not $trimmed) { continue }
                    if ($trimmed -match '(?i)\b(keyauth|api\.keyauth)\b') {
                        $alerts += "FAILURE: KeyAuth signal is BLOCKED/REDIRECTED in hosts file -> $trimmed"
                    }
                }
            }
        } catch {}

        try {
            $fwRules = Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue
            foreach ($r in $fwRules) {
                if ($r.DisplayName -match '(?i)\bkeyauth\b' -or $r.Name -match '(?i)\bkeyauth\b' -or $r.Description -match '(?i)\bkeyauth\b') {
                    $alerts += "FAILURE: Windows Firewall rule is BLOCKING KeyAuth signal -> $($r.DisplayName)"
                }
            }
        } catch {}

        $networkSnapshot=Get-KeyAuthNetworkSnapshot
        $alerts+=@($networkSnapshot.Messages)

        try {
            $keySignatures = @(
                'api.keyauth.win', 'keyauth.win/api', 'keyauth.cc/api', 'api.keyauth.cc',
                'keyauth.uk/api', 'keyauth.online/api',
                'KeyAuth::api', 'KeyAuthApp.', 'KeyAuth.dll', 'init_keyauth',
                'keyauth_secret', 'keyauth_ownerid', 'KeyAuthApp'
            )

            $procList = @(Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath -ErrorAction SilentlyContinue)
            $uniqueExes = @{}
            foreach ($proc in $procList) {
                $ep = [string]$proc.ExecutablePath
                if (-not $ep) { continue }
                $epLower = $ep.ToLower()
                if ($epLower.StartsWith("$($env:SystemRoot.ToLower())\") -or
                    $epLower.StartsWith("$($env:ProgramFiles.ToLower())\") -or
                    (${env:ProgramFiles(x86)} -and $epLower.StartsWith("${env:ProgramFiles(x86)}\".ToLower()))) {
                    continue
                }
                if (-not $uniqueExes.ContainsKey($ep)) {
                    $uniqueExes[$ep] = [System.Collections.Generic.List[PSCustomObject]]::new()
                }
                $uniqueExes[$ep].Add($proc)
            }

            foreach ($exePath in $uniqueExes.Keys) {
                if (-not (Test-Path -LiteralPath $exePath -ErrorAction SilentlyContinue)) { continue }
                try {
                    $fi = Get-Item -LiteralPath $exePath -ErrorAction SilentlyContinue
                    if (-not $fi -or $fi.Length -eq 0) { continue }

                    $scanSize = [Math]::Min($fi.Length, 2097152)
                    $fs = [System.IO.FileStream]::new($exePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    $buf = New-Object byte[] $scanSize
                    $readBytes = $fs.Read($buf, 0, $scanSize)
                    $fs.Close()

                    $asciiStr = [System.Text.Encoding]::ASCII.GetString($buf, 0, $readBytes)
                    $unicodeStr = [System.Text.Encoding]::Unicode.GetString($buf, 0, $readBytes)

                    foreach ($sig in $keySignatures) {
                        if ($asciiStr.IndexOf($sig, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                            $unicodeStr.IndexOf($sig, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                            $instances = $uniqueExes[$exePath]
                            $procNames = ($instances | ForEach-Object { "$($_.Name) (PID $($_.ProcessId))" }) -join ', '
                            $alerts += "FAILURE: Executable contains KeyAuth integration -> $procNames (Path: $exePath) [Signature: $sig]"
                            break
                        }
                    }
                } catch {}
            }
        } catch {}

        try {
            $fsRoots = @(
                (Join-Path $env:ProgramData 'KeyAuth'),
                (Join-Path $env:LOCALAPPDATA 'KeyAuth'),
                (Join-Path $env:APPDATA 'KeyAuth')
            )
            foreach ($fRoot in $fsRoots) {
                if (Test-Path -LiteralPath $fRoot) {
                    $alerts += "FAILURE: KeyAuth directory found -> $fRoot"
                    Get-ChildItem -LiteralPath $fRoot -Recurse -File -Depth 2 -ErrorAction SilentlyContinue | ForEach-Object {
                        $alerts += "FAILURE: KeyAuth file -> $($_.FullName)"
                    }
                }
            }

            $regPaths = @(
                'HKCU:\Software\KeyAuth',
                'HKLM:\SOFTWARE\KeyAuth',
                'HKLM:\SOFTWARE\WOW6432Node\KeyAuth'
            )
            foreach ($rp in $regPaths) {
                if (Test-Path -LiteralPath $rp) {
                    $alerts += "FAILURE: KeyAuth registry key found -> $rp"
                }
            }
        } catch {}

        if (-not $Quick) {
            try {
                $browserPatterns = @(
                    @{ Browser = 'Google Chrome'; Pattern = "$env:LOCALAPPDATA\Google\Chrome\User Data\*\History" },
                    @{ Browser = 'Chrome SxS';    Pattern = "$env:LOCALAPPDATA\Google\Chrome SxS\User Data\*\History" },
                    @{ Browser = 'Microsoft Edge';Pattern = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\*\History" },
                    @{ Browser = 'Brave';         Pattern = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\*\History" },
                    @{ Browser = 'Opera';         Pattern = "$env:APPDATA\Opera Software\Opera Stable\History" },
                    @{ Browser = 'Opera GX';      Pattern = "$env:APPDATA\Opera Software\Opera GX Stable\History" },
                    @{ Browser = 'Vivaldi';       Pattern = "$env:LOCALAPPDATA\Vivaldi\User Data\*\History" },
                    @{ Browser = 'Firefox';       Pattern = "$env:APPDATA\Mozilla\Firefox\Profiles\*\places.sqlite" },
                    @{ Browser = 'Waterfox';      Pattern = "$env:APPDATA\Waterfox\Profiles\*\places.sqlite" },
                    @{ Browser = 'Floorp';        Pattern = "$env:APPDATA\Floorp\Profiles\*\places.sqlite" }
                )

                $urlRegex = [regex]'(?i)https?://(?<host>(?:[a-z0-9-]+\.)*keyauth\.(?:win|cc|uk|com|online|us|org|seller|io))(?=[:/?#\s\x00-\x1f])'
                $seenHosts = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

                foreach ($bp in $browserPatterns) {
                    foreach ($pattern in @($bp.Pattern, ($bp.Pattern + '-wal'))) {
                        foreach ($hf in @(Get-ChildItem -Path $pattern -File -ErrorAction SilentlyContinue)) {
                            $stream = $null
                            $reader = $null
                            try {
                                $stream = [IO.File]::Open($hf.FullName, 'Open', 'Read', [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
                                $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII)
                                $buffer = [char[]]::new(65536)
                                $overlap = ''
                                while (($count = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
                                    $chunk = $overlap + [string]::new($buffer, 0, $count)
                                    foreach ($hit in $urlRegex.Matches($chunk)) {
                                        $domain = $hit.Groups['host'].Value
                                        if ($seenHosts.Add("$($bp.Browser)|$domain")) {
                                            $alerts += "WARNING: KeyAuth browser history artifact: $domain ($($bp.Browser)); visit unverified"
                                        }
                                    }
                                    $overlap = $chunk.Substring([Math]::Max(0, $chunk.Length - 270))
                                }
                            } catch {
                                $alerts += "WARNING: KeyAuth browser history inspection incomplete for $($bp.Browser)"
                            } finally {
                                if ($reader) { $reader.Dispose() }
                                elseif ($stream) { $stream.Dispose() }
                            }
                        }
                    }
                }
            } catch { $alerts += 'WARNING: KeyAuth browser history inspection incomplete' }
        }

        if ($alerts.Count -eq 0) {
            $alerts += 'SUCCESS: No KeyAuth indicators observed in inspected evidence'
        }
    } catch {
        $alerts += 'WARNING: KeyAuth check failed'
    }
    return @($alerts | Select-Object -Unique)
}

function Get-RegistryMarkerAlerts {
    $alerts = @()
    try {
        if (Test-Path -LiteralPath 'HKCU:\Antenna') { $alerts += 'FAILURE: Cheat registry marker found (HKCU:\Antenna)' }
    } catch {}
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: Registry clean' }
    return $alerts
}

function Get-ProcessScanAlerts {
    $hits = @(Get-SuspiciousProcessHits)
    if ($hits.Count -eq 0) { return @('SUCCESS: Processes clean') }
    return $hits
}

function Get-PowerShellCommandOriginEvidence {
    param([object[]]$Commands)
    $expected = @{
        'Get-Command'='Microsoft.PowerShell.Core';'Get-Module'='Microsoft.PowerShell.Core';'Import-Module'='Microsoft.PowerShell.Core'
        'Get-Process'='Microsoft.PowerShell.Management';'Start-Process'='Microsoft.PowerShell.Management'
        'Get-ChildItem'='Microsoft.PowerShell.Management';'Get-Item'='Microsoft.PowerShell.Management';'Test-Path'='Microsoft.PowerShell.Management'
        'Get-ItemProperty'='Microsoft.PowerShell.Management';'Get-ItemPropertyValue'='Microsoft.PowerShell.Management';'Get-Service'='Microsoft.PowerShell.Management'
        'Get-Content'='Microsoft.PowerShell.Management';'Get-CimInstance'='CimCmdlets';'Get-WmiObject'='Microsoft.PowerShell.Management'
        'Get-AuthenticodeSignature'='Microsoft.PowerShell.Security';'Add-Type'='Microsoft.PowerShell.Utility'
        'Invoke-WebRequest'='Microsoft.PowerShell.Utility';'Invoke-RestMethod'='Microsoft.PowerShell.Utility';'Invoke-Expression'='Microsoft.PowerShell.Utility'
        'Get-WinEvent'='Microsoft.PowerShell.Diagnostics';'Get-PSBreakpoint'='Microsoft.PowerShell.Utility';'Get-TypeData'='Microsoft.PowerShell.Utility'
    }
    $alerts=@();$seen=@{}
    foreach($command in $Commands){
        if(-not $command -or -not $expected.ContainsKey([string]$command.Name)){continue}
        $assemblyIdentity=''
        try{$assemblyIdentity=[string]$command.ImplementingType.Assembly.Location}catch{}
        $key="$($command.Name)|$($command.CommandType)|$($command.ModuleName)|$assemblyIdentity"
        if($seen.ContainsKey($key)){continue};$seen[$key]=$true
        if([string]$command.CommandType -ne 'Cmdlet'){
            $path='session-defined';try{if($command.Module -and $command.Module.Path){$path=[string]$command.Module.Path}elseif($command.ScriptBlock -and $command.ScriptBlock.File){$path=[string]$command.ScriptBlock.File}}catch{}
            $alerts+="FAILURE: Critical PowerShell command is overridden: $($command.Name) [$($command.CommandType)] source $path"
            continue
        }
        if([string]$command.ModuleName -ne $expected[$command.Name]){
            $alerts+="FAILURE: Critical PowerShell command has an unexpected module origin: $($command.Name) -> $($command.ModuleName); expected $($expected[$command.Name])"
        }
        $assembly=''
        try{$assembly=[string]$command.ImplementingType.Assembly.Location}catch{}
        if(-not $assembly){$alerts+="WARNING: Critical PowerShell command implementing assembly unavailable: $($command.Name)";continue}
        $underKnownRoot=$false
        foreach($root in @($PSHOME,$env:SystemRoot)){
            if($root -and $assembly.StartsWith(($root.TrimEnd('\')+'\'),[StringComparison]::OrdinalIgnoreCase)){$underKnownRoot=$true;break}
        }
        if(-not $underKnownRoot){$alerts+="WARNING: Critical PowerShell command implementing assembly is outside PowerShell/Windows roots: $($command.Name) -> $assembly"}
    }
    return @($alerts|Select-Object -Unique)
}

function Get-PowerShellHostIntegrityAlerts {
    param([switch]$Quick)
    $alerts = @()

    $captured = Get-Variable -Name PreCleanupCommandOverrides -Scope Script -ErrorAction SilentlyContinue
    if ($captured) {
        foreach ($override in @($captured.Value)) {
            $alerts += "FAILURE: Critical command override observed at startup: $($override.Name) [$($override.CommandType)] source $($override.SourcePath)"
        }
    }
    try {
        $critical = @('Get-Command','Get-Module','Import-Module','Get-Process','Start-Process','Get-ChildItem','Get-Item','Test-Path','Get-ItemProperty','Get-ItemPropertyValue','Get-Service','Get-Content','Get-CimInstance','Get-WmiObject','Get-AuthenticodeSignature','Add-Type','Invoke-WebRequest','Invoke-RestMethod','Invoke-Expression','Get-WinEvent','Get-PSBreakpoint','Get-TypeData')
        $commands = @(Microsoft.PowerShell.Core\Get-Command -Name $critical -All -ListImported -ErrorAction SilentlyContinue)
        $alerts += @(Get-PowerShellCommandOriginEvidence -Commands $commands)
        $requiredOrigins=@('Get-Command','Get-Module','Import-Module','Get-Process','Get-Item','Get-ChildItem','Test-Path','Get-Content','Add-Type','Invoke-RestMethod','Get-AuthenticodeSignature')
        $presentOrigins=@{}
        foreach($command in $commands){if($command -and [string]$command.CommandType -eq 'Cmdlet'){$presentOrigins[[string]$command.Name]=$true}}
        $missingOrigins=@($requiredOrigins|Where-Object{-not $presentOrigins.ContainsKey($_)})
        if($missingOrigins.Count){$alerts += "WARNING: Critical PowerShell command-origin coverage incomplete; imported cmdlet metadata unavailable for: $($missingOrigins -join ', ')"}
        if (-not $Quick) {
        $assemblies = @{}
        foreach ($command in $commands) {
            if ([string]$command.CommandType -ne 'Cmdlet') { continue }
            try { $assembly = [string]$command.ImplementingType.Assembly.Location } catch { continue }
            if (-not $assembly -or $assemblies.ContainsKey($assembly)) { continue }; $assemblies[$assembly]=$true
            try {
                $signature = Get-AuditAuthenticodeSignature -LiteralPath $assembly -ErrorAction Stop
                if ([string]$signature.Status -ne 'Valid') { $alerts += "WARNING: Critical cmdlet implementing assembly signature requires review [$($signature.Status)] -> $assembly" }
            } catch { $alerts += "WARNING: Critical cmdlet implementing assembly signature unavailable -> $assembly" }
        }
        }
    } catch { $alerts += 'WARNING: Critical PowerShell command-origin inspection incomplete' }
    $ic = $ExecutionContext.InvokeCommand
    foreach ($hookName in 'PreCommandLookupAction', 'PostCommandLookupAction', 'CommandNotFoundAction') {
        $action = $ic.$hookName
        if ($null -ne $action) {
            $hookOrigin = ''
            try {
                if ($action.Target -and $action.Target.Constants) {
                    foreach ($c in $action.Target.Constants) {
                        if ($c -is [System.Management.Automation.ScriptBlock]) {
                            if ($c.File) { $hookOrigin = " [File: $($c.File)]" }
                            elseif ($c.Ast -and $c.Ast.Extent -and $c.Ast.Extent.File) { $hookOrigin = " [File: $($c.Ast.Extent.File)]" }
                            else { $hookOrigin = " [ScriptBlock delegate; body not logged]" }
                            break
                        }
                    }
                }
                if (-not $hookOrigin -and $action.Method -and $action.Method.DeclaringType) {
                    $hookOrigin = " [Assembly: $($action.Method.DeclaringType.Assembly.Location)]"
                }
            } catch {}
            $alerts += "FAILURE: PowerShell command-lookup hook set -> $hookName$hookOrigin"
        }
    }

    try {
        foreach ($bp in @(Microsoft.PowerShell.Utility\Get-PSBreakpoint -ErrorAction Stop)) {
            $target = if ($bp.Command) { "command '$($bp.Command)'" } elseif ($bp.Variable) { "variable '$($bp.Variable)'" } else { "script $($bp.Script)" }
            $lvl = if ($bp.Action) { 'FAILURE' } else { 'WARNING' }
            $alerts += "${lvl}: PowerShell breakpoint on $target"
        }
    } catch {}

    try {
        $cmdlets = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        Microsoft.PowerShell.Core\Get-Command -CommandType Cmdlet -ErrorAction SilentlyContinue | ForEach-Object { [void]$cmdlets.Add($_.Name) }
        foreach ($fn in @(Microsoft.PowerShell.Management\Get-ChildItem Function:\ -ErrorAction SilentlyContinue)) {
            if ($cmdlets.Contains($fn.Name)) {
                $srcFile = if ($fn.ScriptBlock.File) { " [File: $($fn.ScriptBlock.File)]" }
                           elseif ($fn.Module.Path) { " [Module: $($fn.Module.Path)]" }
                           elseif ($fn.ScriptBlock.Ast -and $fn.ScriptBlock.Ast.Extent -and $fn.ScriptBlock.Ast.Extent.File) { " [File: $($fn.ScriptBlock.Ast.Extent.File)]" }
                           else { " [Session function; body not logged]" }
                $alerts += "FAILURE: Function overrides built-in cmdlet -> $($fn.Name)$srcFile"
            }
        }
        foreach ($al in @(Microsoft.PowerShell.Management\Get-ChildItem Alias:\ -ErrorAction SilentlyContinue)) {
            if ($cmdlets.Contains($al.Name)) { $alerts += "FAILURE: Alias overrides built-in cmdlet -> $($al.Name) => $($al.Definition)" }
        }
    } catch { $alerts += 'WARNING: Could not check for cmdlet overrides' }

    if (-not $Quick) {
    foreach ($p in @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)) {
        if ($p -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $p -PathType Leaf)) {
            $content = ''
            try { $content = Microsoft.PowerShell.Management\Get-Content -LiteralPath $p -Raw -ErrorAction Stop } catch {}
            if ($content -match '(?i)CommandLookupAction|Set-PSBreakpoint|PSDefaultParameterValues|Update-TypeData|Add-Type|DllImport|Set-Alias|New-Alias|Invoke-Expression|\biex\b|DownloadString|function\s+(Get|Test|Select|Where|Invoke)-') {
                $alerts += "WARNING: PowerShell profile contains hook-capable commands (review required) -> $p"
            } else {
                $alerts += "INFO: PowerShell profile present -> $p"
            }
        }
    }

    }
    $gdp = $global:PSDefaultParameterValues
    if ($gdp -and $gdp.Count -gt 0) {
        foreach ($k in $gdp.Keys) { $alerts += "WARNING: Global default parameter override present -> $k (value not logged)" }
    }

    $knownDefaultScriptMembers = @{
        'System.Diagnostics.Process' = @('Path', 'Company', 'CPU', 'FileVersion', 'ProductVersion', 'Description', 'Product')
        'System.IO.FileInfo'         = @('VersionInfo', 'BaseName')
    }

    foreach ($t in 'System.Management.Automation.Signature', 'System.Diagnostics.Process', 'System.IO.FileInfo', 'Microsoft.Management.Infrastructure.CimInstance') {
        try {
            $td = Microsoft.PowerShell.Utility\Get-TypeData -TypeName $t -ErrorAction Stop
            if (-not $td) { continue }
            $known = $knownDefaultScriptMembers[$t]
            if ($null -eq $known) { $known = @() }
            foreach ($m in $td.Members.Values) {
                if ($m -is [System.Management.Automation.Runspaces.ScriptPropertyData] -or $m -is [System.Management.Automation.Runspaces.ScriptMethodData]) {
                    if ($known -contains $m.Name) { continue }
                    $alerts += "FAILURE: Script override on $t -> '$($m.Name)'"
                }
            }
        } catch {}
    }

    if (-not $Quick) {
    foreach ($mod in @(Microsoft.PowerShell.Core\Get-Module)) {
        if (-not $mod.Path -or -not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $mod.Path -PathType Leaf)) { continue }
        try {
            $sig = Get-AuditAuthenticodeSignature -LiteralPath $mod.Path -ErrorAction Stop
            $isMs = $sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match '(?i)Microsoft (Corporation|Windows)'
            if (-not $isMs) { $alerts += "WARNING: Non-Microsoft module loaded in session -> $($mod.Name) [$($sig.Status)] $($mod.Path)" }
        } catch {}
    }

    try {
        $sysRoot = $env:SystemRoot.ToLower() + '\'
        foreach ($m in [System.Diagnostics.Process]::GetCurrentProcess().Modules) {
            $path = [string]$m.FileName
            if (-not $path) { continue }
            $lower = $path.ToLower()
            if ($lower -match '\\assembly\\nativeimages_') { continue }

            $sig = $null
            try { $sig = Get-AuditAuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch {}
            $status = if ($sig) { [string]$sig.Status } else { 'Unknown' }
            if ($status -ne 'Valid') {
                if ($lower.StartsWith($sysRoot)) { continue }
                $alerts += "WARNING: PowerShell loaded module signature requires review ($status) -> $path"
            } elseif (-not (Test-SignedByShippedRoot -Path $path)) {
                $alerts += "WARNING: PowerShell loaded DLL has a non-shipped signature root -> $path"
            } elseif (Test-UserLandProcessPath -ExecutablePath $path) {
                $alerts += "WARNING: DLL from a user folder loaded in PowerShell -> $path"
            }
        }

    } catch { $alerts += 'WARNING: Could not list DLLs loaded in PowerShell' }

    }
    foreach ($pair in @(
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging')
    )) {
        try {
            if ([int](Microsoft.PowerShell.Management\Get-ItemPropertyValue -Path $pair[0] -Name $pair[1] -ErrorAction Stop) -eq 0) {
                $alerts += "WARNING: PowerShell logging disabled by policy -> $($pair[0])"
            }
        } catch {}
    }
    if (Microsoft.PowerShell.Management\Test-Path 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers') {
        if (@(Microsoft.PowerShell.Management\Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue).Count -eq 0) {
            $alerts += 'FAILURE: No AMSI providers registered (script scanning disabled)'
        }
    } else {
        $alerts += 'WARNING: AMSI providers key missing'
    }

    if (-not $Quick) {
    try {
        $me = Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($me.ParentProcessId)" -ErrorAction SilentlyContinue
        if ($parent) {
            $usual = $parent.Name -match '(?i)^(explorer|cmd|powershell|pwsh|WindowsTerminal|OpenConsole|conhost|Code|svchost|RuntimeBroker)\.exe$'
            $signed = -not $parent.ExecutablePath -or (Test-SignedByShippedRoot -Path $parent.ExecutablePath)
            if (-not $signed) { $alerts += "FAILURE: PowerShell was started by an unsigned program -> $($parent.Name) $($parent.ExecutablePath)" }
            elseif (-not $usual) { $alerts += "WARNING: PowerShell launched by unusual parent -> $($parent.Name) $($parent.ExecutablePath)" }
        }
    } catch {}

    }
    if (-not ($alerts | Where-Object { $_ -like 'FAILURE*' -or $_ -like 'WARNING*' })) {
        $alerts = @('SUCCESS: No listed PowerShell command or host override indicators observed') + $alerts
    }
    return @($alerts | Select-Object -Unique)
}

$script:SignatureCache = @{}

function Get-CachedSignatureStatus {
    param([string]$Path)
    if (-not $Path) { return 'Unknown' }
    $key = $Path
    try { $info = New-Object IO.FileInfo $Path; if ($info.Exists) { $key = "$Path|$($info.Length)|$($info.LastWriteTimeUtc.Ticks)" } } catch {}
    if ($script:SignatureCache.ContainsKey($key)) { return $script:SignatureCache[$key] }
    $status = 'Unknown'
    try { $status = [string](Get-AuditAuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status } catch {}
    if ($status -eq 'Valid' -and -not (Test-SignedByShippedRoot -Path $Path)) { $status = 'UntrustedRoot' }
    $script:SignatureCache[$key] = $status
    return $status
}

function Test-UntrustedUserProgramPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $full = $Path.Replace('/','\')
    foreach ($root in @($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)})) {
        if ($root -and $full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return ($full -match '^(?i)[a-z]:\\windows\\temp\\')
        }
    }
    if ($env:LOCALAPPDATA) {
        foreach ($launcher in @('Bloxstrap','Fishstrap')) {
            if ($full -ieq "$($env:LOCALAPPDATA.TrimEnd('\'))\$launcher\$launcher.exe") { return $false }
        }
    }
    return ($full -match '^(?i)([a-z]:\\|\\\\)')
}

function Get-DetachedProcessImagePath {
    param([int]$ProcessId)
    if (-not ('RoR.DetachedImage' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
namespace RoR {
    public static class DetachedImage {
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int id);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool QueryFullProcessImageNameW(IntPtr handle, uint flags, StringBuilder path, ref uint size);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);
        public static string Read(int id) {
            IntPtr handle = OpenProcess(0x1000, false, id);
            if (handle == IntPtr.Zero) return "";
            try {
                foreach (uint flags in new uint[] { 0, 1 }) {
                    StringBuilder path = new StringBuilder(32768);
                    uint size = (uint)path.Capacity;
                    if (QueryFullProcessImageNameW(handle, flags, path, ref size)) return path.ToString();
                }
                return "";
            } finally { CloseHandle(handle); }
        }
    }
}
"@ -ErrorAction Stop
    }
    return [RoR.DetachedImage]::Read($ProcessId)
}

function Get-DetachedDriveProcessAlerts {
    $alerts = New-Object System.Collections.Generic.List[string]
    $unreadable = 0
    try {
        $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $drives = @{}
        foreach ($drive in @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop)) {
            $drives[[string]$drive.DeviceID] = $drive
        }
    } catch {
        return 'INFO: Detached-drive process check inconclusive: process or drive enumeration failed.'
    }
    foreach ($process in $processes) {
        if ([int]$process.ProcessId -in @(0, 4)) { continue }
        $path = [string]$process.ExecutablePath
        if (-not $path) {
            try { $path = Get-DetachedProcessImagePath -ProcessId ([int]$process.ProcessId) } catch { $path = '' }
        }
        if (-not $path) { $unreadable++; continue }
        if ($path.StartsWith('\\?\')) { $path = $path.Substring(4) }
        $identity = "$($process.Name) (PID $($process.ProcessId), started $($process.CreationDate))"
        if ($path -match '^[A-Za-z]:\\') {
            $root = $path.Substring(0, 2)
            if (-not $drives.ContainsKey($root)) {
                $alerts.Add("INFO: Running process image points to an absent drive; the drive is absent from this scan snapshot (removed media or an unmapped drive are possible). Observation only; not evidence of cheating: $identity -> $path")
                continue
            }
            if ([int]$drives[$root].DriveType -eq 2) {
                $alerts.Add("INFO: Running process image is on a currently removable drive. Observation only; not evidence of cheating: $identity -> $path")
            }
            try {
                $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
                if ($item.PSIsContainer) {
                    $alerts.Add("INFO: Running process image path now resolves to a directory. Observation only; not evidence of cheating: $identity -> $path")
                }
            } catch [System.Management.Automation.ItemNotFoundException] {
                $alerts.Add("INFO: Process image file was not found at inspection time; deletion, software updates, or removed media are possible. Observation only; not evidence of cheating: $identity -> $path")
            } catch {
                $alerts.Add("INFO: Process image file could not be inspected; access or I/O error. File absence and drive removal are NOT established: $identity -> $path")
            }
        } elseif ($path -match '^\\Device\\HarddiskVolume') {
            $alerts.Add("INFO: Process image returned only a native volume path; drive availability could not be verified. Observation only; not evidence of cheating: $identity -> $path")
        } else {
            $unreadable++
        }
    }
    if ($unreadable -gt 0) {
        $alerts.Add("INFO: Detached-drive process check incomplete: $unreadable process image paths could not be inspected (permissions, process exit, or unsupported path).")
    }
    if ($alerts.Count -eq 0) {
        $alerts.Add('SUCCESS: No removable-drive or unavailable-image indicators found in inspected running processes; this does not rule out cheating or prior USB execution.')
    }
    return $alerts.ToArray()
}

function Get-UnsignedUserProgramAlerts {
    $alerts = @()
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop
        $grouped = @{}
        foreach ($p in $procs) {
            $path = [string]$p.ExecutablePath
            if (-not (Test-UntrustedUserProgramPath -Path $path)) { continue }
            $sigInfo = Get-FileSignatureAssessment -Path $path
            if ($sigInfo.IsSigned) { continue }
            if (-not $grouped.ContainsKey($path)) {
                $grouped[$path] = @{
                    Name         = $p.Name
                    Status       = $sigInfo.Status
                    IsSelfSigned = $sigInfo.IsSelfSigned
                    Signer       = $sigInfo.Signer
                    Pids         = New-Object System.Collections.Generic.List[int]
                }
            }
            $grouped[$path].Pids.Add([int]$p.ProcessId)
        }

        foreach ($path in $grouped.Keys) {
            $item = $grouped[$path]
            $kw = Get-MatchedCheatKeyword -Text $path
            $kwTag = if ($kw) { " [$kw]" } else { '' }
            $pidStr = if ($item.Pids.Count -eq 1) { "PID $($item.Pids[0])" } else { "PID $($item.Pids -join ', ')" }
            if ($item.IsSelfSigned) {
                $alerts += "FAILURE: Program signed with SELF-SIGNED certificate running outside Program Files -> $($item.Name) ($pidStr) [Signer: $($item.Signer)] $path"
            } elseif ($kw) {
                $alerts += "$(Get-RunningKeywordLevel $kw $path): Unsigned program$kwTag running outside Program Files ($($item.Status)) -> $($item.Name) ($pidStr) $path"
            } else {
                $alerts += "WARNING: Unsigned program running outside Program Files ($($item.Status)) -> $($item.Name) ($pidStr) $path"
            }
        }
    } catch { $alerts += 'WARNING: Could not enumerate processes for signature check' }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No unsigned programs running outside Program Files' }
    return @($alerts | Select-Object -Unique)
}

$script:ApiInitializers = @(
    @{ Label = 'File and config scanner';       Type = 'RoR.FastEntropy';            Init = $null },
    @{ Label = 'Process and memory scanner';    Type = 'RoR.ExternalScan';           Init = { [void](Initialize-ExternalScanApi) } },
    @{ Label = 'Handle and overlay scanner';    Type = 'RoR.TournamentExternalScan'; Init = { [void](Initialize-TournamentExternalScanApi) } },
    @{ Label = 'Session integrity scanner';     Type = 'RoR.IntegrityScan';          Init = { [void](Initialize-RoRIntegrityApi) } },
    @{ Label = 'Stealth and Sigma scanner';     Type = 'RoR.StealthScan';            Init = { [void](Initialize-StealthScanApi) } },
    @{ Label = 'Frozen-monitor detector';       Type = 'RoR.Pulse';                  Init = { [void](Initialize-PulseApi) } }
)

function Get-RunEnvironmentAlerts {
    $alerts = @()
    $v = $PSVersionTable.PSVersion
    if ([string]$PSVersionTable.PSEdition -eq 'Core') {
        $alerts += "WARNING: Running in PowerShell $v. Use Windows PowerShell 5.1 so that every check can run"
    } elseif ($v.Major -lt 5) {
        $alerts += "WARNING: Windows PowerShell $v is older than 5.1; some checks cannot run"
    } else { $alerts += "SUCCESS: Windows PowerShell $v" }
    if (-not [Environment]::Is64BitProcess) { $alerts += 'WARNING: 32-bit PowerShell cannot inspect 64-bit Roblox; use the 64-bit Windows PowerShell' }
    $alerts += @(Get-StartAlerts)
    if (Test-Admin) { $alerts += 'SUCCESS: Running as administrator' }
    else { $alerts += 'FAILURE: Not running as administrator; this result is incomplete and should not be accepted' }
    if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        $alerts += "FAILURE: PowerShell is restricted ($($ExecutionContext.SessionState.LanguageMode)); the memory and window scanners cannot load"
    }
    foreach ($api in $script:ApiInitializers) {
        if ($api.Init) { try { & $api.Init } catch {} }
        if (-not ($api.Type -as [type])) { $alerts += "FAILURE: $($api.Label) did not load; the checks that need it did not run" }
    }
    $root = Get-MicrosoftTrustListThumbprints
    if ($root.Count -eq 0) { $alerts += "INFO: Windows trusted-root list could not be verified; certificates added to the AuthRoot store cannot be told apart from Windows' own" }
    return $alerts
}

$script:MicrosoftTrustList = $null
function Get-CtlThumbprintsFromBytes {
    param([byte[]]$Data)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    for ($i = 0; $i -lt ($Data.Length - 22); $i++) {
        if ($Data[$i] -ne 0x04 -or $Data[$i + 1] -ne 0x14 -or $Data[$i + 22] -ne 0x31) { continue }
        [void]$set.Add([BitConverter]::ToString($Data, $i + 2, 20).Replace('-', ''))
    }
    return ,$set
}

function Get-MicrosoftTrustListThumbprints {
    if ($null -ne $script:MicrosoftTrustList) { return ,$script:MicrosoftTrustList }
    $result = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        $key = Open-LocalMachineRegistryKey -SubKeyPath 'SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate'
        if ($key) {
            [byte[]]$encoded = $key.GetValue('EncodedCtl')
            $key.Close()
            if ($encoded -and $encoded.Length -gt 1000) {
                Add-Type -AssemblyName System.Security -ErrorAction Stop
                $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
                $cms.Decode($encoded)
                $cms.CheckSignature($true)
                $signer = $cms.SignerInfos[0].Certificate
                $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
                $chain.ChainPolicy.RevocationMode = 'NoCheck'
                $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
                [void]$chain.ChainPolicy.ExtraStore.AddRange($cms.Certificates)
                [void]$chain.Build($signer)
                $rootTp = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
                if ($signer.Subject -match 'Microsoft' -and $script:MicrosoftShippedRoots -contains $rootTp) {
                    $found = Get-CtlThumbprintsFromBytes -Data $cms.ContentInfo.Content
                    if ($found.Count -ge 100) { $result = $found }
                }
            }
        }
    } catch {}
    $script:MicrosoftTrustList = $result
    return ,$result
}

function Get-UnlistedAuthRootCertificates {
    $list = Get-MicrosoftTrustListThumbprints
    if ($list.Count -eq 0) { return }
    foreach ($store in @('Cert:\LocalMachine\AuthRoot','Cert:\CurrentUser\AuthRoot')) {
        try {
            foreach ($cert in @(Get-ChildItem -Path $store -ErrorAction Stop)) {
                if (-not $list.Contains($cert.Thumbprint) -and $script:MicrosoftShippedRoots -notcontains $cert.Thumbprint) { $cert }
            }
        } catch {}
    }
}

function Get-CheatFolderAlerts {
    $alerts = @(Get-LocalSpectreAlerts | Where-Object { $_ -notlike 'SUCCESS*' })
    foreach ($folder in (Get-CheatFolderHits)) {
        $leaf = Split-Path -Leaf $folder
        if ($leaf -ieq 'Spectre' -and $alerts.Count -gt 0) { continue }
        $kw = Get-MatchedCheatKeyword -Text $leaf -FolderName
        if ($script:FolderOnlyKeywords -contains $kw) { $alerts += "INFO: Folder with a generic name: $folder" }
        else { $alerts += "WARNING: Folder name matches a known cheat [$kw]: $folder (name match only)" }
    }
    foreach ($hit in (Get-ExecutorFolderHits)) { $alerts += "FAILURE: Executor folder layout (autoexec next to workspace): $hit" }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No cheat or executor folders found in the usual locations' }
    return @($alerts | Select-Object -Unique)
}

function Get-ExecutorFolderHits {
    $found = @{}
    $roots = @(Get-UserFolders) + @(
        $env:LOCALAPPDATA,$env:APPDATA,$env:ProgramData,$env:TEMP)
    try { foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.IsReady -and [string]$d.DriveType -in @('Fixed','Removable')) { $roots += $d.RootDirectory.FullName } } } catch {}
    foreach ($root in ($roots | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $depth = if ($root -match '^[A-Za-z]:\\?$') { 2 } else { 3 }
        Get-ChildItem -LiteralPath $root -Directory -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(?i)auto[-_ ]?exec(ute)?$' } | ForEach-Object {
                $parent = Split-Path -Parent $_.FullName
                if (Test-Path -LiteralPath (Join-Path $parent 'workspace') -PathType Container) { $found[$parent] = $true }
            }
    }
    return @($found.Keys | Sort-Object)
}

function Get-RobloxInstallAlerts {
    $alerts = @()
    $dirs = @{}
    foreach ($p in @(Get-Process -Name RobloxPlayerBeta -ErrorAction SilentlyContinue)) {
        $path = ''
        try { $path = [string]$p.Path } catch {}
        if (-not $path) { $alerts += "WARNING: Path of the running Roblox (PID $($p.Id)) could not be read"; continue }
        $dirs[(Split-Path -Parent $path)] = $true
    }
    if ($dirs.Count -eq 0) {
        $v = Get-RobloxVersionInfo
        if ($v.Path) { $dirs[(Split-Path -Parent $v.Path)] = $true }
    }
    if ($dirs.Count -eq 0) { return @('INFO: Roblox installation not found; file check skipped') }
    $checked = 0
    foreach ($dir in $dirs.Keys) {
        $exe = Join-Path $dir 'RobloxPlayerBeta.exe'
        $sig = Get-FileSignatureAssessment -Path $exe
        if (-not $sig.IsSigned -or $sig.Signer -notmatch '(?i)(?:CN|O)="?Roblox Corporation') {
            $alerts += "FAILURE: Roblox client is not validly signed by Roblox Corporation ($($sig.Status)) -> $exe"
        }
        foreach ($file in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(?i)(dll|exe|asi)$' })) {
            $checked++
            if ($file.FullName -ieq $exe) { continue }
            $fileSig = Get-FileSignatureAssessment -Path $file.FullName
            if ($file.Name -match '^(?i)(version|winmm|dxgi|d3d9|d3d11|d3d12|dinput8|dsound|winhttp|wininet|xinput1_[34]|xinput9_1_0|opengl32|dbghelp|userenv|iphlpapi|cryptbase|dwmapi|msimg32)\.dll$') {
                $alerts += "FAILURE: Windows-named DLL planted in the Roblox folder ($($fileSig.Status)) -> $($file.FullName)"
            } elseif (-not $fileSig.IsSigned) {
                $level = if ($fileSig.Status -in @('NotSigned','HashMismatch','NotTrusted') -or $fileSig.IsSelfSigned) { 'FAILURE' } else { 'WARNING' }
                $alerts += "${level}: Program file in the Roblox folder is not validly signed ($($fileSig.Status)) -> $($file.FullName)"
            }
        }
    }
    if ($alerts.Count -eq 0) { $alerts += "SUCCESS: Roblox client and $checked program file(s) beside it are validly signed" }
    return $alerts
}

$script:RobloxMemoryRecords = @{}
$script:RobloxMemoryBaseline = @{}
function Get-RobloxMemoryGrowthAlerts {
    param([hashtable]$Records,[hashtable]$Baseline,[datetime]$Now = (Get-Date),[int]$SettleSeconds = 90,[long]$MinimumBytes = 262144)
    foreach ($token in @($Records.Keys)) {
        $added = @()
        $current = @{}
        $complete = $true
        foreach ($record in @($Records[$token])) {
            if ($record -like 'SCAN_STATUS|*') { $complete = $false; continue }
            if ($record -notlike 'PRIVEXEC|*') { continue }
            $parts = $record -split '\|', 5
            [long]$size = 0
            if ($parts.Count -eq 5 -and [long]::TryParse($parts[3], [ref]$size)) { $current[$parts[2]] = @{ Size = $size; Kind = $parts[1]; Pe = ($parts[4] -eq 'MANUAL_MAP_PE') } }
        }
        if (-not $complete) { continue }
        if (-not $Baseline.ContainsKey($token)) { $Baseline[$token] = @{ Since = $Now; Seen = $current }; continue }
        $state = $Baseline[$token]
        $settled = ($Now - $state.Since).TotalSeconds -ge $SettleSeconds
        foreach ($address in @($current.Keys)) {
            if ($state.Seen.ContainsKey($address)) { continue }
            $region = $current[$address]
            $state.Seen[$address] = $region
            if ($settled -and ($region.Pe -or $region.Size -ge $MinimumBytes)) {
                $peText = if ($region.Pe) { ', contains a program image' } else { '' }
                $added += "${address}: $([math]::Round($region.Size / 1024)) KB, $($region.Kind)$peText"
            }
        }
        if ($added.Count -eq 0) { continue }
        $state.Reports = [int]$state.Reports + 1
        if ($state.Reports -gt 5) { continue }
        $text = "WARNING: New executable memory appeared in Roblox during the match (PID $($token -replace '\|.*$','')), $($added.Count) region(s)"
        foreach ($line in ($added | Select-Object -First 3)) { $text += "`n  |-> $line" }
        $text
    }
}

function Get-LoadedDriverRecords {
    param([object[]]$Drivers)
    foreach ($driver in $Drivers) {
        $path = $null; $original = ''
        try { $path = Resolve-KernelDriverImagePath -ServiceName ([string]$driver.Name) -PathName ([string]$driver.PathName) } catch {}
        if ($path) { try { $original = [string][Diagnostics.FileVersionInfo]::GetVersionInfo($path).OriginalFilename } catch {} }
        @{ Name = [string]$driver.Name; Path = [string]$path; Original = $original }
    }
}

function Get-VulnerableDriverAlerts {
    param([object[]]$Records)
    $alerts = @()
    if (-not $PSBoundParameters.ContainsKey('Records')) {
        try {
            $drivers = @(Get-CimInstance -ClassName Win32_SystemDriver -Property Name,PathName,State,Started -Filter "State='Running' OR Started=TRUE" -OperationTimeoutSec 10 -ErrorAction Stop)
            $Records = @(Get-LoadedDriverRecords -Drivers $drivers)
        } catch { return @('WARNING: Loaded drivers could not be listed for the vulnerable-driver check') }
    }
    if ($Records.Count -eq 0) { return @('WARNING: Loaded drivers could not be listed for the vulnerable-driver check') }
    foreach ($record in $Records) {
        $leaf = if ($record.Path) { ($record.Path -split '[\\/]')[-1].ToLowerInvariant() } else { '' }
        $original = ([string]$record.Original).Trim().ToLowerInvariant()
        foreach ($candidate in @($leaf,$original | Where-Object { $_ } | Select-Object -Unique)) {
            if (-not $script:VulnerableDriverTiers.ContainsKey($candidate)) { continue }
            $level = $script:VulnerableDriverTiers[$candidate]
            if ($level -eq 'SKIP') { continue }
            $renamed = if ($original -and $candidate -eq $original -and $leaf -ne $original) { " (renamed from $original)" } else { '' }
            $why = if ($level -eq 'FAILURE') { 'known to be used by cheats to reach the kernel' } else { 'can be abused by cheats, but hardware tools also install it' }
            $alerts += "${level}: Vulnerable driver loaded: $($record.Name)$renamed -> $($record.Path); $why"
            break
        }
    }
    return @($alerts | Select-Object -Unique)
}

function Get-KernelProtectionAlerts {
    $alerts = @()
    try {
        $value = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name VulnerableDriverBlocklistEnable -ErrorAction Stop
        if ([int]$value -eq 0) { $alerts += "WARNING: Microsoft's vulnerable driver blocklist is turned off" }
    } catch {}
    try { if (-not (Confirm-SecureBootUEFI -ErrorAction Stop)) { $alerts += 'WARNING: Secure Boot is off' } }
    catch { $alerts += 'INFO: Secure Boot state unavailable (older BIOS mode or not administrator)' }
    return $alerts
}

function Get-KernelDeviceAlerts {
    param([string[]]$Records)
    if (-not $PSBoundParameters.ContainsKey('Records')) {
        if (-not (Initialize-ExternalScanApi)) { return @('WARNING: Kernel device names could not be read; the scanner did not load') }
        try { $Records = @([RoR.ExternalScan]::ScanKernelCheatDevices()) } catch { return @('WARNING: Kernel device names could not be read') }
    }
    $sharedWithTools = @('kdu','atszio','dbutil_2_3','gdrv','gdrv2','echodrv','rtcore64','winio','glckio','asrdrv','eneio')
    foreach ($record in $Records) {
        $parts = ([string]$record) -split '\|', 3
        if ($parts.Count -ne 3) { continue }
        if ($sharedWithTools -contains $parts[2]) { "WARNING: Device of a driver that cheats can abuse, but hardware tools also install: $($parts[1]) [$($parts[2])]" }
        else { "FAILURE: Device name of a known cheat or driver-mapping tool: $($parts[1]) [$($parts[2])]" }
    }
}

function Get-DriverSectionAlerts {
    $alerts = @(Get-SuspiciousDriverAlerts) + @(Get-VulnerableDriverAlerts) + @(Get-KernelDeviceAlerts) + @(Get-KernelProtectionAlerts)
    if ($alerts | Where-Object { $_ -like 'WARNING*' -or $_ -like 'FAILURE*' }) { $alerts = @($alerts | Where-Object { $_ -notlike 'SUCCESS*' }) }
    return @($alerts | Select-Object -Unique)
}

function Get-InputDriverAlerts {
    $alerts = @()
    foreach ($entry in $script:InputDriverServices) {
        try {
            $svc = Get-Service -Name $entry.Service -ErrorAction Stop
            if ([string]$svc.Status -eq 'Running') { $alerts += "$($entry.Level): $($entry.Label) is running" }
            else { $alerts += "INFO: $($entry.Label) is installed but not running" }
        } catch {}
    }
    $boards = @{ '2341' = 'Arduino'; '2A03' = 'Arduino'; '239A' = 'Adafruit'; '2E8A' = 'Raspberry Pi Pico' }
    try {
        foreach ($device in @(Get-CimInstance Win32_PointingDevice -ErrorAction Stop)) {
            if ([string]$device.PNPDeviceID -match 'VID_([0-9A-Fa-f]{4})' -and $boards.ContainsKey($matches[1].ToUpperInvariant())) {
                $alerts += "WARNING: Mouse input comes from a $($boards[$matches[1].ToUpperInvariant()]) programmable board -> $($device.PNPDeviceID)"
            }
        }
    } catch { $alerts += 'WARNING: Mouse devices could not be listed' }
    return $alerts
}

$script:MemoryToolLevels = @{
    'cheatengine' = 'FAILURE'; 'extreme injector' = 'FAILURE'; 'extremeinjector' = 'FAILURE'; 'process hacker' = 'WARNING'; 'processhacker' = 'WARNING'
    'system informer' = 'WARNING'; 'systeminformer' = 'WARNING'; 'x64dbg' = 'WARNING'; 'x32dbg' = 'WARNING'; 'reclass' = 'WARNING'; 'dnspy' = 'WARNING'
    'ollydbg' = 'WARNING'; 'cheat engine' = 'FAILURE'; 'autohotkey' = 'WARNING'; 'interception' = 'WARNING'
}
$script:FileIdentityCache = @{}
function Get-FileIdentityText {
    param([string]$Path)
    if (-not $Path) { return '' }
    if ($script:FileIdentityCache.ContainsKey($Path)) { return $script:FileIdentityCache[$Path] }
    $text = ''
    try {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $text = (@($info.OriginalFilename,$info.InternalName,$info.ProductName,$info.FileDescription) | Where-Object { $_ }) -join ' | '
    } catch {}
    $script:FileIdentityCache[$Path] = $text
    return $text
}

function Get-MemoryToolAlerts {
    param([object[]]$Processes)
    $alerts = @()
    if (-not $PSBoundParameters.ContainsKey('Processes')) {
        try { $Processes = @(Get-CimInstance Win32_Process -Property Name,ExecutablePath,ProcessId -OperationTimeoutSec 10 -ErrorAction Stop) }
        catch { $Processes = @() }
        if ($Processes.Count -eq 0) { return @('WARNING: Processes could not be listed for the injector and debugger check') }
    }
    foreach ($process in $Processes) {
        $path = [string]$process.ExecutablePath
        if ($path -and $env:SystemRoot -and $path.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) -and (Get-CachedSignatureStatus -Path $path) -eq 'Valid') { continue }
        $identity = Get-FileIdentityText -Path $path
        $haystack = "$($process.Name) | $identity".ToLowerInvariant()
        $matched = $false
        foreach ($tool in $script:MemoryToolLevels.Keys) {
            if ($haystack.Contains($tool)) {
                $alerts += "$($script:MemoryToolLevels[$tool]): Memory, debugging or macro tool running [$tool]: $($process.Name) (PID $($process.ProcessId)) -> $path"
                $matched = $true; break
            }
        }
        if ($matched -or -not $identity) { continue }
        if (Get-MatchedCheatKeyword -Text ([string]$process.Name)) { continue }
        foreach ($part in ($identity -split ' \| ')) {
            $kw = Get-MatchedCheatKeyword -Text $part
            if ($kw) { $alerts += "$(Get-CheatKeywordLevel $kw): Program identifies itself as [$kw] inside the file: $($process.Name) (PID $($process.ProcessId)) -> $path"; break }
        }
    }
    return @($alerts | Select-Object -Unique)
}

function Get-DeletedProgramAlerts {
    param([string[]]$Records,[datetime]$Logon = (Get-LogonTime))
    if (-not $PSBoundParameters.ContainsKey('Records')) {
        if (-not ('RoR.FastEntropy' -as [type])) { return @('WARNING: Deleted-program check unavailable; the file scanner did not load') }
        if (-not (Test-Admin)) { return @('WARNING: Deleted-program check needs administrator rights') }
        $Records = @([RoR.FastEntropy]::GetUsnBinaryAlerts())
    }
    $alerts = @(); $recent = @(); $prefetchCount = 0
    foreach ($record in $Records) {
        $parts = $record -split '\|', 5
        if ($parts.Count -ne 5) { continue }
        [long]$ticks = 0; [void][long]::TryParse($parts[4], [ref]$ticks)
        $when = [DateTime]::new($ticks)
        $kw = Get-MatchedCheatKeyword -Text $parts[3]
        $stamp = $when.ToString('yyyy-MM-dd HH:mm')
        if ($kw) {
            $what = if ($parts[0] -eq 'PREFETCH_DEL') { 'Run-history file' } else { 'Program file' }
            $alerts += "$(Get-CheatKeywordLevel $kw): $what $($parts[1].ToLowerInvariant()) [$kw] at $stamp -> $($parts[3])"
        } elseif ($when -ge $Logon) {
            if ($parts[0] -eq 'PREFETCH_DEL') { $prefetchCount++ } else { $recent += "INFO: Program file $($parts[1].ToLowerInvariant()) since logon at $($when.ToString('HH:mm')) -> $($parts[3])" }
        }
    }
    $prefetchCount = [int]$prefetchCount
    if ($prefetchCount -ge 10) { $alerts += "WARNING: $prefetchCount run-history (prefetch) files deleted since logon" }
    $alerts += @($recent | Select-Object -First 15)
    if ($recent.Count -gt 15) { $alerts += "INFO: ... and $($recent.Count - 15) more" }
    if (-not ($alerts | Where-Object { $_ -notlike 'INFO*' })) { $alerts = @('SUCCESS: No deleted cheat-named programs in the readable drive history') + $alerts }
    return @($alerts | Select-Object -Unique)
}

$script:ProcessViewerPattern = '^(?i)(taskmgr|procexp|procexp64|procexp64a|procmon|procmon64|systeminformer|processhacker|perfmon|resmon)\.exe$'
$script:OwnViewerNames = @()
$script:TrapProcessIds = @{}
$script:TrapState = $null
$script:TrapFolders = @()
$script:WatcherIds = @()
$script:ProgramScanQueue = @{}
$script:SignedFileTraits = @{}
$script:ProcessListCalls = @('NtQuerySystemInformation','NtQuerySystemInformationEx','ZwQuerySystemInformation','NtGetNextProcess','NtOpenProcess','NtQueryInformationProcess',
    'CreateToolhelp32Snapshot','Process32First','Process32FirstW','Process32Next','Process32NextW','K32EnumProcesses','WTSEnumerateProcessesW','WTSEnumerateProcessesExW')
$script:TraitPoints = @{
    HIDDENCALLS = 3; HIDDENFILE = 2; ERASEDDLL = 3; MEMORYDLL = 2; LOOSETHREADS = 2; HIDDENTHREADS = 2; OWNLOOKUP = 1; PROTECTOR = 1; BLOCKSDLLS = 1
    ROBLOXWORDS = 3; CHEATWORDS = 3; TOOLWORDS = 3; LOGINWORDS = 2; DRIVERWORDS = 2; MEMORYWORDS = 1; OVERLAYWORDS = 1; WATCHER = 2; NOFILE = 2; NOTRECORDED = 2
}

function Initialize-StealthScanApi {
    if ('RoR.StealthScan' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;

namespace RoR {
public static class FamilyScan {
    const ulong K = 0x9E3779B97F4A7C15UL;
    const int W = 16;
    static readonly ulong[] Texts = { 0x5DCC1874089B7F51UL, 0xF3D951C3BDC6AA77UL, 0x509C9884DB97701BUL, 0x03E84151F08E6258UL, 0xDA4F2942DA4409F1UL, 0x9E99229B18284ADEUL, 0xADB51D4DB40301ABUL, 0xA9064CB9BBEDCA22UL, 0x7F7E405A47EE9E62UL, 0x2E524C97819AFBEAUL, 0xB9B0FA4C8AB00E07UL, 0x5B56A61B1D0198F5UL };
    static readonly ulong[] Routine = { 0x7A94CC1A5BAFA627UL, 0xC6181B7B3C403939UL };
    static readonly ulong[] HiderNames = { 0x97B4734B6C1D572FUL, 0x618810190151DC31UL };
    static readonly ulong[] HiderCode = { 0x4541A6426B4B34C1UL, 0xF65B43EC71172A1AUL, 0x5B75DDF4B3F4D6B8UL, 0x6D44FFDF9DF1F020UL };
    static readonly HashSet<ulong> CallNames = new HashSet<ulong> { 0xC28E642AA586CF7BUL, 0x36926ED8D6F7F3E1UL, 0x818D635A2EC77C6AUL, 0xB5B7DD862A1A75E3UL, 0xCE732DA03D7C146AUL, 0xD7DED9E9CCB33E5CUL, 0xBAF998FB3E80CE37UL, 0x3915D4DB01EF5E35UL, 0xE340D9252DDBE24FUL, 0x3D708B24C94A59B2UL, 0x84D9573746FBD6F6UL, 0xCAEC709CE0B5EB92UL, 0x247C4DCDF9E2212BUL, 0xFC1EFBC0BD4A5BFEUL, 0x7B1463A29A52C78BUL, 0x8A3B6D05E20F4980UL, 0xFD9DEBD1C70ABCEEUL, 0x66FCFC90F7FB8D40UL };
    static readonly string[] KnownFiles = { "20303BBBB8A833DDE78C144E26DA40F3A32C04A510E1F830DBD3FA1AE2294022" };
    static readonly Dictionary<ulong, int> Marks = new Dictionary<ulong, int>();
    static readonly bool[] Slot = new bool[65536];
    static readonly ulong Drop;

    static FamilyScan() {
        ulong power = 1;
        for (int i = 0; i < W; i++) power = unchecked(power * K);
        Drop = power;
        Add(Texts, 100); Add(Routine, 200); Add(HiderNames, 300); Add(HiderCode, 400);
    }
    static void Add(ulong[] values, int code) {
        for (int i = 0; i < values.Length; i++) { Marks[values[i]] = code + i; Slot[(int)(values[i] >> 48)] = true; }
    }

    public sealed class Traits {
        public readonly HashSet<int> Marks = new HashSet<int>();
        public readonly HashSet<ulong> Calls = new HashSet<ulong>();
        public int Stubs;
        public bool DoubleSection, HiddenFile, KnownHash;
        int Count(int code) { int n = 0; foreach (int m in Marks) if (m / 100 == code) n++; return n; }
        public int TextCount { get { return Count(1); } }
        public bool HasRoutine { get { return Count(2) >= 2; } }
        public bool HasHider { get { return Count(3) >= 1 && Count(3) + Count(4) >= 2; } }
        public int Score {
            get {
                int s = Math.Min(TextCount, 4);
                if (HasRoutine) s += 2;
                if (Stubs >= 8) s += 2;
                if (Calls.Count >= 8) s += 2;
                if (DoubleSection) s += 1;
                if (HiddenFile) s += 1;
                if (HasHider) s += 4;
                if (KnownHash) s += 9;
                return s;
            }
        }
        public string Describe() {
            List<string> d = new List<string>();
            if (KnownHash) d.Add("exact copy of the examined file");
            if (TextCount > 0) d.Add("internal error texts " + TextCount + "/" + Texts.Length);
            if (HasRoutine) d.Add("text-hiding routine");
            if (Calls.Count >= 8) d.Add("hidden Windows calls " + Calls.Count + "/" + CallNames.Count);
            if (Stubs >= 8) d.Add("moved-code stubs " + Stubs);
            if (DoubleSection) d.Add("extra code section");
            if (HiddenFile) d.Add("encrypted DLL inside");
            if (HasHider) d.Add("process-hiding DLL code");
            return string.Join(", ", d.ToArray());
        }
    }

    public static void Inspect(byte[] b, int n, Traits t) {
        ulong h = 0;
        for (int i = 0; i < n; i++) {
            byte c = b[i];
            unchecked {
                h = h * K + c + 1UL;
                if (i >= W) h -= Drop * ((ulong)b[i - W] + 1UL);
            }
            if (i >= W - 1 && Slot[(int)(h >> 48)]) {
                int code;
                if (Marks.TryGetValue(h, out code)) t.Marks.Add(code);
            }
            if (c == 0x48 && i + 10 <= n && (b[i + 1] & 0xF8) == 0xB8) {
                ulong v = BitConverter.ToUInt64(b, i + 2);
                if (CallNames.Contains(v)) t.Calls.Add(v);
            } else if (c == 0xE8 && i + 14 <= n && b[i + 1] == 0 && b[i + 2] == 0 && b[i + 3] == 0 && b[i + 4] == 0 &&
                b[i + 5] == 0x48 && b[i + 6] == 0x81 && b[i + 7] == 0x04 && b[i + 8] == 0x24 && b[i + 13] == 0xC3) t.Stubs++;
        }
    }

    internal static double Entropy(byte[] b, int start, int count) {
        int[] f = new int[256];
        for (int i = 0; i < count; i++) f[b[start + i]]++;
        double e = 0;
        foreach (int x in f) { if (x > 0) { double p = (double)x / count; e -= p * Math.Log(p, 2); } }
        return e;
    }

    internal static uint U32(byte[] b, long at) { return (at < 0 || at + 4 > b.Length) ? 0U : BitConverter.ToUInt32(b, (int)at); }
    internal static ushort U16(byte[] b, long at) { return (at < 0 || at + 2 > b.Length) ? (ushort)0 : BitConverter.ToUInt16(b, (int)at); }

    internal static void InspectLayout(byte[] b, Traits t) {
        long pe = U32(b, 0x3C);
        int sections = U16(b, pe + 6);
        long opt = pe + 24;
        long table = opt + U16(b, pe + 20);
        if (sections == 0 || sections > 96) return;
        HashSet<string> codeNames = new HashSet<string>(StringComparer.Ordinal);
        uint resRva = U32(b, opt + 112 + 16);
        long resFile = -1; uint resVa = 0;
        for (int i = 0; i < sections; i++) {
            long s = table + i * 40L;
            if (s + 40 > b.Length) return;
            string name = Encoding.ASCII.GetString(b, (int)s, 8).TrimEnd('\0');
            uint va = U32(b, s + 12), rawSize = U32(b, s + 16), raw = U32(b, s + 20), flags = U32(b, s + 36);
            if ((flags & 0x20000000U) != 0 && !codeNames.Add(name)) t.DoubleSection = true;
            if (resRva != 0 && resRva >= va && resRva < va + rawSize) { resFile = raw + (resRva - va); resVa = va; }
        }
        if (resFile < 0) return;
        long delta = resFile - resRva;
        int types = U16(b, resFile + 12) + U16(b, resFile + 14);
        for (int i = 0; i < Math.Min(types, 64); i++) {
            uint id = U32(b, resFile + 16 + i * 8L), next = U32(b, resFile + 20 + i * 8L);
            if ((id & 0x80000000U) != 0 || id <= 24 || (next & 0x80000000U) == 0) continue;
            long names = resFile + (next & 0x7FFFFFFFU);
            int count = U16(b, names + 12) + U16(b, names + 14);
            for (int j = 0; j < Math.Min(count, 16); j++) {
                uint sub = U32(b, names + 20 + j * 8L);
                if ((sub & 0x80000000U) == 0) continue;
                uint leaf = U32(b, resFile + (sub & 0x7FFFFFFFU) + 20);
                if ((leaf & 0x80000000U) != 0) continue;
                long at = U32(b, resFile + leaf) + delta;
                uint size = U32(b, resFile + leaf + 4);
                if (at <= 0 || size < 8192 || size > 4194304 || at + size > b.Length) continue;
                if ((size - 28) % 512 == 0 && Entropy(b, (int)at, (int)size) > 7.9) t.HiddenFile = true;
            }
        }
    }

    internal const int MostBytes = 67108864;

    internal static byte[] ReadShared(string path) {
        using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan)) {
            if (f.Length < 1024) return null;
            byte[] head = new byte[4096];
            int got = f.Read(head, 0, head.Length);
            if (got < 512 || head[0] != 0x4D || head[1] != 0x5A) return null;
            long pe = BitConverter.ToUInt32(head, 0x3C);
            if (pe + 26 < got && U32(head, pe) != 0x4550U) return null;
            byte[] b = new byte[(int)Math.Min(f.Length, (long)MostBytes)];
            f.Position = 0;
            int at = 0;
            while (at < b.Length) { int r = f.Read(b, at, b.Length - at); if (r <= 0) break; at += r; }
            return at == b.Length ? b : null;
        }
    }

    static string Verdict(Traits t) {
        int s = t.Score;
        return s >= 4 ? "MATCH" : (s >= 2 ? "REVIEW" : "");
    }

    internal static bool Is64Bit(byte[] b) { long pe = U32(b, 0x3C); return pe + 26 < b.Length && U16(b, pe + 24) == 0x20B; }
    internal static bool IsProgram(byte[] b) { return b != null && b.Length >= 1024 && b[0] == 0x4D && b[1] == 0x5A && U32(b, U32(b, 0x3C)) == 0x4550U; }

    public static string CheckFile(string path) {
        try { return CheckData(ReadShared(path)); } catch (Exception ex) { return "SKIP|" + ex.GetType().Name; }
    }

    public static string CheckData(byte[] b) {
        try {
            if (!IsProgram(b)) return "SKIP|not a program";
            if (!Is64Bit(b)) return "SKIP|32-bit program";
            Traits t = new Traits();
            Inspect(b, b.Length, t);
            InspectLayout(b, t);
            if (Verdict(t).Length > 0) {
                using (SHA256 sha = SHA256.Create()) {
                    string hex = BitConverter.ToString(sha.ComputeHash(b)).Replace("-", "");
                    if (Array.IndexOf(KnownFiles, hex) >= 0) t.KnownHash = true;
                }
                return Verdict(t) + "|" + t.Describe();
            }
            return "CLEAN|";
        } catch (Exception ex) { return "SKIP|" + ex.GetType().Name; }
    }

    static readonly HashSet<string> SkipFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "Windows", "Program Files", "Program Files (x86)", "System Volume Information"
    };
    static readonly HashSet<string> LateFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "WindowsApps", "WinSxS", "node_modules", ".git", "Package Cache", "Packages", "Cache", "Code Cache", "steamapps"
    };
    static readonly HashSet<string> PlainFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg", ".mp3", ".wav", ".ogg", ".flac", ".m4a", ".mp4", ".mkv", ".avi", ".mov", ".webm", ".txt", ".log", ".ini", ".cfg", ".json", ".xml", ".html", ".htm",
        ".css", ".csv", ".md", ".rtf", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".ttf", ".otf", ".zip", ".rar", ".7z", ".lnk", ".url"
    };

    public static bool OnlyOnline(FileInfo f) { return ((int)f.Attributes & 0x441000) != 0; }

    static bool StartsLikeProgram(string path) {
        try {
            using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1024)) {
                byte[] head = new byte[1024];
                if (f.Read(head, 0, 1024) < 512 || head[0] != 0x4D || head[1] != 0x5A) return false;
                long pe = U32(head, 0x3C);
                return pe + 4 > 1024 || U32(head, pe) == 0x4550U;
            }
        } catch (Exception) { return false; }
    }

    static bool IsCandidateName(string name) {
        string n = name.ToLowerInvariant();
        return n.EndsWith(".exe") || n.EndsWith(".scr") || n.EndsWith(".exe.old") || n.EndsWith(".exe.new") || n.EndsWith(".exe.new.tmp") || n.EndsWith(".exe.bak");
    }

    static void CheckOne(string path, List<string> output) {
        byte[] b;
        try { b = ReadShared(path); } catch (Exception) { return; }
        foreach (string line in DataLines(b, path)) output.Add(line);
    }

    public static string[] DataLines(byte[] b, string label) {
        List<string> output = new List<string>();
        string r = CheckData(b);
        if (r[0] == 'M' || r[0] == 'R') output.Add(r + "|" + label);
        else if (r[0] == 'C' || r == "SKIP|32-bit program") {
            string[] traits = StealthScan.DataTraits(b);
            if (traits.Length > 0) output.Add("TRAITS\t" + label + "\t" + string.Join("\t", traits));
        }
        return output.ToArray();
    }

    public static string[] ListLoadedFiles(string windowsFolder, int budgetMilliseconds) {
        Stopwatch clock = Stopwatch.StartNew();
        string windows = windowsFolder.TrimEnd('\\') + "\\";
        Dictionary<string, List<string>> users = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        List<string> output = new List<string>();
        int closed = 0; bool cut = false;
        foreach (Process p in Process.GetProcesses()) {
            using (p) {
                if (clock.ElapsedMilliseconds > budgetMilliseconds) { cut = true; continue; }
                try {
                    foreach (ProcessModule m in p.Modules) {
                        string file = m.FileName;
                        if (string.IsNullOrEmpty(file) || file.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) continue;
                        List<string> l;
                        if (!users.TryGetValue(file, out l)) { l = new List<string>(); users[file] = l; }
                        if (l.Count < 4) l.Add(p.ProcessName + " (PID " + p.Id + ")");
                    }
                } catch (Exception) { closed++; }
            }
        }
        foreach (KeyValuePair<string, List<string>> u in users) output.Add(u.Key + "\t" + string.Join(", ", u.Value.ToArray()));
        output.Add("STATS\t" + closed + "\t" + (cut ? "PARTIAL" : "FULL"));
        return output.ToArray();
    }

    public static string[] CheckFolders(string[] roots, int budgetMilliseconds) {
        Stopwatch clock = Stopwatch.StartNew();
        List<string> output = new List<string>();
        Dictionary<string, FileInfo> files = new Dictionary<string, FileInfo>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, FileInfo> others = new Dictionary<string, FileInfo>(StringComparer.OrdinalIgnoreCase);
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool cut = false;
        foreach (string root in roots) {
            Queue<KeyValuePair<string, int>> late = new Queue<KeyValuePair<string, int>>();
            int bar = root.IndexOf('|');
            int depth;
            if (bar < 1 || !int.TryParse(root.Substring(0, bar), out depth)) continue;
            Queue<KeyValuePair<string, int>> open = new Queue<KeyValuePair<string, int>>();
            string top = root.Substring(bar + 1);
            open.Enqueue(new KeyValuePair<string, int>(top, 0));
            while (open.Count > 0) {
                if (clock.ElapsedMilliseconds > budgetMilliseconds / 2) { cut = true; break; }
                KeyValuePair<string, int> dir = open.Dequeue();
                if (!seen.Add(dir.Key.TrimEnd('\\', '/') + "|" + (depth - dir.Value))) continue;
                try {
                    DirectoryInfo info = new DirectoryInfo(dir.Key);
                    foreach (FileInfo f in info.GetFiles()) {
                        if (f.Length < 131072 || OnlyOnline(f)) continue;
                        if (IsCandidateName(f.Name)) files[f.FullName] = f;
                        else if (f.Length <= 104857600L) others[f.FullName] = f;
                    }
                    if (dir.Value >= depth) continue;
                    foreach (DirectoryInfo sub in info.GetDirectories()) {
                        if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (SkipFolders.Contains(sub.Name) && info.Parent == null) continue;
                        (LateFolders.Contains(sub.Name) ? late : open).Enqueue(new KeyValuePair<string, int>(sub.FullName, dir.Value + 1));
                    }
                } catch (UnauthorizedAccessException) { } catch (IOException) { } catch (System.Security.SecurityException) { }
                if (open.Count == 0 && late.Count > 0) { open = late; late = new Queue<KeyValuePair<string, int>>(); }
            }
        }
        List<FileInfo> order = new List<FileInfo>(files.Values);
        order.Sort(delegate(FileInfo x, FileInfo y) {
            int bx = x.Length > 16777216L ? 1 : 0, by = y.Length > 16777216L ? 1 : 0;
            if (bx != by) return bx.CompareTo(by);
            return y.LastWriteTimeUtc.CompareTo(x.LastWriteTimeUtc);
        });
        int read = 0, tried = 0;
        foreach (FileInfo f in order) {
            if (clock.ElapsedMilliseconds > budgetMilliseconds) { cut = true; break; }
            CheckOne(f.FullName, output);
            read++; tried++;
        }
        List<FileInfo> rest = new List<FileInfo>(others.Values);
        rest.Sort(delegate(FileInfo x, FileInfo y) { return y.LastWriteTimeUtc.CompareTo(x.LastWriteTimeUtc); });
        foreach (FileInfo f in rest) {
            if (clock.ElapsedMilliseconds > budgetMilliseconds) { cut = true; break; }
            tried++;
            if (!StartsLikeProgram(f.FullName)) continue;
            if (PlainFiles.Contains(f.Extension)) output.Add("DISGUISED|" + f.Extension.ToLowerInvariant() + "|" + f.FullName);
            CheckOne(f.FullName, output);
            read++;
        }
        output.Add("STATS|" + read + "|" + (order.Count + rest.Count - tried) + "|" + (cut ? "PARTIAL" : "FULL"));
        return output.ToArray();
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MEMORY_BASIC_INFORMATION { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public uint Pad1; public UIntPtr RegionSize; public uint State; public uint Protect; public uint Type; public uint Pad2; }
    [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr at, byte[] buffer, UIntPtr size, out UIntPtr read);
    [DllImport("kernel32.dll", SetLastError = true)] static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr at, out MEMORY_BASIC_INFORMATION info, UIntPtr size);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr[] info, int size, out int needed);
    internal delegate bool EnumProc(IntPtr hWnd, IntPtr arg);
    [DllImport("user32.dll")] internal static extern bool EnumWindows(EnumProc cb, IntPtr arg);
    [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredEnumerateW(string filter, uint flags, out uint count, out IntPtr list);
    [DllImport("advapi32.dll")] static extern void CredFree(IntPtr buffer);

    internal static bool ReadAt(IntPtr h, long at, byte[] b, int size, out int got) {
        UIntPtr r;
        bool ok = ReadProcessMemory(h, new IntPtr(at), b, new UIntPtr((uint)size), out r);
        got = (int)r.ToUInt64();
        return ok && got > 0;
    }
    internal static bool Query(IntPtr h, long at, out MEMORY_BASIC_INFORMATION m) {
        return VirtualQueryEx(h, new IntPtr(at), out m, new UIntPtr((uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION)))) != UIntPtr.Zero;
    }
    internal static bool Executable(uint protect) { uint p = protect & 0xFF; return (protect & 0x100) == 0 && (p == 0x10 || p == 0x20 || p == 0x40 || p == 0x80); }
    internal static bool Readable(uint protect) { uint p = protect & 0xFF; return (protect & 0x100) == 0 && p != 0 && p != 1 && p != 0x10; }

    internal static long ImageBase(IntPtr h) {
        IntPtr[] basic = new IntPtr[6]; int needed;
        if (NtQueryInformationProcess(h, 0, basic, IntPtr.Size * 6, out needed) != 0) return 0;
        byte[] b = new byte[8]; int got;
        return ReadAt(h, basic[1].ToInt64() + 0x10, b, 8, out got) && got == 8 ? BitConverter.ToInt64(b, 0) : 0;
    }

    public static string CheckProcessImage(int pid) {
        if (IntPtr.Size != 8) return "SKIP|32-bit scanner";
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) return "SKIP|no access";
        try {
            long start = ImageBase(h);
            if (start == 0) return "SKIP|no image";
            Traits t = new Traits();
            byte[] chunk = new byte[1048576 + 64];
            long at = start, total = 0;
            MEMORY_BASIC_INFORMATION m;
            while (total < 134217728L && Query(h, at, out m) && m.AllocationBase.ToInt64() == start) {
                long size = (long)m.RegionSize.ToUInt64();
                if (m.State == 0x1000 && Readable(m.Protect)) {
                    for (long o = 0; o < size; o += 1048576) {
                        int want = (int)Math.Min(chunk.Length, size - o), got;
                        if (ReadAt(h, m.BaseAddress.ToInt64() + o, chunk, want, out got)) Inspect(chunk, got, t);
                    }
                }
                total += size; at = m.BaseAddress.ToInt64() + size;
                if (size <= 0) break;
            }
            return (Verdict(t).Length > 0 ? Verdict(t) : "CLEAN") + "|" + t.Describe();
        } catch (Exception ex) { return "SKIP|" + ex.GetType().Name; } finally { CloseHandle(h); }
    }

    static readonly HashSet<string> ListCalls = new HashSet<string>(StringComparer.Ordinal) {
        "NtQuerySystemInformation", "NtQuerySystemInformationEx", "ZwQuerySystemInformation", "NtGetNextProcess", "NtQueryInformationProcess",
        "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "K32EnumProcesses", "EnumProcesses", "WTSEnumerateProcessesW", "WTSEnumerateProcessesExW"
    };

    internal static string AsciiAt(IntPtr h, long at) {
        byte[] b = new byte[64]; int got;
        if (!ReadAt(h, at, b, 64, out got)) return "";
        int n = 0; while (n < got && b[n] >= 0x20 && b[n] < 0x7F) n++;
        return Encoding.ASCII.GetString(b, 0, n);
    }

    static void CheckCalls(IntPtr h, List<string> output) {
        long image = ImageBase(h);
        byte[] head = new byte[4096]; int got;
        if (image == 0 || !ReadAt(h, image, head, 4096, out got)) return;
        long pe = U32(head, 0x3C);
        if (pe + 160 > got || U16(head, pe + 24) != 0x20B) return;
        uint rva = U32(head, pe + 24 + 112 + 8);
        if (rva == 0) return;
        byte[] d = new byte[20], pair = new byte[8];
        for (int i = 0; i < 400; i++) {
            if (!ReadAt(h, image + rva + i * 20L, d, 20, out got) || got < 20) return;
            uint names = U32(d, 0), slots = U32(d, 16);
            if (slots == 0) return;
            if (names == 0) names = slots;
            for (int j = 0; j < 2000; j++) {
                if (!ReadAt(h, image + names + j * 8L, pair, 8, out got) || got < 8) break;
                long name = BitConverter.ToInt64(pair, 0);
                if (name == 0) break;
                if (name < 0) continue;
                string call = AsciiAt(h, image + name + 2);
                if (!ListCalls.Contains(call)) continue;
                if (!ReadAt(h, image + slots + j * 8L, pair, 8, out got) || got < 8) continue;
                MEMORY_BASIC_INFORMATION m;
                if (Query(h, BitConverter.ToInt64(pair, 0), out m) && m.State == 0x1000 && m.Type == 0x20000 && Executable(m.Protect)) output.Add("HOOK|" + call);
            }
        }
    }

    public static string[] CheckForeignCode(int pid, bool checkCalls) {
        List<string> output = new List<string>();
        if (IntPtr.Size != 8) { output.Add("SKIP|32-bit scanner"); return output.ToArray(); }
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) { output.Add("SKIP|no access (Win32 " + Marshal.GetLastWin32Error() + ")"); return output.ToArray(); }
        try {
            long at = 0; int regions = 0;
            MEMORY_BASIC_INFORMATION m;
            while (at < 0x7FFFFFFF0000L && regions++ < 200000 && Query(h, at, out m)) {
                long size = (long)m.RegionSize.ToUInt64();
                if (size <= 0) break;
                if (m.State == 0x1000 && m.Type == 0x20000 && Executable(m.Protect) && size <= 67108864L) {
                    byte[] b = new byte[(int)size]; int got;
                    if (ReadAt(h, m.BaseAddress.ToInt64(), b, b.Length, out got)) {
                        bool header = got > 512 && b[0] == 0x4D && b[1] == 0x5A && U32(b, U32(b, 0x3C)) == 0x4550U;
                        output.Add("CODE|" + size + "|" + (header ? "1" : "0"));
                        Traits t = new Traits();
                        Inspect(b, got, t);
                        if (t.HasHider || Verdict(t) == "MATCH") {
                            output.Add("MARK|" + t.Describe());
                            foreach (string name in ProgramNames(b, got)) output.Add("HIDES|" + name);
                        }
                    }
                }
                at = m.BaseAddress.ToInt64() + size;
            }
            if (checkCalls) CheckCalls(h, output);
        } catch (Exception ex) { output.Add("SKIP|" + ex.GetType().Name); } finally { CloseHandle(h); }
        return output.ToArray();
    }

    public static string[] ProgramNames(byte[] b, int n) {
        List<string> names = new List<string>();
        int start = -1;
        for (int i = 0; i < n; i++) {
            byte c = b[i];
            bool ok = c >= 0x20 && c < 0x7F && c != '\\' && c != '/' && c != ':' && c != '*' && c != '?' && c != '"' && c != '<' && c != '>' && c != '|';
            if (ok) { if (start < 0) start = i; continue; }
            if (start >= 0 && c == 0 && i - start >= 5 && i - start <= 64) {
                string s = Encoding.ASCII.GetString(b, start, i - start);
                if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !names.Contains(s)) names.Add(s);
            }
            start = -1;
        }
        return names.ToArray();
    }

    public static string[] FindWindows() {
        List<string> output = new List<string>();
        EnumProc cb = delegate(IntPtr w, IntPtr arg) {
            StringBuilder c = new StringBuilder(64);
            GetClassNameW(w, c, c.Capacity);
            string s = c.ToString();
            if (s.Length == 10 && s.StartsWith("_WC_", StringComparison.Ordinal)) {
                bool hex = true;
                for (int i = 4; i < 10; i++) { char x = s[i]; if (!((x >= '0' && x <= '9') || (x >= 'A' && x <= 'F'))) hex = false; }
                uint pid;
                if (hex) { GetWindowThreadProcessId(w, out pid); output.Add(pid + "|" + s); }
            }
            return true;
        };
        try { EnumWindows(cb, IntPtr.Zero); } catch { return null; }
        GC.KeepAlive(cb);
        return output.ToArray();
    }

    public static string[] SavedSignInNames() {
        uint count; IntPtr list;
        try {
            if (!CredEnumerateW(null, 0, out count, out list)) return Marshal.GetLastWin32Error() == 1168 ? new string[0] : null;
        } catch { return null; }
        List<string> output = new List<string>();
        try {
            for (int i = 0; i < count; i++) {
                IntPtr item = Marshal.ReadIntPtr(list, i * IntPtr.Size);
                IntPtr target = Marshal.ReadIntPtr(item, 8);
                if (target != IntPtr.Zero) output.Add(Marshal.PtrToStringUni(target));
            }
        } finally { CredFree(list); }
        return output.ToArray();
    }
}
public static class StealthScan {
    static readonly string[] Words = {
        "R:robloxplayerbeta", "R:humanoidrootpart", "R:visualengine", "R:uppertorso", "R:lowertorso", "R:leftupperarm", "R:rightupperleg", "R:localplayer", "R:modelinstance", "R:replicatedfirst",
        "C:aimbot", "C:silent aim", "C:silentaim", "C:triggerbot", "C:trigger bot", "C:camlock", "C:wall check", "C:wallcheck", "C:team check", "C:teamcheck", "C:box esp", "C:skeleton esp", "C:name esp", "C:chams", "C:fov circle", "C:streamproof", "C:stream proof", "C:stream-proof", "C:spinbot", "C:no recoil", "C:hitbox expander",
        "V:taskmgr.exe", "V:procexp64.exe", "V:procexp.exe", "V:systeminformer.exe", "V:processhacker.exe", "V:procmon64.exe", "V:x64dbg.exe", "V:ida64.exe", "V:detect.ac", "V:detectac", "V:oceananticheat", "V:ocean-anticheat", "V:anticheat.ac",
        "L:keyauth.win", "L:keyauth.cc", "L:auth.gg", "L:luarmor.net", "L:cryptolens.io",
        "K:kdmapper", "K:iqvw64e", "K:\\device\\nal", "K:drvmap", "K:\\device\\physicalmemory",
        "M:readprocessmemory", "M:ntreadvirtualmemory", "M:ntwritevirtualmemory", "M:zwreadvirtualmemory",
        "I:dear imgui", "I:imgui_impl"
    };
    static readonly List<int>[] First = new List<int>[65536];
    static readonly byte[] Lower = new byte[256];

    static readonly string[] HiddenNames = {
        "ReadProcessMemory", "VirtualProtectEx", "VirtualQueryEx", "OpenProcess", "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "NtQuerySystemInformation", "NtQueryInformationProcess", "NtSetInformationThread", "NtOpenProcess", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "SetWindowDisplayAffinity", "NtQueryVirtualMemory"
    };
    const int Kinds = 12;
    static readonly Dictionary<ulong, int> Numbers64 = new Dictionary<ulong, int>();
    static readonly Dictionary<uint, List<int>> Numbers32 = new Dictionary<uint, List<int>>();

    static StealthScan() {
        for (int i = 0; i < 256; i++) Lower[i] = (byte)((i >= 65 && i <= 90) ? i + 32 : i);
        for (int i = 0; i < Words.Length; i++) {
            int key = Words[i][2] | (Words[i][3] << 8);
            if (First[key] == null) First[key] = new List<int>();
            First[key].Add(i);
        }
        uint[] crc = new uint[256];
        for (uint i = 0; i < 256; i++) { uint c = i; for (int j = 0; j < 8; j++) c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB88320U : c >> 1; crc[i] = c; }
        for (int n = 0; n < HiddenNames.Length; n++) {
            for (int low = 0; low < 2; low++) {
                string name = low == 1 ? HiddenNames[n].ToLowerInvariant() : HiddenNames[n];
                ulong f64 = 0xCBF29CE484222325UL, g64 = f64;
                uint f32 = 0x811C9DC5U, g32 = f32, djb = 5381, djx = 5381, sdbm = 0, ror = 0, c32 = 0xFFFFFFFFU;
                foreach (char ch in name) {
                    byte b = (byte)ch;
                    unchecked {
                        f64 = (f64 ^ b) * 0x100000001B3UL; g64 = (g64 * 0x100000001B3UL) ^ b;
                        f32 = (f32 ^ b) * 0x01000193U; g32 = (g32 * 0x01000193U) ^ b;
                        djb = djb * 33U + b; djx = (djx * 33U) ^ b;
                        sdbm = b + (sdbm << 6) + (sdbm << 16) - sdbm;
                        ror = ((ror >> 13) | (ror << 19)) + b;
                        c32 = (c32 >> 8) ^ crc[(c32 ^ b) & 0xFF];
                    }
                }
                Numbers64[f64] = n; Numbers64[g64] = n;
                uint[] all = { f32, g32, djb, djx, sdbm, ror, ~c32 };
                for (int k = 0; k < all.Length; k++) {
                    List<int> l;
                    if (!Numbers32.TryGetValue(all[k], out l)) { l = new List<int>(); Numbers32[all[k]] = l; }
                    l.Add((k + 1) * 100 + n);
                }
            }
        }
    }

    static void FindWords(byte[] b, int n, HashSet<int> found) {
        for (int i = 0; i + 4 < n; i++) {
            int c0 = Lower[b[i]];
            if (c0 == 0) continue;
            bool wide = b[i + 1] == 0;
            int c1 = Lower[wide ? b[i + 2] : b[i + 1]];
            List<int> l = First[c0 | (c1 << 8)];
            if (l == null) continue;
            int step = wide ? 2 : 1;
            foreach (int w in l) {
                string s = Words[w];
                int len = s.Length - 2;
                if (i + len * step > n) continue;
                int j = 2;
                if (i >= 2 * step && b[i - step] == (byte)':' && b[i - 2 * step] == (byte)Words[w][0]) continue;
                while (j < len && Lower[b[i + j * step]] == s[j + 2] && (!wide || b[i + j * 2 + 1] == 0)) j++;
                if (j == len) found.Add(w);
            }
        }
    }

    static void AddWords(HashSet<int> found, List<string> output) {
        Dictionary<char, List<string>> groups = new Dictionary<char, List<string>>();
        foreach (int w in found) {
            char g = Words[w][0];
            if (!groups.ContainsKey(g)) groups[g] = new List<string>();
            groups[g].Add(Words[w].Substring(2));
        }
        foreach (KeyValuePair<char, List<string>> g in groups) {
            g.Value.Sort(StringComparer.Ordinal);
            string code = g.Key == 'R' ? "ROBLOXWORDS" : g.Key == 'C' ? "CHEATWORDS" : g.Key == 'V' ? "TOOLWORDS" : g.Key == 'L' ? "LOGINWORDS" : g.Key == 'K' ? "DRIVERWORDS" : g.Key == 'M' ? "MEMORYWORDS" : "OVERLAYWORDS";
            output.Add(code + "|" + g.Value.Count + "|" + string.Join(", ", g.Value.ToArray()));
        }
    }

    static void CountHidden(byte[] b, int start, int end, HashSet<int> hits, ref int walks) {
        for (int i = start; i + 10 <= end; i++) {
            byte c = b[i];
            if (c == 0x65 && (b[i + 1] == 0x48 || b[i + 1] == 0x4C) && b[i + 2] == 0x8B && (b[i + 3] & 0xC7) == 0x04 && b[i + 4] == 0x25 && b[i + 5] == 0x60 && b[i + 6] == 0 && b[i + 7] == 0 && b[i + 8] == 0) { walks++; continue; }
            if (c == 0x48 && (b[i + 1] & 0xF8) == 0xB8) {
                int n;
                if (Numbers64.TryGetValue(BitConverter.ToUInt64(b, i + 2), out n)) hits.Add(n);
            }
            int at = -1;
            if ((c & 0xF8) == 0xB8 || c == 0x3D || c == 0x68) at = i + 1;
            else if (c == 0x81 && (b[i + 1] & 0xF8) == 0xF8) at = i + 2;
            else if (c == 0xC7 && b[i + 1] == 0x44 && b[i + 2] == 0x24) at = i + 4;
            if (at < 0) continue;
            List<int> l;
            if (Numbers32.TryGetValue(BitConverter.ToUInt32(b, at), out l)) foreach (int x in l) hits.Add(x);
        }
    }

    static readonly string[] Protectors = { ".vmp", ".themida", ".winlice", ".enigma", ".aspack", ".mpress", ".petite", ".nsp", "upx", ".vlizer", ".obsid", ".svkp", ".boom", ".pelock", ".wprotect", ".arch" };

    public static string[] FileTraits(string path) {
        try { return DataTraits(FamilyScan.ReadShared(path)); } catch (Exception ex) { return new string[] { "SKIP|" + ex.GetType().Name }; }
    }

    public static string[] DataTraits(byte[] b) {
        List<string> output = new List<string>();
        try {
            if (!FamilyScan.IsProgram(b)) { output.Add("SKIP|not a program"); return output.ToArray(); }
            bool wide = FamilyScan.Is64Bit(b);
            long pe = FamilyScan.U32(b, 0x3C);
            int sections = FamilyScan.U16(b, pe + 6);
            long table = pe + 24 + FamilyScan.U16(b, pe + 20);
            bool managed = FamilyScan.U32(b, pe + 24 + (wide ? 112 : 96) + 14 * 8) != 0;
            HashSet<int> hits = new HashSet<int>();
            int walks = 0;
            string protector = "";
            for (int i = 0; i < Math.Min(sections, 96); i++) {
                long s = table + i * 40L;
                if (s + 40 > b.Length) break;
                string name = Encoding.ASCII.GetString(b, (int)s, 8).TrimEnd('\0').ToLowerInvariant();
                foreach (string p in Protectors) if (name.StartsWith(p, StringComparison.Ordinal)) protector = name;
                long raw = FamilyScan.U32(b, s + 20), size = FamilyScan.U32(b, s + 16);
                if (!wide || (FamilyScan.U32(b, s + 36) & 0x20000000U) == 0 || raw + size > b.Length || size == 0) continue;
                if (size <= 33554432L) CountHidden(b, (int)raw, (int)(raw + size), hits, ref walks);
                if (size >= 65536 && protector.Length == 0 && !managed && FamilyScan.Entropy(b, (int)raw, (int)size) > 7.4) protector = "scrambled code";
            }
            if (protector.Length > 0) output.Add("PROTECTOR|1|" + protector);
            int best = 0, kind = 0;
            int[] perKind = new int[Kinds];
            foreach (int x in hits) perKind[x / 100]++;
            for (int k = 0; k < Kinds; k++) if (perKind[k] > best) { best = perKind[k]; kind = k; }
            if (best >= 3) {
                List<string> names = new List<string>();
                foreach (int x in hits) if (x / 100 == kind) names.Add(HiddenNames[x % 100]);
                names.Sort(StringComparer.Ordinal);
                output.Add("HIDDENCALLS|" + best + "|" + string.Join(", ", names.ToArray()));
            }
            if (walks >= 6) output.Add("OWNLOOKUP|" + walks + "|reads the Windows module list by itself in " + walks + " places");
            FamilyScan.Traits t = new FamilyScan.Traits();
            if (wide) FamilyScan.InspectLayout(b, t);
            if (t.HiddenFile) output.Add("HIDDENFILE|1|encrypted program file stored inside");
            HashSet<int> found = new HashSet<int>();
            FindWords(b, b.Length, found);
            AddWords(found, output);
        } catch (Exception ex) { output.Add("SKIP|" + ex.GetType().Name); }
        return output.ToArray();
    }

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h, int cls, out byte value, int size, out int needed);
    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationThread")] static extern int NtQueryThreadStart(IntPtr h, int cls, out IntPtr value, int size, out int needed);
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buffer, int size, out int needed);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessMitigationPolicy(IntPtr h, int policy, out uint value, UIntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr h, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder name, ref uint size);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, out uint value, uint size, out uint needed);

    static bool IsZero(byte[] b, int start, int end) { for (int i = start; i < end; i++) if (b[i] != 0) return false; return true; }

    public static string[] ProcessTraits(int pid, int budgetMilliseconds) {
        List<string> output = new List<string>();
        if (IntPtr.Size != 8) { output.Add("SKIP|32-bit scanner"); return output.ToArray(); }
        IntPtr h = FamilyScan.OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) { output.Add("SKIP|no access (Win32 " + Marshal.GetLastWin32Error() + ")"); return output.ToArray(); }
        Stopwatch clock = Stopwatch.StartNew();
        try {
            int hidden = 0, loose = 0, threads = 0;
            List<int> threadIds = new List<int>();
            ListPids(pid, threadIds);
            foreach (int threadId in threadIds) {
                IntPtr th = OpenThread(0x0040, false, threadId);
                if (th == IntPtr.Zero) continue;
                threads++;
                byte flag; int needed; IntPtr start;
                if (NtQueryInformationThread(th, 17, out flag, 1, out needed) == 0 && flag != 0) hidden++;
                FamilyScan.MEMORY_BASIC_INFORMATION sm;
                if (NtQueryThreadStart(th, 9, out start, IntPtr.Size, out needed) == 0 && start != IntPtr.Zero && FamilyScan.Query(h, start.ToInt64(), out sm) && sm.State == 0x1000 && sm.Type == 0x20000) loose++;
                FamilyScan.CloseHandle(th);
            }
            if (hidden > 0) output.Add("HIDDENTHREADS|" + hidden + "|" + hidden + " of " + threads + " threads hidden from debuggers");
            if (loose > 0) output.Add("LOOSETHREADS|" + loose + "|" + loose + " threads run code that belongs to no file");
            uint policy;
            List<string> blocks = new List<string>();
            if (GetProcessMitigationPolicy(h, 6, out policy, new UIntPtr(4U)) && (policy & 1) != 0) blocks.Add("extension points");
            if (GetProcessMitigationPolicy(h, 8, out policy, new UIntPtr(4U)) && (policy & 1) != 0) blocks.Add("DLLs not signed by Microsoft");
            if (GetProcessMitigationPolicy(h, 10, out policy, new UIntPtr(4U)) && (policy & 7) != 0) blocks.Add("remote DLLs");
            if (blocks.Count > 0) output.Add("BLOCKSDLLS|" + blocks.Count + "|" + string.Join(", ", blocks.ToArray()));
            IntPtr token; uint elevated, got32;
            if (OpenProcessToken(h, 0x0008, out token)) {
                if (GetTokenInformation(token, 20, out elevated, 4, out got32) && elevated != 0) output.Add("ADMIN|1|runs as administrator");
                FamilyScan.CloseHandle(token);
            }

            long at = 0, read = 0, lastAllocation = 0;
            int erased = 0, header = 0, regions = 0; long loosest = 0;
            bool cut = false;
            HashSet<int> found = new HashSet<int>();
            byte[] chunk = new byte[1048576 + 64];
            long image = FamilyScan.ImageBase(h);
            FamilyScan.MEMORY_BASIC_INFORMATION m;
            while (at < 0x7FFFFFFF0000L && regions++ < 200000 && FamilyScan.Query(h, at, out m)) {
                long size = (long)m.RegionSize.ToUInt64(), start = m.BaseAddress.ToInt64();
                if (size <= 0) break;
                bool own = m.Type == 0x1000000 && m.AllocationBase.ToInt64() == image;
                if (m.State == 0x1000 && FamilyScan.Readable(m.Protect) && (m.Type == 0x20000 || own)) {
                    bool code = m.Type == 0x20000 && FamilyScan.Executable(m.Protect);
                    if (code && size >= 32768 && m.AllocationBase.ToInt64() != lastAllocation) {
                        lastAllocation = m.AllocationBase.ToInt64();
                        loosest += size;
                        byte[] head = new byte[8192]; int got;
                        if (FamilyScan.ReadAt(h, lastAllocation, head, 8192, out got) && got == 8192) {
                            uint pe = FamilyScan.U32(head, 0x3C);
                            if (head[0] == 0x4D && head[1] == 0x5A && FamilyScan.U32(head, pe) == 0x4550U) header++;
                            else if (IsZero(head, 0, 4096) && !IsZero(head, 4096, 8192)) erased++;
                        }
                    }
                    for (long o = 0; o < size; o += 1048576) {
                        if (read > 536870912L || clock.ElapsedMilliseconds > budgetMilliseconds) { cut = true; break; }
                        int want = (int)Math.Min(chunk.Length, size - o), got;
                        if (FamilyScan.ReadAt(h, start + o, chunk, want, out got)) { FindWords(chunk, got, found); read += got; }
                    }
                }
                at = start + size;
            }
            if (erased > 0) output.Add("ERASEDDLL|" + erased + "|" + erased + " program file(s) loaded only in memory with the start wiped");
            if (header > 0) output.Add("MEMORYDLL|" + header + "|" + header + " program file(s) loaded only in memory");
            if (loosest > 0) output.Add("LOOSECODE|" + (loosest / 1024) + "|" + (loosest / 1024) + " KB of code that belongs to no file");
            AddWords(found, output);
            if (cut) output.Add("PARTIAL|" + (read / 1048576) + "|only the first " + (read / 1048576) + " MB of memory were read");
        } catch (Exception ex) { output.Add("SKIP|" + ex.GetType().Name); } finally { FamilyScan.CloseHandle(h); }
        return output.ToArray();
    }

    static HashSet<int> ListPids() { return ListPids(0, null); }
    static HashSet<int> ListPids(int threadsOf, List<int> threads) {
        int size = 1048576;
        for (int tries = 0; tries < 8; tries++) {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                int needed;
                int status = NtQuerySystemInformation(5, buffer, size, out needed);
                if (status == unchecked((int)0xC0000004)) { size = Math.Max(size * 2, needed + 65536); continue; }
                if (status != 0) return null;
                HashSet<int> pids = new HashSet<int>();
                long at = buffer.ToInt64();
                while (true) {
                    int pid = (int)Marshal.ReadIntPtr(new IntPtr(at + 0x50)).ToInt64();
                    pids.Add(pid);
                    if (threads != null && pid == threadsOf) {
                        int count = Marshal.ReadInt32(new IntPtr(at + 4));
                        for (int i = 0; i < count; i++) threads.Add((int)Marshal.ReadIntPtr(new IntPtr(at + 0x100 + i * 0x50L + 0x30)).ToInt64());
                    }
                    int next = Marshal.ReadInt32(new IntPtr(at));
                    if (next == 0) break;
                    at += next;
                }
                return pids;
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        return null;
    }

    static string AliveName(int pid) {
        IntPtr h = FamilyScan.OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try {
            long created, exited, kernel, user;
            if (!GetProcessTimes(h, out created, out exited, out kernel, out user) || exited != 0) return null;
            StringBuilder name = new StringBuilder(1024); uint size = 1024;
            return QueryFullProcessImageNameW(h, 0, name, ref size) ? name.ToString() : "unknown path";
        } finally { FamilyScan.CloseHandle(h); }
    }

    public static string[] FindMissing(int[] alsoCheck) {
        List<string> output = new List<string>();
        try {
            HashSet<int> before = ListPids();
            if (before == null || before.Count < 5) { output.Add("SKIP|the program list could not be read"); return output.ToArray(); }
            HashSet<int> suspects = new HashSet<int>();
            for (int pid = 8; pid < 262144; pid += 4) if (!before.Contains(pid) && AliveName(pid) != null) suspects.Add(pid);
            FamilyScan.EnumProc cb = delegate(IntPtr w, IntPtr arg) { uint p; FamilyScan.GetWindowThreadProcessId(w, out p); if (p != 0 && !before.Contains((int)p)) suspects.Add((int)p); return true; };
            FamilyScan.EnumWindows(cb, IntPtr.Zero);
            GC.KeepAlive(cb);
            if (alsoCheck != null) foreach (int p in alsoCheck) if (p > 4 && !before.Contains(p)) suspects.Add(p);
            for (int round = 0; round < 2 && suspects.Count > 0; round++) {
                System.Threading.Thread.Sleep(150);
                HashSet<int> again = ListPids();
                if (again == null) { output.Add("SKIP|the program list could not be read"); return output.ToArray(); }
                suspects.ExceptWith(again);
            }
            foreach (int p in suspects) { string name = AliveName(p); if (name != null) output.Add("MISSING|" + p + "|" + name); }
            output.Add("DONE|" + before.Count);
        } catch (Exception ex) { output.Add("SKIP|" + ex.GetType().Name); }
        return output.ToArray();
    }

    static string NearestExport(IntPtr h, long image, uint target) {
        byte[] head = new byte[4096]; int got;
        if (!FamilyScan.ReadAt(h, image, head, 4096, out got)) return "";
        long pe = FamilyScan.U32(head, 0x3C);
        uint rva = FamilyScan.U32(head, pe + 24 + 112), length = FamilyScan.U32(head, pe + 24 + 116);
        if (rva == 0 || length < 40 || length > 4194304) return "";
        byte[] e = new byte[length];
        if (!FamilyScan.ReadAt(h, image + rva, e, e.Length, out got) || got < e.Length) return "";
        uint names = FamilyScan.U32(e, 24), functions = FamilyScan.U32(e, 28), nameTable = FamilyScan.U32(e, 32), ordinals = FamilyScan.U32(e, 36), best = 0;
        string name = "";
        for (uint i = 0; i < names; i++) {
            uint ordinal = FamilyScan.U16(e, (long)ordinals - rva + i * 2L), f = FamilyScan.U32(e, (long)functions - rva + ordinal * 4L);
            if (f <= target && f > best) {
                best = f;
                long n = (long)FamilyScan.U32(e, (long)nameTable - rva + i * 4L) - rva;
                int stop = (int)n;
                while (stop > 0 && stop < e.Length && e[stop] != 0) stop++;
                name = (n > 0 && n < e.Length) ? Encoding.ASCII.GetString(e, (int)n, stop - (int)n) : "";
            }
        }
        return target - best < 64 ? name : "";
    }

    static Dictionary<string, long> LoadedFiles(int pid) {
        Dictionary<string, long> files = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        using (Process p = Process.GetProcessById(pid)) foreach (ProcessModule m in p.Modules) files[m.FileName] = m.BaseAddress.ToInt64();
        return files;
    }

    public static string[] ComparePrograms(int pid, int cleanPid, bool listExtra) {
        List<string> output = new List<string>();
        IntPtr a = FamilyScan.OpenProcess(0x0410, false, pid), b = FamilyScan.OpenProcess(0x0410, false, cleanPid);
        try {
            if (a == IntPtr.Zero || b == IntPtr.Zero) { output.Add("SKIP|no access"); return output.ToArray(); }
            Dictionary<string, long> left = LoadedFiles(pid), right = LoadedFiles(cleanPid);
            byte[] head = new byte[4096], x = new byte[65536], y = new byte[65536];
            foreach (KeyValuePair<string, long> file in left) {
                long other; int gx, gy;
                string leaf = Path.GetFileName(file.Key);
                if (!right.TryGetValue(file.Key, out other)) { if (listExtra && !leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) output.Add("EXTRA|" + file.Key); continue; }
                if (other != file.Value || !FamilyScan.ReadAt(a, file.Value, head, 4096, out gx)) continue;
                long pe = FamilyScan.U32(head, 0x3C), table = pe + 24 + FamilyScan.U16(head, pe + 20);
                int sections = FamilyScan.U16(head, pe + 6), reported = 0;
                for (int i = 0; i < sections && reported < 8; i++) {
                    long s = table + i * 40L;
                    if ((FamilyScan.U32(head, s + 36) & 0x20000000U) == 0) continue;
                    uint va = FamilyScan.U32(head, s + 12), size = FamilyScan.U32(head, s + 8);
                    for (uint o = 0; o < size && reported < 8; o += 65536) {
                        int want = (int)Math.Min(65536U, size - o);
                        if (!FamilyScan.ReadAt(a, file.Value + va + o, x, want, out gx) || !FamilyScan.ReadAt(b, other + va + o, y, want, out gy)) continue;
                        int n = Math.Min(gx, gy);
                        for (int j = 0; j < n && reported < 8; j++) {
                            if (x[j] == y[j]) continue;
                            int from = j;
                            bool sameJump = false;
                            for (int k = 1; k <= 9 && from - k >= 0 && x[from - k] == y[from - k]; k++) {
                                byte op = y[from - k];
                                if (k <= 4 && op == 0xE9) sameJump = true;
                                if (k <= 5 && op == 0x25 && from - k > 0 && y[from - k - 1] == 0xFF) sameJump = true;
                                if ((op & 0xF8) == 0xB8 && from - k > 0 && (y[from - k - 1] & 0xFE) == 0x48) sameJump = true;
                            }
                            while (j < n && j - from < 32 && !(x[j] == y[j] && (j + 1 >= n || x[j + 1] == y[j + 1]) && (j + 2 >= n || x[j + 2] == y[j + 2]))) j++;
                            if (sameJump) continue;
                            output.Add("CHANGED|" + leaf + "|" + NearestExport(a, file.Value, va + o + (uint)from) + "|" + (j - from));
                            reported++;
                        }
                    }
                }
            }
        } catch (Exception ex) { output.Add("SKIP|" + ex.GetType().Name); } finally {
            if (a != IntPtr.Zero) FamilyScan.CloseHandle(a);
            if (b != IntPtr.Zero) FamilyScan.CloseHandle(b);
        }
        return output.ToArray();
    }
}
}
'@ -ErrorAction Stop
    } catch {}
    return [bool]('RoR.StealthScan' -as [type])
}

function Invoke-CheckPart {
    param([string]$Name,[scriptblock]$Body)
    try { & $Body } catch { "WARNING: $Name could not be checked ($($_.Exception.Message))" }
}

function ConvertTo-StealthAssessment {
    param([string[]]$Traits)
    $points = 0; $facts = @(); $codes = @{}
    $runtime = @($Traits | Where-Object { $_ -like 'RUNTIME|*' }).Count -gt 0
    foreach ($trait in $Traits) {
        $parts = ([string]$trait) -split '\|', 3
        if ($parts.Count -ne 3 -or -not $script:TraitPoints.ContainsKey($parts[0]) -or $codes.ContainsKey($parts[0])) { continue }
        $code = $parts[0]; [int]$count = 0; [void][int]::TryParse($parts[1], [ref]$count)
        if ($runtime -and $code -in @('MEMORYDLL','ERASEDDLL','LOOSETHREADS','BLOCKSDLLS')) { continue }
        $value = [int]$script:TraitPoints[$code]
        $fact = switch ($code) {
            'HIDDENCALLS'  { if ($count -lt 4) { $value = 1 }; "hides which Windows functions it uses ($($parts[2]))" }
            'HIDDENFILE'   { 'carries an encrypted program file' }
            'ERASEDDLL'    { 'loaded a DLL only in memory and wiped its start' }
            'MEMORYDLL'    { 'loaded a DLL only in memory' }
            'LOOSETHREADS' { $parts[2] }
            'HIDDENTHREADS'{ $parts[2] }
            'OWNLOOKUP'    { $parts[2] }
            'PROTECTOR'    { "protected against analysis [$($parts[2])]" }
            'BLOCKSDLLS'   { "keeps other software out ($($parts[2]))" }
            'ROBLOXWORDS'  { if ($count -lt 5 -or $parts[2] -notlike '*humanoidrootpart*' -or $parts[2] -notlike '*robloxplayerbeta*') { $value = 0 }; "knows Roblox's internal parts ($($parts[2]))" }
            'CHEATWORDS'   { if ($count -eq 2) { $value = 1 } elseif ($count -lt 2) { $value = 0 }; "contains cheat feature names ($($parts[2]))" }
            'TOOLWORDS'    { if ($count -lt 4) { $value = 0 }; "knows the tools used to check a PC ($($parts[2]))" }
            'LOGINWORDS'   { "uses a login service common in cheats ($($parts[2]))" }
            'DRIVERWORDS'  { "contains names of drivers used to bypass Windows protection ($($parts[2]))" }
            'MEMORYWORDS'  { "can read or change other programs ($($parts[2]))" }
            'OVERLAYWORDS' { 'draws its own overlay menu' }
            'WATCHER'      { 'is told about every program that starts' }
            'NOFILE'       { 'its file was deleted or renamed while it runs' }
            'NOTRECORDED'  { 'keeps its window out of recordings' }
        }
        if ($value -le 0) { continue }
        $points += $value; $codes[$code] = $value; $facts += $fact
    }
    $level = ''
    if ($points -ge 6 -and $codes.Count -ge 3) { $level = 'FAILURE' }
    elseif ($codes.ContainsKey('ROBLOXWORDS') -and ($codes['CHEATWORDS'] -ge 3 -or $codes.ContainsKey('TOOLWORDS') -or $codes['HIDDENCALLS'] -ge 3)) { $level = 'FAILURE' }
    elseif ($points -ge 3) { $level = 'WARNING' }
    return @{ Level = $level; Points = $points; Facts = $facts }
}

function Test-RuntimeProgram {
    param([int]$ProcessId,[string]$Path)
    try {
        $modules = @((Get-Process -Id $ProcessId -ErrorAction Stop).Modules | ForEach-Object { [string]$_.ModuleName })
        if ($modules | Where-Object { $_ -match '^(?i)(clr|coreclr|clrjit|mono.*|jvm|python3?\d*|node|v8.*|libcef|qt\dwebengine.*|lua5\d|luajit|chakra|jscript9|mshtml)\.dll$' }) { return $true }
    } catch {}
    try {
        $folder = Split-Path -Parent $Path
        foreach ($file in @('v8_context_snapshot.bin','snapshot_blob.bin','icudtl.dat')) { if ([IO.File]::Exists([IO.Path]::Combine($folder, $file))) { return $true } }
    } catch {}
    return $false
}

function Get-ProgramList {
    param([switch]$IncludeWindows)
    $list = @()
    foreach ($p in @(Get-CimInstance Win32_Process -Property Name,ExecutablePath,ProcessId,CreationDate -OperationTimeoutSec 10 -ErrorAction Stop)) {
        $path = [string]$p.ExecutablePath
        if ([int]$p.ProcessId -eq $PID -or $script:TrapProcessIds.ContainsKey([int]$p.ProcessId)) { continue }
        if (-not $IncludeWindows) {
            if (-not $path) { continue }
            if ($env:SystemRoot -and $path.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) -and (Get-CachedSignatureStatus -Path $path) -eq 'Valid') { continue }
        }
        $list += [pscustomobject]@{ Name = [string]$p.Name; Path = $path; Id = [int]$p.ProcessId; Started = $p.CreationDate }
    }
    return $list
}

function Test-ProgramNeedsScan {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $true }
    return ((Get-CachedSignatureStatus -Path $Path) -ne 'Valid')
}

function Get-StealthProgramAlerts {
    param([int[]]$ProcessIds,[int]$BudgetSeconds = 25,[string[]]$Watchers = @())
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Stealth-program check unavailable; its scanner did not load') }
    $alerts = @(); $scanned = 0; $signedCount = 0; $skipped = @(); $partial = 0
    try { $programs = @(Get-ProgramList) } catch { return @('WARNING: Programs could not be listed for the stealth-program check') }
    if ($ProcessIds) { $programs = @($programs | Where-Object { $ProcessIds -contains $_.Id }) }
    $protected = @{}
    try { if (Initialize-ExternalScanApi) { foreach ($hit in @([RoR.ExternalScan]::FindCaptureProtectedWindows())) { $protected[($hit -split '\|')[0]] = $true } } } catch {}
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($program in $programs) {
        if (-not (Test-ProgramNeedsScan -Path $program.Path)) { continue }
        $label = "$($program.Name) (PID $($program.Id)) -> $($program.Path)"
        if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { $skipped += $program.Name; continue }
        $traits = @()
        $image = ''
        try { $image = [RoR.FamilyScan]::CheckProcessImage($program.Id) } catch {}
        if ($image -like 'MATCH|*') { $alerts += "FAILURE: Sigma / Spectre cheat is RUNNING: $label [$(($image -split '\|', 2)[1])]" }
        if (Test-Path -LiteralPath $program.Path -PathType Leaf) { $traits += @([RoR.StealthScan]::FileTraits($program.Path)) }
        elseif ($program.Path -match '^[A-Za-z]:\\') { $traits += 'NOFILE|1|' }
        $live = @('SKIP|no access')
        try { $live = @([RoR.StealthScan]::ProcessTraits($program.Id, 2500)) } catch {}
        if ($live | Where-Object { $_ -like 'SKIP|no access*' }) { $skipped += $program.Name } else { $scanned++ }
        if ($live | Where-Object { $_ -like 'PARTIAL|*' }) { $partial++ }
        $traits = $live + $traits
        if (Test-RuntimeProgram -ProcessId $program.Id -Path $program.Path) { $traits += 'RUNTIME|1|' }
        if ($protected.ContainsKey([string]$program.Id)) { $traits += 'NOTRECORDED|1|' }
        if ($Watchers -contains [string]$program.Id) { $traits += 'WATCHER|1|' }
        $verdict = ConvertTo-StealthAssessment -Traits $traits
        if ($verdict.Level) { $alerts += "$($verdict.Level): Unsigned program behaves like a cheat ($($verdict.Facts.Count) signs): $label`n  |-> $($verdict.Facts -join "`n  |-> ")" }
    }
    foreach ($program in $programs) {
        if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
        if ((Test-ProgramNeedsScan -Path $program.Path)) { continue }
        $signer = [string](Get-FileSignatureAssessment -Path $program.Path).Signer
        if ($signer -match $script:KnownPublisherPattern) { continue }
        $signedCount++
        if (-not $script:SignedFileTraits.ContainsKey($program.Path)) { $script:SignedFileTraits[$program.Path] = @([RoR.StealthScan]::FileTraits($program.Path)) }
        $verdict = ConvertTo-StealthAssessment -Traits $script:SignedFileTraits[$program.Path]
        if ($verdict.Level) { $alerts += "WARNING: Signed program of an unknown publisher is built like a cheat ($($verdict.Facts.Count) signs): $($program.Name) (PID $($program.Id)) -> $($program.Path) [Signer: $signer]`n  |-> $($verdict.Facts -join "`n  |-> ")" }
    }
    if ($skipped.Count -gt 0) { $alerts += "WARNING: $($skipped.Count) unsigned program(s) could not be checked for cheat behavior: $((@($skipped | Select-Object -Unique -First 6)) -join ', ')" }
    if ($partial -gt 0) { $alerts += "INFO: $partial large program(s) were only partly read" }
    if (@($alerts | Where-Object { $_ -notlike 'INFO*' }).Count -eq 0) { $alerts = @("SUCCESS: No cheat behavior in $scanned running unsigned program(s) and $signedCount of unknown publishers") + $alerts }
    return $alerts
}

function Get-UserHives {
    try { return @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-' -and $_ -notlike '*_Classes' }) } catch { return @() }
}

function Get-SigmaKeyFinding {
    param([string]$Name,[hashtable]$Values)
    if ($Name -ieq '7B3D4F2A') { return 'FAILURE' }
    if ($Name -notmatch '^[0-9A-Fa-f]{8}$' -or $Values.Count -eq 0) { return '' }
    foreach ($key in $Values.Keys) { if ($key -cnotin @('m','v')) { return '' } }
    if ([string]$Values['m'] -match '^\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$') { return 'WARNING' }
    return ''
}

function Get-SigmaRegistryAlerts {
    $alerts = @()
    foreach ($sid in (Get-UserHives)) {
        $software = $null
        try { $software = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software") } catch {}
        if (-not $software) { continue }
        try {
            foreach ($name in $software.GetSubKeyNames()) {
                if ($name -notmatch '^[0-9A-Fa-f]{8}$') { continue }
                $key = $null
                try { $key = $software.OpenSubKey($name) } catch {}
                if (-not $key) { continue }
                $values = @{}
                foreach ($value in $key.GetValueNames()) { $values[$value] = $key.GetValue($value) }
                $key.Close()
                $level = Get-SigmaKeyFinding -Name $name -Values $values
                if (-not $level) { continue }
                $running = $false
                if ([string]$values['m'] -match '^[0-9A-Fa-f-]{36}$') {
                    try { $mutex = [Threading.Mutex]::OpenExisting("Local\$($values['m'])"); $running = $true; $mutex.Dispose() }
                    catch [UnauthorizedAccessException] { $running = $true }
                    catch {}
                }
                $version = ''
                if ($values['v'] -is [int]) { $version = " (version $([int]$values['v'] -shr 16).$(([int]$values['v'] -shr 8) -band 255).$([int]$values['v'] -band 255))" }
                if ($running) { $alerts += "FAILURE: Sigma / Spectre cheat is RUNNING now$version; its lock is active [HKCU\Software\$name]" }
                elseif ($level -eq 'FAILURE') { $alerts += "FAILURE: Sigma / Spectre cheat was used on this Windows account$version [HKCU\Software\$name]" }
                else { $alerts += "WARNING: Registry key built like the one the Sigma / Spectre cheat uses [HKCU\Software\$name]" }
            }
        } catch {} finally { $software.Close() }
    }
    return $alerts
}

function Get-SignInNameLevel {
    param([string]$Name)
    if ($Name -match '(?i)(^|[:=])7B3D4F2A-Auth$') { return 'FAILURE' }
    if ($Name -cmatch '(^|[:=])[0-9A-F]{8}-Auth$') { return 'WARNING' }
    return ''
}

function Get-SigmaHistoryLevel {
    param([string]$Leaf)
    if ($Leaf -match '^(?i)(sigma|spectre)\.exe\.(old|new|new\.tmp)$' -or $Leaf -ieq '7B3D4F2A.dat') { return 'FAILURE' }
    if ($Leaf -match '^(?i)(sigma|spectre)\.exe$') { return 'WARNING' }
    return ''
}

function Get-SigmaTraceAlerts {
    $alerts = @(Invoke-CheckPart 'Registry traces of the Sigma / Spectre cheat' { Get-SigmaRegistryAlerts })
    $alerts += @(Invoke-CheckPart 'Windows of the Sigma / Spectre cheat' {
        foreach ($window in @([RoR.FamilyScan]::FindWindows())) {
            $parts = ([string]$window) -split '\|', 2
            if ($parts.Count -ne 2) { continue }
            $owner = 'unknown program'
            try { $owner = (Get-Process -Id ([int]$parts[0]) -ErrorAction Stop).ProcessName } catch {}
            $level = if ($parts[1] -ceq '_WC_A3E7B1') { 'FAILURE' } else { 'WARNING' }
            "${level}: Window built like the Sigma / Spectre menu is open: $owner (PID $($parts[0])) [$($parts[1])]"
        }
    })
    $alerts += @(Invoke-CheckPart 'Saved Windows sign-ins' {
        $names = [RoR.FamilyScan]::SavedSignInNames()
        if ($null -eq $names) { 'INFO: Saved Windows sign-in names could not be read' }
        foreach ($name in @($names)) {
            $level = Get-SignInNameLevel -Name ([string]$name)
            if ($level -eq 'FAILURE') { "FAILURE: Saved sign-in of the Sigma / Spectre cheat found [$name]" }
            elseif ($level) { "WARNING: Saved sign-in named like the one of the Sigma / Spectre cheat [$name]" }
        }
    })
    try {
        foreach ($entry in @(Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry -Unique)) {
            if ([string]$entry -match '(?i)(^|\.)spectre\.onl$') { $alerts += "FAILURE: This PC contacted the server of the Sigma / Spectre cheat [$entry]" }
        }
    } catch {}
    return @($alerts | Select-Object -Unique)
}

function Get-ProgramFileAlerts {
    param([string[]]$Lines)
    $alerts = @()
    foreach ($line in $Lines) {
        if ($line -like 'MATCH|*' -or $line -like 'REVIEW|*') {
            $parts = $line -split '\|', 3
            if ($parts[0] -eq 'MATCH') { $alerts += "FAILURE: Sigma / Spectre cheat file found: $($parts[2]) [$($parts[1])]" }
            else { $alerts += "WARNING: File shares unusual parts with the Sigma / Spectre cheat: $($parts[2]) [$($parts[1])]" }
        } elseif ($line -like "TRAITS`t*") {
            $parts = $line -split "`t"
            if ($alerts | Where-Object { $_ -like "*$($parts[1])*" }) { continue }
            $verdict = ConvertTo-StealthAssessment -Traits @($parts | Select-Object -Skip 2)
            if (-not $verdict.Level -or -not (Test-ProgramNeedsScan -Path $parts[1])) { continue }
            $alerts += "$($verdict.Level): Unsigned program file is built like a cheat ($($verdict.Facts.Count) signs): $($parts[1])`n  |-> $($verdict.Facts -join "`n  |-> ")"
        } elseif ($line -like 'DISGUISED|*') {
            $parts = $line -split '\|', 3
            $alerts += "WARNING: Program disguised as a $($parts[1]) file: $($parts[2])"
        } elseif ($line -like 'STATS|*|PARTIAL') {
            $parts = $line -split '\|'
            $alerts += "INFO: Program file search incomplete, time limit reached ($($parts[1]) read, $($parts[2]) left out)"
        }
    }
    return $alerts
}

function Get-SigmaFamilyAlerts {
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Sigma / Spectre check unavailable; its scanner did not load') }
    $alerts = @(Get-SigmaTraceAlerts)
    foreach ($name in @('Spectre','GameLauncher')) {
        $file = Join-Path $env:LOCALAPPDATA "$name\cache.dat"
        if (Test-Path -LiteralPath $file -PathType Leaf) { $alerts += "WARNING: Settings file of an older Sigma / Spectre version may be present: $file (name match only)" }
    }
    $alerts += @(Invoke-CheckPart 'Run history for the Sigma / Spectre check' { Get-SigmaHistoryAlerts })
    $alerts += @(Invoke-CheckPart 'Program files for the Sigma / Spectre check' { Get-SigmaFileAlerts })
    if (@($alerts | Where-Object { $_ -notlike 'INFO*' }).Count -eq 0) { $alerts = @('SUCCESS: No trace of the Sigma / Spectre cheat or of files built like it') + $alerts }
    return @($alerts | Select-Object -Unique)
}

function Get-SigmaHistoryAlerts {
    $alerts = @()
    $history = @(Get-RunHistory)
    $seen = @{}
    foreach ($item in $history) {
        if (Test-OwnTestProgram -Path $item.Path) { continue }
        $leaf = ($item.Path -split '\\')[-1]
        $exists = $false
        try { $exists = Test-Path -LiteralPath $item.Path -PathType Leaf -ErrorAction Stop } catch {}
        if ($seen.ContainsKey($item.Path)) { continue }
        $seen[$item.Path] = $true
        $level = Get-SigmaHistoryLevel -Leaf $leaf
        if ($exists) {
            if ((Test-UntrustedUserProgramPath -Path $item.Path) -or $level) {
                $result = [RoR.FamilyScan]::CheckFile($item.Path)
                if ($result -like 'MATCH|*') { $alerts += "FAILURE: Sigma / Spectre cheat file was run on this PC: $($item.Path) [$(($result -split '\|', 2)[1])]" }
            }
        } elseif ($level) {
            $when = if ($item.Time) { " at $($item.Time.ToString('yyyy-MM-dd HH:mm'))" } else { '' }
            $alerts += "WARNING: A program with the name the Sigma / Spectre cheat gives itself was run$when and its file is gone: $($item.Path) ($($item.Source); name match only)"
        }
    }
    foreach ($record in @(Get-RenameRecords)) {
        $level = Get-SigmaHistoryLevel -Leaf $record.New
        if ($record.Kind -eq 'TRACE') { $alerts += "FAILURE: Update files of the Sigma / Spectre cheat in the drive history at $($record.Time.ToString('yyyy-MM-dd HH:mm')): $($record.Path)" }
        elseif ($level) { $alerts += "WARNING: Program $($record.Old) was renamed to $($record.New) at $($record.Time.ToString('yyyy-MM-dd HH:mm')), as the Sigma / Spectre cheat does on first start: $($record.Path)" }
    }
    return $alerts
}

function Get-SigmaFileAlerts {
    $roots = @()
    foreach ($folder in @(Get-UserFolders)) { $roots += "8|$folder" }
    foreach ($folder in @($env:TEMP,$env:LOCALAPPDATA,$env:APPDATA,$env:ProgramData)) { if ($folder) { $roots += "5|$folder" } }
    if ($env:PUBLIC) { $roots += "5|$env:PUBLIC" }
    try { foreach ($drive in [IO.DriveInfo]::GetDrives()) { if ($drive.IsReady -and [string]$drive.DriveType -in @('Fixed','Removable')) { $roots += "3|$($drive.RootDirectory.FullName)" } } } catch {}
    return @(Get-ProgramFileAlerts -Lines ([RoR.FamilyScan]::CheckFolders($roots, 45000)))
}

function Get-RenameRecords {
    param([string[]]$Records)
    if (-not $PSBoundParameters.ContainsKey('Records')) {
        try { $Records = @([RoR.FastEntropy]::GetUsnRenameRecords()) } catch { $Records = @() }
    }
    foreach ($record in $Records) {
        $parts = ([string]$record) -split '\|', 5
        if ($parts.Count -ne 5) { continue }
        [long]$ticks = 0; [void][long]::TryParse($parts[3], [ref]$ticks)
        [pscustomobject]@{ Kind = $parts[0]; Old = $parts[1]; New = $parts[2]; Time = [DateTime]::new($ticks); Path = $parts[4] }
    }
}

function ConvertFrom-PcaLine {
    param([string]$Line)
    $clean = $Line.Trim([char]0,[char]0xFEFF,' ')
    if ($clean -notmatch '^([A-Za-z]:\\[^|]+)\|(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?)') { return $null }
    $path = $matches[1]; $stamp = $matches[2]
    $time = [DateTime]::MinValue
    $style = [Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTime]::TryParse($stamp, [Globalization.CultureInfo]::InvariantCulture, $style, [ref]$time)) { $time = $null }
    return [pscustomobject]@{ Path = $path; Time = $time; Source = 'Windows compatibility log' }
}

function ConvertFrom-Rot13 {
    param([string]$Text)
    $out = New-Object Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $n = [int]$ch
        if (($n -ge 65 -and $n -le 90)) { $n = 65 + (($n - 65 + 13) % 26) } elseif ($n -ge 97 -and $n -le 122) { $n = 97 + (($n - 97 + 13) % 26) }
        [void]$out.Append([char]$n)
    }
    return $out.ToString()
}

function Get-RunHistory {
    $items = @()
    try {
        $log = Join-Path $env:SystemRoot 'appcompat\pca\PcaAppLaunchDic.txt'
        if (Test-Path -LiteralPath $log) { foreach ($line in [IO.File]::ReadAllLines($log)) { $item = ConvertFrom-PcaLine -Line $line; if ($item) { $items += $item } } }
    } catch {}
    foreach ($sid in (Get-UserHives)) {
        foreach ($source in @(
            @("$sid\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", '^([A-Za-z]:\\.+)$', 'Windows compatibility list'),
            @("${sid}_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", '^([A-Za-z]:\\.+)\.(FriendlyAppName|ApplicationCompany)$', 'Windows program name list'))) {
            try {
                $key = [Microsoft.Win32.Registry]::Users.OpenSubKey($source[0])
                if (-not $key) { continue }
                foreach ($name in $key.GetValueNames()) { if ($name -match $source[1]) { $items += [pscustomobject]@{ Path = $matches[1]; Time = $null; Source = $source[2] } } }
                $key.Close()
            } catch {}
        }
        try {
            $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count")
            if ($key) {
                foreach ($name in $key.GetValueNames()) {
                    $path = ConvertFrom-Rot13 -Text $name
                    if ($path -notmatch '^[A-Za-z]:\\.+\.[A-Za-z0-9]{2,4}$') { continue }
                    $time = $null
                    $data = $key.GetValue($name)
                    if ($data -is [byte[]] -and $data.Length -ge 68) { $ticks = [BitConverter]::ToInt64($data, 60); if ($ticks -gt 0) { try { $time = [DateTime]::FromFileTime($ticks) } catch {} } }
                    $items += [pscustomobject]@{ Path = $path; Time = $time; Source = 'Windows start history' }
                }
                $key.Close()
            }
        } catch {}
    }
    try { foreach ($entry in @(Get-BamEntries)) { if ($entry.Path) { $items += [pscustomobject]@{ Path = [string]$entry.Path; Time = $entry.Time; Source = 'execution history' } } } } catch {}
    return @($items | Where-Object { $_.Path -match '(?i)\.(exe|scr|com|bat|cmd)$' })
}

function Get-RunHistoryAlerts {
    param([object[]]$Items,[datetime]$Logon = (Get-LogonTime))
    if (-not $PSBoundParameters.ContainsKey('Items')) { $Items = @(Get-RunHistory) }
    if ($Items.Count -eq 0) { return @('WARNING: No run history could be read; it may have been cleared') }
    $alerts = @(); $gone = @(); $seen = @{}
    foreach ($item in @($Items | Sort-Object @{ Expression = { $null -eq $_.Time } }, @{ Expression = { $_.Time }; Descending = $true })) {
        if ($seen.ContainsKey($item.Path)) { continue }
        $seen[$item.Path] = $true
        $when = if ($item.Time) { " at $($item.Time.ToString('yyyy-MM-dd HH:mm'))" } else { '' }
        $kw = Get-MatchedCheatKeyword -Text $item.Path
        if ($kw -and $item.Source -eq 'execution history') { continue }
        if ($kw) { $alerts += "$(Get-CheatKeywordLevel $kw): Program with a cheat name was run$when [$kw]: $($item.Path) ($($item.Source))"; continue }
        if ($item.Path -notmatch '(?i)\\(Downloads|Desktop|Documents)\\' -or (Test-Path -LiteralPath $item.Path)) { continue }
        if ($item.Time -and $item.Time -ge $Logon) { $alerts += "WARNING: Program was run$when and its file is gone since: $($item.Path)" }
        else { $gone += "INFO: Program was run$when and its file is no longer there: $($item.Path)" }
    }
    $alerts += @($gone | Select-Object -First 10)
    if ($gone.Count -gt 10) { $alerts += "INFO: ... and $($gone.Count - 10) more" }
    if (@($alerts | Where-Object { $_ -notlike 'INFO*' }).Count -eq 0) { $alerts = @("SUCCESS: No cheat names in the Windows run history ($($seen.Count) programs)") + $alerts }
    return $alerts
}

function Get-HiddenProcessAlerts {
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Hidden-program check unavailable; its scanner did not load') }
    $ids = @()
    try { $ids = @(Get-CimInstance Win32_Process -Property ProcessId -OperationTimeoutSec 10 -ErrorAction Stop | ForEach-Object { [int]$_.ProcessId }) } catch {}
    $alerts = @()
    foreach ($line in @([RoR.StealthScan]::FindMissing([int[]]$ids))) {
        $parts = $line -split '\|', 3
        switch ($parts[0]) {
            'MISSING' { $alerts += "FAILURE: Running program is hidden from the Windows program list: PID $($parts[1]) -> $($parts[2])" }
            'SKIP'    { $alerts += "WARNING: Hidden-program check could not finish ($($parts[1]))" }
        }
    }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No running program is missing from the Windows program list' }
    return $alerts
}

function ConvertTo-ViewerFinding {
    param([string]$Label,[string[]]$Lines,[string[]]$CleanLines = @(),[switch]$Trap)
    $alerts = @(); $clean = @{}
    foreach ($line in $CleanLines) { $clean[$line] = $true }
    $hidden = @($Lines | Where-Object { $_ -like 'HIDES|*' } | ForEach-Object { ($_ -split '\|', 2)[1] } | Select-Object -Unique)
    $hides = if ($hidden.Count -gt 0) { " It hides: $($hidden -join ', ')" } else { '' }
    if ($Lines | Where-Object { $_ -like 'MARK|*' }) { $alerts += "FAILURE: Sigma / Spectre cheat is changing what $Label shows.$hides" }
    $hooked = @($Lines | Where-Object { $_ -like 'HOOK|*' } | ForEach-Object { ($_ -split '\|')[1] } | Select-Object -Unique)
    if ($hooked.Count -gt 0) { $alerts += "FAILURE: Another program changed how $Label reads the program list, so it can hide itself [$($hooked -join ', ')]" }
    foreach ($line in @($Lines | Where-Object { $_ -like 'CHANGED|*' -and -not $clean.ContainsKey($_) } | Select-Object -Unique -First 6)) {
        $parts = $line -split '\|'
        if ($script:ProcessListCalls -contains $parts[2]) { $alerts += "FAILURE: Another program changed how $Label reads the program list, so it can hide itself [$($parts[1]) $($parts[2])]" }
        elseif ($Trap) { $alerts += "WARNING: Windows code inside $Label was changed after it started [$($parts[1]) $($parts[2])]" }
    }
    if ($alerts.Count -eq 0) {
        $code = @($Lines | Where-Object { $_ -like 'CODE|*|1' -and -not $clean.ContainsKey($_) })
        if ($code.Count -gt 0) {
            if ($Trap) { $alerts += "FAILURE: Another program put its own code into $Label" } else { $alerts += "WARNING: Program code that belongs to no file is loaded in $Label" }
        } elseif ($Trap) {
            $large = @($Lines | Where-Object { $_ -like 'CODE|*' -and -not $clean.ContainsKey($_) -and [long](($_ -split '\|')[1]) -ge 8192 })
            if ($large.Count -gt 0) { $alerts += "WARNING: Another program added code to $Label only because of its name" }
        }
    }
    if ($Trap) {
        foreach ($line in @($Lines | Where-Object { $_ -like 'EXTRA|*' -and -not $clean.ContainsKey($_) } | Select-Object -Unique)) {
            $file = ($line -split '\|', 2)[1]
            if ((Get-CachedSignatureStatus -Path $file) -eq 'Valid') { $alerts += "INFO: Signed software adds a DLL to ${Label}: $file" }
            else { $alerts += "FAILURE: Another program loaded an unsigned DLL into ${Label}: $file" }
        }
    }
    return $alerts
}

function Get-ProcessViewerAlerts {
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Process-viewer check unavailable; its scanner did not load') }
    $alerts = @(); $checked = 0
    try { $programs = @(Get-ProgramList -IncludeWindows) } catch { return @('WARNING: Programs could not be listed for the process-viewer check') }
    foreach ($program in $programs) {
        $isViewer = $program.Name -match $script:ProcessViewerPattern -or $script:OwnViewerNames -contains $program.Name
        if (-not $isViewer -and $program.Path -and $program.Path -notlike "$env:SystemRoot\*") {
            $isViewer = (Get-FileIdentityText -Path $program.Path) -match '(?i)^(procexp|procmon|taskmgr|systeminformer|processhacker)'
        }
        if (-not $isViewer) { continue }
        $label = "$($program.Name) (PID $($program.Id))"
        $lines = @([RoR.FamilyScan]::CheckForeignCode($program.Id, $true)) + @([RoR.StealthScan]::ComparePrograms($program.Id, $PID, $false))
        if ($lines | Where-Object { $_ -like 'SKIP|no access*' }) { $alerts += "INFO: $label could not be inspected; it protects itself"; continue }
        $checked++
        $alerts += @(ConvertTo-ViewerFinding -Label $label -Lines $lines)
    }
    if ($alerts.Count -eq 0) { $alerts += if ($checked -gt 0) { "SUCCESS: $checked open process viewer(s) show the unchanged program list" } else { 'INFO: No process viewer is open' } }
    return $alerts
}

function Start-ViewerTrap {
    if ($script:TrapState) { return $false }
    if (-not (Initialize-StealthScanApi) -or -not [Environment]::Is64BitProcess) { return $false }
    $folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    $state = @{ Folder = $folder; Started = [Diagnostics.Stopwatch]::StartNew(); Decoys = @(); Clean = $null }
    try {
        [void][IO.Directory]::CreateDirectory($folder)
        $script:TrapFolders += (Split-Path -Leaf $folder)
        $source = Join-Path $env:SystemRoot 'System32\cmd.exe'
        foreach ($name in @(([Guid]::NewGuid().ToString('N').Substring(0, 9) + '.exe'),'procexp64.exe','Taskmgr.exe','SystemInformer.exe')) {
            $file = Join-Path $folder $name
            [IO.File]::Copy($source, $file)
            $info = New-Object Diagnostics.ProcessStartInfo
            $info.FileName = $file; $info.Arguments = '/d /q'; $info.WorkingDirectory = $folder
            $info.UseShellExecute = $false; $info.CreateNoWindow = $true
            $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true
            $process = [Diagnostics.Process]::Start($info)
            $script:TrapProcessIds[[int]$process.Id] = $true
            if (-not $state.Clean) { $state.Clean = $process } else { $state.Decoys += @{ Name = $name; Process = $process } }
        }
        $script:TrapState = $state
        return $true
    } catch {
        $script:TrapState = $state
        [void](Stop-ViewerTrap)
        return $false
    }
}

function Test-OwnTestProgram {
    param([string]$Path)
    foreach ($name in $script:TrapFolders) { if ($Path -match ('\\' + [regex]::Escape($name) + '\\[^\\]+$')) { return $true } }
    return $false
}

function Stop-ViewerTrap {
    $state = $script:TrapState
    $script:TrapState = $null
    if (-not $state) { return }
    foreach ($process in @($state.Clean) + @($state.Decoys | ForEach-Object { $_.Process })) {
        if (-not $process) { continue }
        $id = [int]$process.Id
        try { $process.StandardInput.Close() } catch {}
        try { if (-not $process.WaitForExit(1500)) { $process.Kill(); [void]$process.WaitForExit(1500) } } catch {}
        $script:TrapProcessIds.Remove($id)
        try { $process.Dispose() } catch {}
    }
    foreach ($attempt in 1..3) {
        try { [IO.Directory]::Delete($state.Folder, $true); break } catch { Start-Sleep -Milliseconds 200 }
    }
}

function Get-ViewerTrapResult {
    $state = $script:TrapState
    if (-not $state) { return @('INFO: Task Manager test skipped; the test programs could not be started') }
    $alerts = @(); $closed = @()
    $state.Clean.Refresh()
    if ($state.Clean.HasExited) { return @('INFO: Task Manager test inconclusive; the test programs were closed early') }
    $clean = @([RoR.FamilyScan]::CheckForeignCode($state.Clean.Id, $true))
    if ($clean | Where-Object { $_ -like 'SKIP|*' }) { return @('INFO: Task Manager test unavailable; the test programs could not be read') }
    foreach ($decoy in $state.Decoys) {
        $decoy.Process.Refresh()
        if ($decoy.Process.HasExited) { $closed += $decoy.Name; continue }
        $lines = @([RoR.FamilyScan]::CheckForeignCode($decoy.Process.Id, $true)) + @([RoR.StealthScan]::ComparePrograms($decoy.Process.Id, $state.Clean.Id, $true))
        $alerts += @(ConvertTo-ViewerFinding -Label "a test program named $($decoy.Name)" -Lines $lines -CleanLines $clean -Trap)
    }
    if ($closed.Count -gt 0) { $alerts += "WARNING: Something closes programs named $($closed -join ', '), so process viewers cannot stay open (an antivirus can also do this)" }
    return $alerts
}

function Get-ViewerTrapAlerts {
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Task Manager test unavailable; its scanner did not load') }
    $alerts = @()
    try {
        if (-not (Start-ViewerTrap)) { return @('INFO: Task Manager test skipped; the test programs could not be started') }
        foreach ($second in 1..4) {
            Start-Sleep -Seconds 2
            $alerts = @(Get-ViewerTrapResult)
            if ($alerts | Where-Object { $_ -like 'FAILURE*' }) { break }
        }
    } finally { Stop-ViewerTrap }
    if ($alerts.Count -eq 0) { $alerts += 'SUCCESS: No program tampers with Task Manager, Process Explorer or System Informer' }
    return $alerts
}

function Invoke-LiveViewerTrap {
    param([System.Collections.IDictionary]$Schedule,[long]$NowMilliseconds)
    if ($script:TrapState) {
        if ($script:TrapState.Started.ElapsedMilliseconds -lt 8000) { return @() }
        try { return @(Get-ViewerTrapResult | Where-Object { $_ -notlike 'INFO*' }) } finally { Stop-ViewerTrap }
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'ViewerTrap' -IntervalMilliseconds 300000 -NowMilliseconds $NowMilliseconds) { [void](Start-ViewerTrap) }
    return @()
}

function Get-WatcherAssessment {
    param([string]$Query,[string]$Owner,[bool]$Unsigned)
    if ($Query -notmatch '(?i)\bWin32_Process(StartTrace|StopTrace|Trace)?\b') { return $null }
    $who = if ($Owner) { $Owner } else { 'a program that has closed since' }
    if ($Unsigned) { return "WARNING: Unsigned program asks Windows to report every program that starts, which cheats use to hide from Task Manager in time: $who" }
    if ($Query -match "(?i)__InstanceCreationEvent\s+WITHIN\s+0?\.\d+\s.*'Win32_Process'") {
        return "WARNING: Checks for new programs several times a second, exactly as the Sigma / Spectre cheat does: $who"
    }
    return "INFO: Is told about new programs: $who"
}

function Get-ProcessWatchers {
    param([datetime]$Since)
    $found = @()
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WMI-Activity/Operational'; Id = 5860; StartTime = $Since } -MaxEvents 400 -ErrorAction Stop)
    foreach ($event in $events) {
        $values = @($event.Properties | ForEach-Object { [string]$_.Value })
        $query = @($values | Where-Object { $_ -match '(?i)^\s*select\s' } | Select-Object -First 1)
        $number = @($values | Where-Object { $_ -match '^\d{1,7}$' } | Select-Object -First 1)
        if ($query.Count -eq 0) { continue }
        $id = if ($number.Count -gt 0) { [int]$number[0] } else { 0 }
        if ($id -eq $PID) { continue }
        $found += [pscustomobject]@{ Query = $query[0]; Id = $id; Time = $event.TimeCreated }
    }
    return $found
}

function Get-ProcessWatcherAlerts {
    param([datetime]$Since = (Get-LogonTime))
    try { $watchers = @(Get-ProcessWatchers -Since $Since) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $watchers = @() }
        else { return @('INFO: List of programs that watch for new programs unavailable (Windows log could not be read)') }
    }
    $script:WatcherIds = @()
    $alerts = @()
    foreach ($watcher in $watchers) {
        $owner = ''; $unsigned = $false
        try {
            $process = Get-Process -Id $watcher.Id -ErrorAction Stop
            if ($process.StartTime -le $watcher.Time) {
                $owner = "$($process.ProcessName) (PID $($watcher.Id)) -> $($process.Path)"
                $unsigned = [bool]$process.Path -and (Test-ProgramNeedsScan -Path $process.Path)
            }
        } catch {}
        $line = Get-WatcherAssessment -Query $watcher.Query -Owner $owner -Unsigned $unsigned
        if (-not $line) { continue }
        if ($owner) { $script:WatcherIds += [string]$watcher.Id }
        $alerts += $line
    }
    $alerts = @($alerts | Select-Object -Unique)
    if (@($alerts | Where-Object { $_ -notlike 'INFO*' }).Count -eq 0) { $alerts = @('SUCCESS: No suspicious program is watching for new programs') + $alerts }
    return $alerts
}

function Invoke-StealthLiveChecks {
    param([System.Collections.IDictionary]$Schedule,[long]$NowMilliseconds,[string]$LogFile,[object[]]$Started = @())
    if (-not (Initialize-StealthScanApi)) { return }
    $lines = @()
    foreach ($program in $Started) {
        $path = [string]$program.ExecutablePath
        if (-not $path -or $script:TrapProcessIds.ContainsKey([int]$program.ProcessId)) { continue }
        if ($env:SystemRoot -and $path.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) -and (Get-CachedSignatureStatus -Path $path) -eq 'Valid') { continue }
        $result = [RoR.FamilyScan]::CheckFile($path)
        if ($result -like 'MATCH|*') { $lines += "FAILURE: Sigma / Spectre cheat was started: $($program.Name) (PID $($program.ProcessId)) -> $path [$(($result -split '\|', 2)[1])]" }
        elseif ((Get-SigmaHistoryLevel -Leaf ([string]$program.Name)) -and $result -notlike 'CLEAN|*') { $lines += "WARNING: Program with the name the Sigma / Spectre cheat gives itself was started: $path (name match only)" }
        $script:ProgramScanQueue[[int]$program.ProcessId] = $NowMilliseconds + 20000
    }
    $due = @($script:ProgramScanQueue.Keys | Where-Object { $script:ProgramScanQueue[$_] -le $NowMilliseconds })
    if ($due.Count -gt 0) {
        foreach ($id in $due) { $script:ProgramScanQueue.Remove($id) }
        $lines += @(Invoke-CheckPart 'New programs' { Get-StealthProgramAlerts -ProcessIds ([int[]]$due) -BudgetSeconds 5 -Watchers $script:WatcherIds })
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'StealthTraces' -IntervalMilliseconds 30000 -NowMilliseconds $NowMilliseconds) {
        $lines += @(Get-SigmaTraceAlerts)
        $lines += @(Invoke-CheckPart 'Open process viewers' { Get-ProcessViewerAlerts })
        $lines += @(Invoke-CheckPart 'Programs that watch for new programs' { Get-ProcessWatcherAlerts -Since $script:MonitorStartTime })
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'HiddenPrograms' -IntervalMilliseconds 60000 -NowMilliseconds $NowMilliseconds) { $lines += @(Invoke-CheckPart 'Hidden programs' { Get-HiddenProcessAlerts }) }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'StealthPrograms' -IntervalMilliseconds 180000 -NowMilliseconds $NowMilliseconds) {
        $lines += @(Invoke-CheckPart 'Unsigned programs' { Get-StealthProgramAlerts -BudgetSeconds 6 -Watchers $script:WatcherIds })
    }
    $lines += @(Invoke-CheckPart 'Task Manager test' { Invoke-LiveViewerTrap -Schedule $Schedule -NowMilliseconds $NowMilliseconds })
    Set-MonitorAreaState -Area 'Hidden Programs' -State 'RAN'
    foreach ($line in $lines) {
        if ($line -like 'SUCCESS*' -or $line -like 'INFO*') { continue }
        Write-MonitorAlertOnce -Category 'stealth' -Message $line -LogFile $LogFile
    }
}

$script:EnvironmentFolderNames = @('SystemRoot','windir','SystemDrive','ProgramFiles','ProgramFiles(x86)','ProgramData')
$script:PlantedDllPattern = '^(?i)(version|winmm|dxgi|d3d9|d3d11|d3d12|dinput8|dsound|winhttp|wininet|xinput1_[34]|xinput9_1_0|opengl32|dbghelp|userenv|iphlpapi|cryptbase|dwmapi|msimg32)\.dll$'
$script:KnownPublisherPattern = '(?i)(?:^|,\s*)(?:CN|O)="?(Microsoft (Corporation|Windows)|Google LLC|Mozilla Corporation|Valve( Corp\.?)?|Discord Inc\.?|NVIDIA Corporation|Advanced Micro Devices|Intel(\(R\))? Corporation|Intel Corporation|Roblox Corporation|Logitech|Razer|Corsair|SteelSeries|Spotify AB|Epic Games|Riot Games|Adobe|Apple Inc|Realtek|Dell|HP Inc|Lenovo|ASUSTeK|Micro-Star|GIGA-BYTE|Brave Software|Opera|Oracle|Amazon|Electronic Arts|Ubisoft|Blizzard|Hugh Bailey|OBS Project|Medal B\.?V|Overwolf|Zoom Video|Malwarebytes|Avast|AVG|Kaspersky|ESET|Bitdefender|Norton|NortonLifeLock|McAfee|Sophos|Avira)'
$script:RenamedRobloxIds = @()
$script:StartedPrograms = @{}
$script:StartTrackingReady = $false
$script:Step1ProcessSnapshot = $null
$script:LoadedFileResults = @{}

function Initialize-PulseApi {
    if ('RoR.Pulse' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
namespace RoR {
public static class Pulse {
    [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong time);
    static readonly object Gate = new object();
    static readonly List<string> Gaps = new List<string>();
    static Thread worker;
    static volatile bool stop;
    static long lastTick, lastBeat, limit, beatLimit;
    static bool beatReported;

    static double Awake() {
        try { ulong t; return QueryUnbiasedInterruptTime(out t) ? t / 10000000.0 : -1; } catch (Exception) { return -1; }
    }
    static double Seconds(long from, long to) { return (to - from) / (double)Stopwatch.Frequency; }

    public static void Start(int limitSeconds, int beatLimitSeconds) {
        lock (Gate) {
            if (worker != null) return;
            limit = limitSeconds; beatLimit = beatLimitSeconds; stop = false; beatReported = false;
            lastTick = Stopwatch.GetTimestamp(); lastBeat = lastTick;
            worker = new Thread(delegate() { try { Run(); } catch (Exception) { } });
            worker.IsBackground = true;
            worker.Priority = ThreadPriority.AboveNormal;
            worker.Start();
        }
    }

    static void Run() {
        double awake = Awake();
        while (!stop) {
            Thread.Sleep(1000);
            long now = Stopwatch.GetTimestamp();
            double awakeNow = Awake(), gap = Seconds(Interlocked.Read(ref lastTick), now);
            if (gap > limit) {
                bool slept = awake >= 0 && awakeNow >= 0 && gap - (awakeNow - awake) > gap / 2;
                lock (Gate) Gaps.Add((slept ? "SLEPT|" : "FROZEN|") + (int)gap + "|" + DateTime.Now.Ticks);
                Interlocked.Exchange(ref lastBeat, now);
            }
            awake = awakeNow;
            Interlocked.Exchange(ref lastTick, now);
            double silent = Seconds(Interlocked.Read(ref lastBeat), now);
            if (silent > beatLimit && !beatReported) { beatReported = true; lock (Gate) Gaps.Add("MAIN|" + (int)silent + "|" + DateTime.Now.Ticks); }
        }
    }

    public static string[] Beat() {
        long now = Stopwatch.GetTimestamp();
        Interlocked.Exchange(ref lastBeat, now);
        beatReported = false;
        lock (Gate) {
            if (worker != null && !stop && (!worker.IsAlive || Seconds(Interlocked.Read(ref lastTick), now) > limit + 30)) {
                Gaps.Add("WATCH|" + (int)Seconds(Interlocked.Read(ref lastTick), now) + "|" + DateTime.Now.Ticks);
                Interlocked.Exchange(ref lastTick, now);
            }
            string[] output = Gaps.ToArray();
            Gaps.Clear();
            return output;
        }
    }

    public static void Stop() { stop = true; lock (Gate) worker = null; }
}
}
'@ -ErrorAction Stop
    } catch {}
    return [bool]('RoR.Pulse' -as [type])
}

function Get-StartAlerts {
    $alerts = @()
    if ($script:CleanStart) { $alerts += 'SUCCESS: Started in a fresh window with the given command' }
    else { $alerts += 'WARNING: Not started with the given command (powershell -NoProfile -ExecutionPolicy Bypass -File ...); something else could have run in this window first' }
    foreach ($change in @($script:EnvironmentChanges)) {
        $parts = $change -split '\|', 3
        $level = if ($script:EnvironmentFolderNames -contains $parts[0]) { 'FAILURE' } else { 'WARNING' }
        $alerts += "${level}: The variable $($parts[0]) pointed to '$($parts[2])' instead of '$($parts[1])' when the script started; the real folder is used"
    }
    return $alerts
}

function Get-ProfileFolder {
    param([string]$Sid)
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid")
        if ($key) { return [string]$key.GetValue('ProfileImagePath') }
    } catch {}
    return ''
}

function Expand-UserFolder {
    param([string]$Raw,[string]$ProfilePath)
    if (-not $Raw) { return '' }
    if (-not $ProfilePath -and $Raw -match '%USERPROFILE%') { return '' }
    return ($Raw -ireplace '%USERPROFILE%', $ProfilePath.Replace('$', '$$')).TrimEnd('\')
}

function Get-UserFolders {
    param([string[]]$Kind = @('Downloads','Desktop','Documents'))
    $values = @{ Downloads = '{374DE290-123F-4565-9164-39C4925E467B}'; Desktop = 'Desktop'; Documents = 'Personal' }
    $folders = @()
    foreach ($name in $Kind) { if ($env:USERPROFILE) { $folders += Join-Path $env:USERPROFILE $name } }
    foreach ($sid in @(Get-UserHives)) {
        $home1 = Get-ProfileFolder -Sid $sid
        foreach ($name in $Kind) {
            if ($home1) { $folders += Join-Path $home1 $name }
            try {
                $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
                if ($key) { $folders += Expand-UserFolder -Raw ([string]$key.GetValue($values[$name], '', 'DoNotExpandEnvironmentNames')) -ProfilePath $home1 }
            } catch {}
        }
        if ($home1) {
            foreach ($cloud in @(Get-ChildItem -LiteralPath $home1 -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue)) {
                foreach ($name in $Kind) { $folders += Join-Path $cloud.FullName $name }
            }
        }
    }
    $seen = @{}
    return @(foreach ($folder in $folders) {
        if (-not $folder -or $seen.ContainsKey($folder)) { continue }
        $seen[$folder] = $true
        if (Test-Path -LiteralPath $folder -PathType Container) { $folder }
    })
}

function Get-PlayerAccountAlerts {
    $alerts = @()
    try {
        $mine = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sid = ''
        foreach ($shell in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -OperationTimeoutSec 10 -ErrorAction Stop)) {
            $owner = Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid -ErrorAction Stop
            if ($owner.Sid) { $sid = [string]$owner.Sid; if ($sid -eq $mine) { break } }
        }
        if (-not $sid) { return @('INFO: The account of the Windows desktop could not be read') }
        if ($sid -eq $mine) { return @("SUCCESS: Runs under the account of the Windows desktop") }
        $folder = Get-ProfileFolder -Sid $sid
        $alerts += "WARNING: The script runs under another Windows account than the desktop$(if ($folder) { " ($folder)" }); settings of the player's account may be missing from the checks"
        if ($folder -and (Test-Path -LiteralPath $folder -PathType Container)) {
            $env:USERPROFILE = $folder
            $env:LOCALAPPDATA = Join-Path $folder 'AppData\Local'
            $env:APPDATA = Join-Path $folder 'AppData\Roaming'
        }
    } catch { $alerts += 'INFO: The account of the Windows desktop could not be read' }
    return $alerts
}

function Get-MachineTypeFinding {
    param([string]$Maker,[string]$Model,[string]$Bios,[bool]$Remote)
    $text = "$Maker | $Model | $Bios"
    if ($text -match '(?i)\b(VMware|VirtualBox|innotek|QEMU|KVM|Parallels|Xen|Bochs|BHYVE)\b' -or ($Maker -match '^(?i)Microsoft' -and $Model -match '^(?i)Virtual Machine')) {
        "FAILURE: This is a virtual PC ($Maker $Model); the real PC was not checked"
    }
    if ($Remote) { 'FAILURE: This is a remote desktop session; the PC that the player sits at was not checked' }
}

function Get-RemoteProgramAlerts {
    param([object[]]$Programs)
    $seen = @{}
    foreach ($program in $Programs) {
        $text = "$($program.Name) | $(Get-FileIdentityText -Path ([string]$program.Path))"
        if ($text -notmatch '(?i)\b(anydesk|teamviewer|parsecd?|rustdesk|sunshine|splashtop|logmein|apollo game stream|remoting_host|dwagent|ultraviewer\w*|supremo|srserver|tightvnc|winvnc|ultravnc|tvnserver|realvnc|vncserver|aeroadmin|ammyy|moonlight)(?:svc|_?service|_desktop)?\b') { continue }
        $key = $matches[1].ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $level = if ([int]$program.Session -eq 0) { 'INFO' } else { 'WARNING' }
        "${level}: Remote-control or screen-sharing program running [$key]: $($program.Name) (PID $($program.Id)) -> $($program.Path)"
    }
}

function Get-MachineTypeAlerts {
    $alerts = @()
    try {
        $pc = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $bios = ''
        try { $b = Get-CimInstance Win32_BIOS -ErrorAction Stop; $bios = "$($b.Manufacturer) $($b.SMBIOSBIOSVersion)" } catch {}
        $remote = $false
        try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop; $remote = [bool][Windows.Forms.SystemInformation]::TerminalServerSession } catch {}
        $alerts += @(Get-MachineTypeFinding -Maker $pc.Manufacturer -Model $pc.Model -Bios $bios -Remote $remote)
        $alerts += "INFO: PC: $($pc.Manufacturer) $($pc.Model)"
    } catch { $alerts += 'WARNING: The type of PC could not be read' }
    try {
        $programs = @(Get-CimInstance Win32_Process -Property Name,ExecutablePath,ProcessId,SessionId -OperationTimeoutSec 10 -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Path = [string]$_.ExecutablePath; Id = [int]$_.ProcessId; Session = [int]$_.SessionId } })
        $alerts += @(Get-RemoteProgramAlerts -Programs $programs)
    } catch { $alerts += 'WARNING: Remote-control programs could not be looked for' }
    if (-not ($alerts | Where-Object { $_ -notlike 'INFO*' })) { $alerts = @('SUCCESS: A real PC, used directly') + $alerts }
    return $alerts
}

function Get-RenamedRobloxAlerts {
    param([object[]]$Programs)
    if (-not $PSBoundParameters.ContainsKey('Programs')) {
        try { $Programs = @(Get-ProgramList) } catch { return @('WARNING: Programs could not be listed for the Roblox name check') }
    }
    $alerts = @(); $script:RenamedRobloxIds = @()
    foreach ($program in $Programs) {
        $leaf = ($program.Path -split '\\')[-1]
        if ($program.Path -match '(?i)\\WindowsApps\\ROBLOXCORPORATION\.ROBLOX') {
            $alerts += "WARNING: The Microsoft Store version of Roblox is running (PID $($program.Id)); its memory and modules are not checked. Use the version from roblox.com"
            continue
        }
        if ($leaf -match '^(?i)(RobloxPlayerBeta|RobloxCrashHandler|RobloxPlayerLauncher|RobloxPlayerInstaller\w*|RobloxStudio\w*|Bloxstrap|Fishstrap)\.exe$') { continue }
        $identity = @((Get-FileIdentityText -Path $program.Path) -split ' \| ')
        $posing = @($identity | Where-Object { $_ -match '^(?i)(RobloxPlayerBeta(\.exe)?|Roblox|Roblox (Game )?Client)$' }).Count -gt 0
        $signer = Get-FileSignatureAssessment -Path $program.Path
        if ($signer.IsSigned -and $signer.Signer -match '(?i)(?:CN|O)="?Roblox Corporation') {
            $script:RenamedRobloxIds += [int]$program.Id
            $level = if ($leaf -ieq 'eurotrucks2.exe') { 'WARNING' } else { 'FAILURE' }
            $alerts += "${level}: Roblox is running under another name, so checks that look for RobloxPlayerBeta can miss it: $($program.Name) (PID $($program.Id)) -> $($program.Path)"
        } elseif ($posing) {
            $alerts += "FAILURE: Program pretends to be Roblox but is not signed by Roblox Corporation ($($signer.Status)): $($program.Name) (PID $($program.Id)) -> $($program.Path)"
        }
    }
    return $alerts
}

function Get-WindowsFolderProgramAlerts {
    param([object[]]$Programs)
    if (-not $PSBoundParameters.ContainsKey('Programs')) {
        try { $Programs = @(Get-ProgramList -IncludeWindows) } catch { return @('WARNING: Programs in the Windows folder could not be listed') }
    }
    $seen = @{}
    foreach ($program in $Programs) {
        $path = [string]$program.Path
        if (-not $path -or -not $env:SystemRoot -or -not $path.StartsWith("$($env:SystemRoot.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase) -or $seen.ContainsKey($path)) { continue }
        $seen[$path] = $true
        $status = Get-CachedSignatureStatus -Path $path
        if ($status -in @('NotSigned','HashMismatch','NotTrusted','UntrustedRoot')) {
            "WARNING: Program in the Windows folder is not validly signed ($status): $($program.Name) (PID $($program.Id)) -> $path"
        }
    }
}

function Get-ArchiveAlerts {
    param([object[]]$Archives,[int]$BudgetSeconds = 20)
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Archive check unavailable; its scanner did not load') }
    if (-not $PSBoundParameters.ContainsKey('Archives')) {
        $Archives = @()
        foreach ($folder in @(Get-UserFolders) + @($env:TEMP)) {
            if (-not $folder) { continue }
            $Archives += @(Get-ChildItem -LiteralPath $folder -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^(?i)\.(zip|rar|7z)$' -and -not [RoR.FamilyScan]::OnlyOnline($_) })
        }
        $Archives = @($Archives | Sort-Object FullName -Unique | Sort-Object LastWriteTime -Descending)
    }
    try { Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction Stop } catch { return @('WARNING: Archive check unavailable; Windows could not open .zip files') }
    $alerts = @(); $closed = @(); $read = 0; $left = 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($archive in $Archives) {
        if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { $left++; continue }
        if ($archive.Extension -ine '.zip') { $closed += $archive.Name; continue }
        $zip = $null; $locked = @()
        try {
            $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
            $read++
            foreach ($entry in $zip.Entries) {
                if ($entry.Length -lt 131072 -or $entry.Length -gt 104857600) { continue }
                if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { $left++; break }
                $named = $entry.FullName -match '(?i)\.(exe|scr|dll|sys)$'
                $head = New-Object byte[] 2; $stream = $null; $got = 0
                try { $stream = $entry.Open(); $got = $stream.Read($head, 0, 2) } catch { $got = 0 }
                if ($got -lt 2 -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) {
                    if ($stream) { $stream.Dispose() }
                    if ($named) { $locked += $entry.FullName }
                    continue
                }
                $memory = New-Object IO.MemoryStream
                try {
                    $memory.Write($head, 0, 2); $stream.CopyTo($memory)
                    $lines = [RoR.FamilyScan]::DataLines($memory.ToArray(), "$($archive.FullName) > $($entry.FullName)")
                    foreach ($line in @(Get-ProgramFileAlerts -Lines $lines)) {
                        if ($line -like 'FAILURE: Unsigned program*') { $line = 'WARNING: Program' + $line.Substring(25) }
                        $alerts += $line
                    }
                } catch { if ($named) { $locked += $entry.FullName } } finally { $stream.Dispose(); $memory.Dispose() }
            }
        } catch { $closed += $archive.Name } finally { if ($zip) { $zip.Dispose() } }
        if ($locked.Count -gt 0) { $alerts += "WARNING: Archive with a password holds a program: $($archive.FullName) > $($locked[0])" }
    }
    if (-not $alerts) { $alerts += "SUCCESS: No cheat program in $read .zip archive(s)" }
    if ($closed.Count -gt 0) { $alerts += "INFO: $($closed.Count) archive(s) cannot be opened by Windows and were not checked: $(($closed | Select-Object -First 8) -join ', ')" }
    if ($left -gt 0) { $alerts += "INFO: Archive check incomplete, time limit reached ($left left out)" }
    return $alerts
}

function Get-LoadedFileAlerts {
    param([string[]]$Lines,[int]$BudgetSeconds = 20)
    if (-not (Initialize-StealthScanApi)) { return @('WARNING: Loaded-file check unavailable; its scanner did not load') }
    if (-not $PSBoundParameters.ContainsKey('Lines')) { $Lines = [RoR.FamilyScan]::ListLoadedFiles([string]$env:SystemRoot, 10000) }
    $alerts = @(); $checked = 0; $left = 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $items = @(foreach ($line in $Lines) {
        $parts = $line -split "`t"
        if ($parts[0] -eq 'STATS' -or $parts.Count -lt 2 -or $parts[0] -match '(?i)\.exe$') { continue }
        [pscustomobject]@{ Path = $parts[0]; Users = $parts[1]; Own = [int](-not (Test-UntrustedUserProgramPath -Path $parts[0])) }
    })
    foreach ($item in @($items | Sort-Object Own)) {
        if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { $left++; continue }
        $checked++
        if ($script:LoadedFileResults.ContainsKey($item.Path)) { $alerts += $script:LoadedFileResults[$item.Path]; continue }
        $found = @()
        if ((Get-CachedSignatureStatus -Path $item.Path) -ne 'Valid') {
            $leaf = ($item.Path -split '\\')[-1]
            if ($leaf -match $script:PlantedDllPattern) { $found += "WARNING: DLL with the name of a Windows file was loaded from another folder: $($item.Path) in $($item.Users)" }
            $result = [RoR.FamilyScan]::CheckFile($item.Path)
            if ($result -like 'MATCH|*') { $found += "FAILURE: Sigma / Spectre cheat is RUNNING inside $($item.Users): $($item.Path) [$(($result -split '\|', 2)[1])]" }
            else {
                $verdict = ConvertTo-StealthAssessment -Traits @([RoR.StealthScan]::FileTraits($item.Path))
                if ($verdict.Level) { $found += "$($verdict.Level): Unsigned DLL built like a cheat ($($verdict.Facts.Count) signs) is loaded in $($item.Users): $($item.Path)`n  |-> $($verdict.Facts -join "`n  |-> ")" }
            }
        }
        $script:LoadedFileResults[$item.Path] = $found
        $alerts += $found
    }
    if (-not $alerts) { $alerts += "SUCCESS: No cheat behavior in $checked program file(s) loaded by running programs" }
    if ($left -gt 0) { $alerts += "INFO: $left loaded file(s) left out, time limit reached" }
    return $alerts
}

function Get-ScriptTextFinding {
    param([string]$Text)
    $memory = $Text -match '(?i)\bpymem\b|ReadProcessMemory|NtReadVirtualMemory|\bmemoryjs\b|\bJNA\b.*Kernel32'
    $roblox = $Text -match '(?i)RobloxPlayerBeta|WINDOWSCLIENT|(ahk_exe|WinActive|WinExist|WinActivate|FindWindow)[^\r\n]{0,40}Roblox'
    $screen = $Text -match '(?i)PixelSearch|PixelGetColor|ImageSearch|\bdxcam\b|\bbettercam\b|\bmss\b|ImageGrab|GetPixel\b|\bpyautogui\.(screenshot|locate|pixel)'
    $mouse = $Text -match '(?i)mouse_event|SendInput|MouseMove|DllCall\("mouse|\bpyautogui\.(move|click)|pydirectinput|\binterception\b|robotjs|serial\.Serial|\bkmbox\b|\bmakcu\b'
    $aim = $Text -match '(?i)aim[-_ ]?bot|aim[-_ ]?assist|silent[-_ ]?aim|trigger[-_ ]?bot|humanoidrootpart|\bultralytics\b|\bYOLO\b|\bonnxruntime\b'
    if ($memory -and ($roblox -or $aim)) { return 'FAILURE|reads the memory of Roblox' }
    if ($screen -and $mouse -and ($roblox -or $aim)) { return 'FAILURE|watches the screen and moves the mouse in Roblox' }
    if ($aim -and $mouse) { return 'WARNING|contains aiming code and moves the mouse' }
    if ($screen -and $mouse) { return 'WARNING|watches the screen and moves the mouse' }
    if ($roblox -and $mouse) { return 'WARNING|moves the mouse in Roblox' }
}

function Get-ScriptHostAlerts {
    param([object[]]$Programs)
    if (-not $PSBoundParameters.ContainsKey('Programs')) {
        try { $Programs = @(Get-CimInstance Win32_Process -Property Name,ExecutablePath,ProcessId,CommandLine -OperationTimeoutSec 10 -ErrorAction Stop) } catch { return @('WARNING: Running scripts could not be listed') }
    }
    $alerts = @(); $count = 0
    foreach ($program in $Programs) {
        if ([int]$program.ProcessId -eq $PID) { continue }
        $text = "$($program.Name) | $(Get-FileIdentityText -Path ([string]$program.ExecutablePath))"
        if ($text -notmatch '(?i)\b(pythonw?[\d.]*|autohotkey\w*|autoit\w*|lua\w*|javaw?|node|deno|bun|ruby|perl|wscript|cscript|powershell|pwsh)(\.exe)?\b') { continue }
        $count++
        $line = [string]$program.CommandLine
        $label = "$($program.Name) (PID $($program.ProcessId))"
        if ($line -match '(?i)\s[-/]e(c|nc\w*)?\s+[A-Za-z0-9+/=]{40,}') { $alerts += "WARNING: PowerShell runs a hidden (encoded) command: $label" }
        foreach ($match in [regex]::Matches($line, '(?i)"([^"]+\.(?:pyw?|ahk|au3|a3x|lua|js|vbs|ps1|rb|pl))"|(\S+\.(?:pyw?|ahk|au3|a3x|lua|js|vbs|ps1|rb|pl))(?=\s|$)')) {
            $file = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[2].Value }
            if ($PSCommandPath -and $file -ieq $PSCommandPath) { continue }
            $body = $null
            try { $info = New-Object IO.FileInfo $file; if ($info.Exists -and $info.Length -le 4194304) { $body = [IO.File]::ReadAllText($info.FullName) } } catch {}
            if ($null -eq $body) { $alerts += "INFO: Script running in $label could not be read: $file"; continue }
            $finding = Get-ScriptTextFinding -Text $body
            if ($finding) {
                $parts = $finding -split '\|', 2
                if ($body.Length -gt 1048576) { $parts[0] = 'WARNING' }
                $alerts += "$($parts[0]): Script $($parts[1]): $file in $label"
            }
        }
    }
    if (-not ($alerts | Where-Object { $_ -notlike 'INFO*' })) { $alerts = @("SUCCESS: No cheat code in $count running script program(s)") + $alerts }
    return @($alerts | Select-Object -Unique)
}

function Get-SettingsFileAlerts {
    if (-not ('RoR.FastEntropy' -as [type])) { return @('WARNING: Settings check unavailable; the file scanner did not load') }
    $roots = @(foreach ($folder in @(Get-UserFolders) + @($env:LOCALAPPDATA,$env:APPDATA,$env:ProgramData,$env:TEMP)) { if ($folder) { "4|$folder" } })
    if ($env:SystemDrive) { $roots += "2|$env:SystemDrive\" }
    foreach ($hit in @([RoR.FastEntropy]::FindSettings($roots, 12000))) {
        $parts = $hit -split '\|', 2
        "WARNING: Settings file with cheat features [$($parts[0])]: $($parts[1])"
    }
}

function Get-ClosedProgramFinding {
    param([string]$Name,[string]$Path,[string]$When)
    if (-not (Test-UntrustedUserProgramPath -Path $Path) -or (Test-OwnTestProgram -Path $Path) -or $script:OwnViewerNames -contains $Name) { return }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "WARNING: Program was closed $When and its file is gone: $Path" }
    $status = Get-CachedSignatureStatus -Path $Path
    if ($status -eq 'Valid') { return }
    $traits = @()
    if (Initialize-StealthScanApi) {
        $result = [RoR.FamilyScan]::CheckFile($Path)
        if ($result -like 'MATCH|*') { return "FAILURE: Sigma / Spectre cheat was closed ${When}: $Path [$(($result -split '\|', 2)[1])]" }
        $traits = @([RoR.StealthScan]::FileTraits($Path))
    }
    $verdict = ConvertTo-StealthAssessment -Traits $traits
    if ($verdict.Level) { return "$($verdict.Level): Unsigned program built like a cheat was closed ${When}: $Path`n  |-> $($verdict.Facts -join "`n  |-> ")" }
    return "WARNING: Unsigned program was closed ${When}: $Path"
}

function Get-ClosedProgramAlerts {
    param([System.Collections.IDictionary]$Before,[System.Collections.IDictionary]$After,[object[]]$History,[datetime]$Started)
    $alerts = @(); $seen = @{}; $running = @{}
    foreach ($id in @($After.Keys)) { if ($After[$id].Path) { $running[[string]$After[$id].Path] = $true } }
    foreach ($id in @($Before.Keys)) {
        $item = $Before[$id]
        if ($After.Contains($id) -or -not $item.Path -or $running.ContainsKey([string]$item.Path) -or $seen.ContainsKey([string]$item.Path)) { continue }
        $seen[[string]$item.Path] = $true
        $alerts += @(Get-ClosedProgramFinding -Name $item.Name -Path $item.Path -When 'while Step 1 was running')
    }
    foreach ($entry in $History) {
        $path = [string]$entry.Path
        if (-not $path -or -not $entry.Time -or $entry.Time -lt $Started.AddMinutes(-20) -or $running.ContainsKey($path) -or $seen.ContainsKey($path)) { continue }
        $seen[$path] = $true
        $alerts += @(Get-ClosedProgramFinding -Name $entry.Leaf -Path $path -When "around $($entry.Time.ToString('HH:mm')), shortly before or during the check")
    }
    if (-not $alerts) { $alerts += 'SUCCESS: No unsigned program was closed shortly before or during Step 1' }
    return $alerts
}

function Start-ProgramTracking {
    try {
        Get-EventSubscriber -SourceIdentifier RoRProcessStart -ErrorAction SilentlyContinue | Unregister-Event -Force -ErrorAction SilentlyContinue
        Register-WmiEvent -Query 'SELECT ProcessID, ProcessName FROM Win32_ProcessStartTrace' -SourceIdentifier RoRProcessStart -ErrorAction Stop | Out-Null
        $script:StartTrackingReady = $true
    } catch { $script:StartTrackingReady = $false }
    return $script:StartTrackingReady
}

function Stop-ProgramTracking {
    if (-not $script:StartTrackingReady) { return }
    Get-EventSubscriber -SourceIdentifier RoRProcessStart -ErrorAction SilentlyContinue | Unregister-Event -Force -ErrorAction SilentlyContinue
    Get-Event -SourceIdentifier RoRProcessStart -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
    $script:StartTrackingReady = $false
}

function Read-ProgramStarts {
    param([long]$NowMilliseconds)
    if (-not $script:StartTrackingReady) { return }
    foreach ($event1 in @(Get-Event -SourceIdentifier RoRProcessStart -ErrorAction SilentlyContinue)) {
        try {
            $data = $event1.SourceEventArgs.NewEvent
            $id = [int]$data.ProcessID; $path = ''
            if (-not $script:TrapProcessIds.ContainsKey($id)) {
                try { if ('RoR.ExternalScan' -as [type]) { $path = [string][RoR.ExternalScan]::GetNativeProcessPath($id) } } catch {}
                if ($path -like '\Device\*') { $path = [string](Convert-DevicePathToDosPath -RawPath $path) }
                $script:StartedPrograms["$id|$NowMilliseconds"] = @{ Name = [string]$data.ProcessName; Id = $id; Path = $path; At = $NowMilliseconds; Time = $event1.TimeGenerated }
            }
        } catch {}
        Remove-Event -EventIdentifier $event1.EventIdentifier -ErrorAction SilentlyContinue
    }
}

function Get-BriefProgramAlerts {
    param([long]$NowMilliseconds,[System.Collections.IDictionary]$Running,[object[]]$History)
    $alerts = @()
    foreach ($key in @($script:StartedPrograms.Keys)) {
        $item = $script:StartedPrograms[$key]
        if ($NowMilliseconds - $item.At -lt 12000) { continue }
        $script:StartedPrograms.Remove($key)
        if ($Running.Contains([int]$item.Id)) { continue }
        $path = [string]$item.Path
        if (-not $path) {
            $match = @($History | Where-Object { $_.Path -and $_.Time -and $_.Time -ge $item.Time.AddMinutes(-1) -and ($_.Leaf -ieq $item.Name -or ($item.Name.Length -ge 14 -and $_.Leaf -like "$($item.Name)*")) } | Select-Object -First 1)
            if ($match.Count) { $path = [string]$match[0].Path }
        }
        $word = Get-MatchedCheatKeyword -Text "$($item.Name) $path"
        if ($word) { $alerts += "$(Get-CheatKeywordLevel $word): Program with a cheat's name ran for a moment [$word]: $(if ($path) { $path } else { $item.Name })"; continue }
        if ($path) { $alerts += @(Get-ClosedProgramFinding -Name $item.Name -Path $path -When 'moments after it started') }
    }
    return $alerts
}

function ConvertTo-PulseAlert {
    param([string]$Record)
    $parts = $Record -split '\|'
    if ($parts.Count -ne 3) { return }
    $until = (New-Object DateTime ([long]$parts[2])).ToString('HH:mm:ss')
    switch ($parts[0]) {
        'FROZEN' { "FAILURE: The monitor stood still for $($parts[1]) seconds until $until; it was paused, so nothing was checked in that time" }
        'SLEPT'  { "WARNING: The PC slept for $($parts[1]) seconds until $until; nothing was checked in that time" }
        'MAIN'   { "WARNING: The checks have not moved for $($parts[1]) seconds at $until; they are very slow or were paused" }
        'WATCH'  { "FAILURE: The part that notices a paused monitor was itself stopped (noticed at $until)" }
    }
}

function Invoke-HardeningLiveChecks {
    param([System.Collections.IDictionary]$Schedule,[long]$NowMilliseconds,[string]$LogFile,[System.Collections.IDictionary]$Running)
    $lines = @()
    if ($script:StartTrackingReady -and $script:StartedPrograms.Count -gt 0 -and (Test-LiveScanDue -Schedule $Schedule -Name 'BriefPrograms' -IntervalMilliseconds 10000 -NowMilliseconds $NowMilliseconds)) {
        $lines += @(Invoke-CheckPart 'Short-lived programs' { Get-BriefProgramAlerts -NowMilliseconds $NowMilliseconds -Running $Running -History @(Get-BamEntries) })
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'RunningScripts' -IntervalMilliseconds 45000 -NowMilliseconds $NowMilliseconds) {
        $lines += @(Invoke-CheckPart 'Running scripts' { Get-ScriptHostAlerts })
        $lines += @(Invoke-CheckPart 'Roblox name' { Get-RenamedRobloxAlerts })
    }
    if (Test-LiveScanDue -Schedule $Schedule -Name 'LoadedFiles' -IntervalMilliseconds 150000 -NowMilliseconds $NowMilliseconds) {
        $lines += @(Invoke-CheckPart 'Loaded DLL files' { Get-LoadedFileAlerts -BudgetSeconds 5 })
    }
    foreach ($line in $lines) {
        if ($line -like 'SUCCESS*' -or $line -like 'INFO*') { continue }
        Write-MonitorAlertOnce -Category 'stealth' -Message $line -LogFile $LogFile
    }
}

function Get-ScriptCode {
    if (-not $PSCommandPath -or -not (Test-Path -LiteralPath $PSCommandPath)) { return 'unavailable (not started from a file)' }
    try { return (Get-ReportCode -Path $PSCommandPath) } catch { return 'unavailable' }
}

function Get-ReportCode {
    param([string]$Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '') } finally { $sha.Dispose() }
    return (($hash.Substring(0, 24) -split '(.{4})' | Where-Object { $_ }) -join '-')
}

function Show-ReportCode {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { Write-Host '  [WARN] The report could not be saved.' -ForegroundColor Yellow; return }
    Write-Host "  Report saved: $Path" -ForegroundColor Gray
    Write-Host '  Report code:  ' -NoNewline -ForegroundColor White
    Write-Host (Get-ReportCode -Path $Path) -ForegroundColor Green
    Write-Host '  Keep this code visible on the recording. It changes if the report is edited.' -ForegroundColor Yellow
}

function Test-ScriptEncodingLimit {
    param([string]$Path)
    if ($Path -notmatch '(?i)\.(ps1|psm1|psd1|ps1xml|cdxml)$') { return $false }
    try {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ([Text.Encoding]::ASCII.GetString($bytes) -notmatch '# SIG # Begin signature block') { return $false }
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            try { [void](New-Object Text.UTF8Encoding($false, $true)).GetString($bytes); return $false } catch { return $true }
        }
        foreach ($b in $bytes) { if ($b -gt 127) { return $true } }
    } catch {}
    return $false
}

$script:BaselineBamKeys = @{}
$script:BaselinePrefetchFiles = @{}
$script:MainLoopFailureWarned = @{}

function Get-AlertSetSummary {
    param([string[]]$Lines)

    $s = @{ Fail = 0; Warn = 0; Info = 0; Pass = 0 }
    foreach ($line in @($Lines)) {
        if ($line -like 'FAILURE*')     { $s.Fail++ }
        elseif ($line -like 'WARNING*') { $s.Warn++ }
        elseif ($line -like 'INFO*')    { $s.Info++ }
        elseif ($line -like 'SUCCESS*') { $s.Pass++ }
    }
    if ($s.Fail -gt 0)     { $s.Status = 'FAIL' }
    elseif ($s.Warn -gt 0) { $s.Status = 'WARN' }
    elseif ($s.Pass -gt 0) { $s.Status = 'PASS' }
    elseif ($s.Info -eq 0) { $s.Status = 'WARN'; $s.Warn = 1 }
    elseif (@($Lines | Where-Object { $_ -match '(?i)^INFO:.*\b(skipped|not running|unavailable|incomplete|inconclusive|could not|not found|requires)\b' }).Count -gt 0) { $s.Status = 'SKIP' }
    else                   { $s.Status = 'INFO' }
    return $s
}

function Get-TagColor {
    param([string]$Tag)
    switch ($Tag) {
        'PASS' { 'Green' }
        'FAIL' { 'Red' }
        'WARN' { 'Yellow' }
        'SKIP' { 'Magenta' }
        'INFO' { 'DarkGray' }
        default { 'Gray' }
    }
}

function Write-TaggedLine {
    param([string]$Line, [string]$Indent = '  ')

    $tag = 'NOTE'; $text = $Line
    if ($Line -match '(?s)^(SUCCESS|FAILURE|WARNING|INFO):\s*(.*)$') {
        $text = $matches[2]
        switch ($matches[1]) {
            'SUCCESS' { $tag = 'PASS' }
            'FAILURE' { $tag = 'FAIL' }
            'WARNING' { $tag = 'WARN' }
            'INFO'    { $tag = 'INFO' }
        }
    }
    Write-Host "$Indent[" -NoNewline
    Write-Host $tag -ForegroundColor (Get-TagColor $tag) -NoNewline
    Write-Host "] " -NoNewline
    Write-ConsoleFindingText -Text $text -Indent ($Indent + '       ') -Color Gray
}

function Write-Rule {
    param([int]$Width = 72, [string]$Color = 'DarkGray')
    Write-Host ('-' * $Width) -ForegroundColor $Color
}

function Write-Section {
    param($Title, $Lines)

    $summary = Get-AlertSetSummary -Lines @($Lines)
    Write-Host ''
    Write-Host '  ' -NoNewline
    Write-Host $Title -ForegroundColor Cyan -NoNewline
    Write-Host ' [' -NoNewline
    Write-Host $summary.Status -ForegroundColor (Get-TagColor $summary.Status) -NoNewline
    Write-Host ']' -NoNewline
    $counts = @()
    if ($summary.Fail) { $counts += "$($summary.Fail) fail" }
    if ($summary.Warn) { $counts += "$($summary.Warn) warn" }
    if ($counts.Count) { Write-Host ('  ' + ($counts -join '  ')) -ForegroundColor DarkGray }
    else { Write-Host '' }

    $previousHadDetails = $false
    $wroteFinding = $false
    foreach ($line in @($Lines)) {
        if ($Title -eq 'External / Overlay') {
            $line = ConvertTo-LiveMonitorMessage -Message $line
            if (!$line) { continue }
        }
        $hasDetails = $line -match '\r?\n'
        if ($wroteFinding -and ($hasDetails -or $previousHadDetails)) { Write-Host '' }
        Write-TaggedLine -Line $line -Indent '    '
        $wroteFinding = $true
        $previousHadDetails = $hasDetails
    }
}

function Write-StepHeader {
    param([string]$Text, [switch]$NoClear)
    if (-not $NoClear) { Clear-Host }
    Write-Host ''
    Write-Host "  Vultar & RoR v$($script:RoRVersion)" -ForegroundColor DarkGray -NoNewline
    Write-Host "   $Text" -ForegroundColor White
    Write-Rule
}

Write-StepHeader 'Step 1 of 3  -  System Check'
Write-Host ''

$script:ProgressWidth = 30

function Write-CheckProgress {
    param([int]$Done, [int]$Total, [string]$Text)

    $percent = 0
    if ($Total -gt 0) { $percent = [math]::Floor(($Done / $Total) * 100) }
    $filled = [math]::Floor(($percent / 100) * $script:ProgressWidth)
    $bar = ('#' * $filled) + ('.' * ($script:ProgressWidth - $filled))
    $line = "  [$bar] {0,3}%  {1}" -f $percent, $Text
    $width = 100
    try {
        if ([Console]::WindowWidth -gt 1) { $width = [Console]::WindowWidth - 1 }
    } catch {}
    if ($line.Length -gt $width) { $line = $line.Substring(0, $width) }
    Write-Host ("`r" + $line.PadRight($width)) -NoNewline
}

$script:SystemChecks = @(
    @{ Name = 'Run Environment';              Caption = 'Checking how the script is running'; Run = { Get-RunEnvironmentAlerts } },
    @{ Name = 'Player Account';               Caption = 'Checking whose Windows account this is'; Run = { $script:PlayerAccountAlerts } },
    @{ Name = 'PC & Remote Control';          Caption = 'Checking the PC and remote-control programs'; Run = { Get-MachineTypeAlerts } },
    @{ Name = 'PowerShell Modules';           Caption = 'Loading PowerShell modules';         Run = { Initialize-RoRModules } },
    @{ Name = 'CPU & GPU';                    Caption = 'Reading CPU and GPU';                Run = { Get-CpuGpuAlerts } },
    @{ Name = 'Roblox Client Version';        Caption = 'Checking Roblox version';            Run = { Get-RobloxVersionAlerts } },
    @{ Name = 'Session';                      Caption = 'Reading logon time and run history'; Run = { Get-SessionSummaryAlerts } },
    @{ Name = 'Windows Defender';             Caption = 'Checking Windows Defender';          Run = { Get-DefenderStep1Alerts } },
    @{ Name = 'Defender Exclusions';          Caption = 'Checking exclusions and allowed threats'; Run = { Get-ExclusionAlerts; Get-AllowedThreatAlerts } },
    @{ Name = 'Cheat Folders';                Caption = 'Looking for cheat and executor folders'; Run = { Get-CheatFolderAlerts } },
    @{ Name = 'Active Defender Threats';      Caption = 'Checking active Defender threats';   Run = { Get-ActiveDefenderThreatAlerts } },
    @{ Name = 'Defender History';             Caption = 'Reading Defender detection history'; Run = { Get-DefenderHistoryAlerts } },
    @{ Name = 'Clarity / Defender Integrity'; Caption = 'Checking Defender integrity';        Run = { Get-ClarityDetectionAlerts } },
    @{ Name = 'Memory Integrity (HVCI)';      Caption = 'Checking Memory Integrity';          Run = { Get-MemoryIntegrityAlerts } },
    @{ Name = 'CLR Profiler Hijack';          Caption = 'Checking .NET profiler environment'; Run = { Get-ClrHijackAlerts } },
    @{ Name = 'Native Syscall Hooks';         Caption = 'Auditing NTDLL syscall stubs';       Run = { Get-NtdllSyscallIntegrityAlerts } },
    @{ Name = 'OBS & App Tamper';             Caption = 'Auditing browsers, streaming & apps'; Run = { Get-StreamingProcessIntegrityAlerts } },
    @{ Name = 'Transparent Overlays';         Caption = 'Scanning topmost click-through windows'; Run = { Get-TransparentOverlayAlerts } },
    @{ Name = 'Process Explorer & Taskmgr';   Caption = 'Auditing Process Explorer & Taskmgr'; Run = { Get-TaskManagerIntegrityAlerts } },
    @{ Name = 'Test Signing';                 Caption = 'Checking boot configuration';        Run = { Get-TestSigningAlerts } },
    @{ Name = 'Kernel Drivers';               Caption = 'Checking loaded drivers';            Run = { Get-DriverSectionAlerts } },

    @{ Name = 'Input & DMA Devices';          Caption = 'Checking input drivers and PCIe';    Run = { Get-InputAndDmaDeviceAlerts } },
    @{ Name = 'PowerShell Module Integrity';  Caption = 'Verifying PowerShell modules';       Run = { @(Get-PowerShellHostIntegrityAlerts; Get-PowerShellModuleIntegrityAlerts) | Select-Object -Unique } },
    @{ Name = 'PowerShell Binary Integrity';  Caption = 'Verifying PowerShell binaries';      Run = { Get-PowerShellBinaryIntegrityAlerts } },
    @{ Name = 'Root Certificates';            Caption = 'Checking root certificates';         Run = { Get-RootCertificateAlerts } },
    @{ Name = 'Process Scan';                 Caption = 'Scanning processes';                 Run = { @(Get-ProcessScanAlerts; Get-UnsignedUserProgramAlerts; Get-WindowsFolderProgramAlerts; Get-DetachedDriveProcessAlerts) | Select-Object -Unique } },
    @{ Name = 'Memory & Macro Tools';         Caption = 'Looking for injectors and debuggers'; Run = { $toolAlerts = @(Get-MemoryToolAlerts); if ($toolAlerts.Count -eq 0) { 'SUCCESS: No injector, debugger or macro tool running' } else { $toolAlerts } } },
    @{ Name = 'External / Overlay';           Caption = 'Scanning external / overlay activity'; Run = { Get-ExternalCheatHits } },
    @{ Name = 'Roblox Installation';          Caption = 'Verifying the Roblox program files'; Run = { Get-RobloxInstallAlerts; Get-RenamedRobloxAlerts } },
    @{ Name = 'Roblox Modules';               Caption = 'Checking modules loaded in Roblox';  Run = { Get-RobloxModuleAlerts } },
    @{ Name = 'Roblox Memory Integrity';      Caption = 'Checking Roblox memory integrity';   Run = { Get-RobloxMemoryIntegrityAlerts } },
    @{ Name = 'Roblox Named Pipes';           Caption = 'Auditing named pipes';               Run = { Get-RobloxNamedPipeAlerts } },
    @{ Name = 'FastFlags (ClientAppSettings)';Caption = 'Auditing FastFlags';                 Run = { Get-FastFlagsAlerts } },
    @{ Name = 'Anti-Bypass & Network';        Caption = 'Checking network and hosts bypass';  Run = { Get-AntiBypassNetworkAlerts } },
    @{ Name = 'KeyAuth';                      Caption = 'Checking KeyAuth';                   Run = { Get-KeyAuthAlerts } },
    @{ Name = 'Suspicious Files';             Caption = 'Scanning for high-entropy binaries'; Run = { Get-SuspiciousHighEntropyFileAlerts; Get-SettingsFileAlerts } },
    @{ Name = 'Deleted Programs';             Caption = 'Reading recently deleted programs';  Run = { Get-DeletedProgramAlerts } },
    @{ Name = 'Sigma / Spectre Cheat';        Caption = 'Looking for the Sigma / Spectre cheat'; Run = { Get-SigmaFamilyAlerts } },
    @{ Name = 'Hidden Programs';              Caption = 'Looking for hidden programs';        Run = { Get-HiddenProcessAlerts; Get-ProcessViewerAlerts } },
    @{ Name = 'Task Manager Test';            Caption = 'Testing if something tampers with Task Manager'; Run = { Get-ViewerTrapAlerts } },
    @{ Name = 'Program Watchers';             Caption = 'Checking who watches for new programs'; Run = { Get-ProcessWatcherAlerts } },
    @{ Name = 'Stealth Programs';             Caption = 'Checking programs for cheat behavior'; Run = { Get-StealthProgramAlerts -Watchers $script:WatcherIds } },
    @{ Name = 'Loaded DLL Files';             Caption = 'Checking DLL files inside running programs'; Run = { Get-LoadedFileAlerts } },
    @{ Name = 'Running Scripts';              Caption = 'Reading scripts that are running';   Run = { Get-ScriptHostAlerts } },
    @{ Name = 'Archives';                     Caption = 'Looking inside .zip files';          Run = { Get-ArchiveAlerts } },
    @{ Name = 'Windows Run History';          Caption = 'Reading other Windows run history';  Run = { Get-RunHistoryAlerts } },
    @{ Name = 'Windhawk';                     Caption = 'Checking Windhawk';                  Run = { Get-WindhawkStep1Alerts } },
    @{ Name = 'Registry Markers';             Caption = 'Checking registry markers';          Run = { Get-RegistryMarkerAlerts } },
    @{ Name = 'NVIDIA ShadowPlay';            Caption = 'Checking NVIDIA ShadowPlay';         Run = { Get-NvidiaShadowPlayFtsAlerts } },
    @{ Name = 'Execution History (BAM/DAM)';  Caption = 'Reading execution history';          Run = { Get-BamHistoryAlerts } },
    @{ Name = 'BAM Service';                  Caption = 'Checking BAM service';               Run = { Get-BamServiceAlerts } },

    @{ Name = 'Prefetch Health';              Caption = 'Checking prefetch';                  Run = { Get-PrefetchHealthAlerts } },
    @{ Name = 'Artifact Cross-Check';         Caption = 'Cross-checking BAM vs prefetch';     Run = { Get-ArtifactCrossCheckAlerts } },
    @{ Name = 'USN Journal';                  Caption = 'Checking USN change journal';        Run = { Get-UsnJournalAlerts } },
    @{ Name = 'System Clock';                 Caption = 'Checking for clock changes';         Run = { Get-ClockChangeAlerts } },
    @{ Name = 'Command History';              Caption = 'Scanning command history';           Run = { Get-CommandHistoryAlerts } },
    @{ Name = 'Autorun / Persistence';        Caption = 'Checking autorun and persistence';   Run = { Get-PersistenceAlerts } },
    @{ Name = 'DNS Cache';                    Caption = 'Checking DNS cache';                 Run = { Get-DnsCacheAlerts } },
    @{ Name = 'USB History';                  Caption = 'Reading USB removal history';        Run = { Get-UsbHistoryAlerts } },
    @{ Name = 'Closed Programs';              Caption = 'Looking for programs that were just closed'; Run = { Get-ClosedProgramAlerts -Before $script:Step1ProcessSnapshot -After (Get-ProcessSnapshot) -History @(Get-BamEntries) -Started $step1Start } }
)

Write-Host '  Script code: ' -NoNewline -ForegroundColor White
Write-Host (Get-ScriptCode) -ForegroundColor Green
Write-Host "  Started:     $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" -ForegroundColor White
Write-Host ''
$script:PlayerAccountAlerts = @(Get-PlayerAccountAlerts)
if (@(Get-RobloxTargetIds).Count -eq 0) {
    Write-Host '  Roblox is not open. Open it and join a game now, so its memory and modules can be checked.' -ForegroundColor Yellow
    Write-Host '  Press Enter when you are in the game. Without Roblox those checks are marked as not checked.' -ForegroundColor Yellow
    try { while ([System.Console]::KeyAvailable) { [void][System.Console]::ReadKey($true) } } catch {}
    try { [void][System.Console]::ReadLine() } catch { [void](Read-Host) }
    if (@(Get-RobloxTargetIds).Count -eq 0) { Write-Host '  Roblox was not found. Continuing without the Roblox checks.' -ForegroundColor Magenta }
    Write-Host ''
}

$script:SystemCheckResults = @()
$checkTotal = $script:SystemChecks.Count
$checkDone = 0
$step1Start = Get-Date
$script:Step1ProcessSnapshot = Get-ProcessSnapshot

Write-CheckProgress -Done $checkDone -Total $checkTotal -Text 'Preparing process-inspection API...'
try {
    Start-StartupAuditSnapshot
    foreach ($check in $script:SystemChecks) {
        Write-CheckProgress -Done $checkDone -Total $checkTotal -Text "$($check.Caption)..."
        $lines = @()
        $checkTimer = [Diagnostics.Stopwatch]::StartNew()
        try {
            $lines = @(& $check.Run)
        } catch {
            $lines = @("WARNING: Check crashed ($($_.Exception.Message))")
        } finally {
            $checkTimer.Stop()
        }
        $duration = [math]::Round($checkTimer.Elapsed.TotalSeconds,1)
        $script:SystemCheckResults += @{ Name = $check.Name; Lines = $lines; Summary = (Get-AlertSetSummary -Lines $lines); DurationSeconds = $duration }
        $checkDone++
        Write-CheckProgress -Done $checkDone -Total $checkTotal -Text "$($check.Name) finished in $($duration)s"
    }
} finally {
    Stop-StartupAuditSnapshot
}
Write-CheckProgress -Done $checkTotal -Total $checkTotal -Text "Done in $([math]::Round(((Get-Date) - $step1Start).TotalSeconds))s"
Write-Host ''
Write-Host ''

$failCount = @($script:SystemCheckResults | Where-Object { $_.Summary.Status -eq 'FAIL' }).Count
$warnCount = @($script:SystemCheckResults | Where-Object { $_.Summary.Status -eq 'WARN' }).Count
$passCount = @($script:SystemCheckResults | Where-Object { $_.Summary.Status -eq 'PASS' }).Count
$notChecked = @($script:SystemCheckResults | Where-Object { $_.Summary.Status -eq 'SKIP' })
$notCheckedCount = $notChecked.Count
$judgedCount = $passCount + $warnCount + $failCount
$successRate = if ($judgedCount -gt 0) { [math]::Floor(($passCount / $judgedCount) * 100) } else { 0 }

Write-Host '  Summary' -ForegroundColor White
Write-Rule
foreach ($r in $script:SystemCheckResults) {
    $s = $r.Summary
    $counts = @()
    if ($s.Fail -gt 0) { $counts += "$($s.Fail) fail" }
    if ($s.Warn -gt 0) { $counts += "$($s.Warn) warn" }
    if ($s.Info -gt 0) { $counts += "$($s.Info) info" }
    $countText = ''
    if ($counts.Count -gt 0) { $countText = '  (' + ($counts -join ', ') + ')' }
    Write-Host ('  {0,-30} [' -f $r.Name) -NoNewline
    Write-Host $s.Status -ForegroundColor (Get-TagColor $s.Status) -NoNewline
    Write-Host ']' -NoNewline
    Write-Host ($countText + ('  {0:0.0}s' -f $r.DurationSeconds)) -ForegroundColor DarkGray
}
Write-Rule
$rateColor = 'Green'
if ($failCount -gt 0) { $rateColor = 'Red' } elseif ($warnCount -gt 0) { $rateColor = 'Yellow' }
Write-Host "  Pass rate: " -NoNewline
Write-Host "$successRate%" -ForegroundColor $rateColor -NoNewline
Write-Host "   $passCount clean, $warnCount with warnings, $failCount failed" -ForegroundColor DarkGray
if ($notCheckedCount -gt 0) {
    Write-Host "  Not checked: $(($notChecked | ForEach-Object { $_.Name }) -join ', ')" -ForegroundColor Magenta
}

Write-Host ''
Write-Host '  Details' -ForegroundColor White
Write-Rule
foreach ($r in $script:SystemCheckResults) {
    if ($r.Summary.Status -eq 'PASS' -and $r.Summary.Info -eq 0) { continue }
    Write-Section $r.Name $r.Lines
}
Write-Host ''
Write-Rule
Write-Host ''

Save-RoRStep1Report -Results $script:SystemCheckResults -CheckTotal $checkTotal -PassCount $passCount -FailCount $failCount -WarnCount $warnCount -SuccessRate $successRate -NotCheckedCount $notCheckedCount
Write-Host ''

try { while ([System.Console]::KeyAvailable) { [void][System.Console]::ReadKey($true) } } catch {}
Write-Host "  Press Enter to continue to Step 2 (Process Explorer)..." -ForegroundColor Yellow
try { [void][System.Console]::ReadLine() } catch { [void](Read-Host) }
Write-StepHeader 'Step 2 of 3  -  Process Explorer'
Write-Host ''
Write-Host '  Launching Process Explorer. Show the process list on the recording, then' -ForegroundColor Gray
Write-Host '  CLOSE Process Explorer (File > Exit) to continue - this window waits for it.' -ForegroundColor Yellow
Write-Host ''
$procexpDir = Join-Path $env:TEMP 'Vultar_RoR_ProcExp'
$procexpStarted = Start-RoRExternalTool -Name 'Process Explorer' `
        -Url 'https://download.sysinternals.com/files/ProcessExplorer.zip' `
        -ZipPath "$procexpDir.zip" `
        -DestDir $procexpDir `
        -ExeName 'procexp64.exe' `
        -FallbackExeNames @('procexp.exe') `
        -StartArguments @('/accepteula') `
        -KillProcessNames @() `
        -RandomName `
        -WindowStyle Maximized

Write-Host ''
if ($procexpStarted) {
    Write-Host '  Process Explorer is running.' -ForegroundColor Green
    Write-Host '  Show the process list on your recording.' -ForegroundColor Gray
} else {
    Write-Host '  Process Explorer check completed.' -ForegroundColor Gray
}
try { while ([System.Console]::KeyAvailable) { [void][System.Console]::ReadKey($true) } } catch {}
Write-Host '  Press Enter to continue to Step 3 (Live Monitor)...' -ForegroundColor Yellow
try { [void][System.Console]::ReadLine() } catch { [void](Read-Host) }
Write-StepHeader 'Step 3 of 3  -  Live Monitor'
Write-Host ''
Write-Host '  Keep this window open for the whole match and show it again afterwards.' -ForegroundColor Yellow
Write-Host '  Quiet is normal: only suspicious activity is logged. Press Ctrl+C to stop; closing the window loses the report.' -ForegroundColor DarkGray
Write-Host ''
Write-Host '  Tags: ' -NoNewline -ForegroundColor DarkGray
Write-Host '[FAIL]' -NoNewline -ForegroundColor Red
Write-Host ' serious   ' -NoNewline -ForegroundColor DarkGray
Write-Host '[WARN]' -NoNewline -ForegroundColor Yellow
Write-Host ' needs a look   ' -NoNewline -ForegroundColor DarkGray
Write-Host '[INFO]' -NoNewline -ForegroundColor DarkGray
Write-Host ' context' -ForegroundColor DarkGray
Write-Rule
Write-Host ''

$logFile = Join-Path $env:ProgramData 'vultar_ror_security_events.log'
try {
    if (-not (Test-Path $logFile)) { New-Item -Path $logFile -ItemType File -Force | Out-Null }
    Write-MonitorAlert -Message "Vultar & RoR v$($script:RoRVersion) monitor started (Step 1: $failCount FAIL, $warnCount WARN sections)" -LogFile $logFile -Level INFO
} catch {
    $logFile = Join-Path $env:TEMP 'vultar_ror_security_events.log'
    if (-not (Test-Path $logFile)) { New-Item -Path $logFile -ItemType File -Force | Out-Null }
    Write-Host "  [WARN] Logging to $logFile" -ForegroundColor Yellow
    Write-MonitorAlert -Message "Vultar & RoR v$($script:RoRVersion) monitor started (Step 1: $failCount FAIL, $warnCount WARN sections)" -LogFile $logFile -Level INFO
}

if (-not (Start-ProgramTracking)) {
    Write-MonitorAlert -Message 'WARNING: Program starts cannot be tracked; a program that runs for only a moment can be missed' -LogFile $logFile -Level WARN
}
$usbMonitoringAvailable = $false
try {
    Get-EventSubscriber -SourceIdentifier USBChange -ErrorAction SilentlyContinue |
        Unregister-Event -Force -ErrorAction SilentlyContinue
    Register-WmiEvent -Class Win32_VolumeChangeEvent -SourceIdentifier USBChange -ErrorAction Stop | Out-Null
    $usbMonitoringAvailable = $true
} catch {
    Write-MonitorAlert -Message "WARNING: Volume insertion/removal monitoring unavailable ($($_.Exception.Message))" -LogFile $logFile -Color Yellow
}

trap {
    Write-MonitorAlert -Message "Vultar & RoR monitor error ($($_.Exception.Message))" -LogFile $logFile -Color Yellow
    continue
}

foreach ($fp in (Get-BamRegistryFingerprints)) { $script:BaselineBamKeys[$fp] = $true }
foreach ($pf in (Get-PrefetchFileNames)) { $script:BaselinePrefetchFiles[$pf] = $true }

$previousExclusions = @{}
$exclusionBaselineReady = $false
$exclusionCoverageMessage = 'WARNING: Defender exclusion inspection incomplete; changes cannot be compared until a complete snapshot is available'
try {
    $initialExclusionSnapshot = Get-DefenderExclusionSnapshot
    if (-not $initialExclusionSnapshot -or $initialExclusionSnapshot.Incomplete) {
        Write-MonitorAlertOnce -Category 'defenderExclcoverage' -Message $exclusionCoverageMessage -LogFile $logFile -Level WARN
    } else {
        foreach ($ex in @($initialExclusionSnapshot.Entries)) { $previousExclusions[$ex] = $true }
        $exclusionBaselineReady = $true
    }
} catch {
    Write-MonitorAlertOnce -Category 'defenderExclcoverage' -Message $exclusionCoverageMessage -LogFile $logFile -Level WARN
}
$knownCheatFolders = @{}
foreach ($folder in (Get-CheatFolderHits)) {
    $knownCheatFolders[$folder] = $true
}
$reportedBamDeletions = @{}
$reportedPrefetchDeletions = @{}
$reportedTamperEvents = @{}
$reportedPrefetchHits = @{}
$reportedCursorChanges = @{}
$baselineCursorScheme = Get-CursorSchemeState
$reportedDefenderRegChanges = @{}
$baselineDefenderReg = Get-DefenderRegistryFingerprints
$defenderRegLabels = Get-DefenderRegistryMonitorLabels
$lastProcessSnapshot = if ($script:Step1ProcessSnapshot) { $script:Step1ProcessSnapshot } else { Get-ProcessSnapshot }
$watchedProcesses = @{}
$monitoringStart = Get-Date

$folderScanCounter = 0
$deletionScanCounter = 0
$processChangeCounter = 0
$mainCplScanCounter = 0
$defenderScanCounter = 0
$activeThreatScanCounter = 0
$externalScanCounter = 0
$integrityScanCounter = 0
$liveClock = [Diagnostics.Stopwatch]::StartNew()
$robloxLastSeen = [long]-1
$script:RobloxSeenMilliseconds = [long]0
$liveSchedule = @{}
$script:MonitorStartTime = Get-Date
$script:LiveObservationSets = @{}
$script:LiveScanHealth = @{}
$statusLineCounter = 0

$baselineUsn = Get-UsnJournalState
$baselineRootCerts = Get-RootCertificateThumbprintSet
$script:MonitoredServices = @('bam', 'SysMain', 'WinDefend', 'EventLog', 'Sense', 'wscsvc')
$baselineServices = @{}
foreach ($name in $script:MonitoredServices) {
    try { $baselineServices[$name] = [string](Get-Service -Name $name -ErrorAction Stop).Status } catch {}
}

$script:LastRobloxBuildAnnounced = $null

function Get-MonitorIntegrityAlerts {
    param([datetime]$Since)
    $out = @()

    foreach ($name in $script:MonitoredServices) {
        if (-not $baselineServices.ContainsKey($name)) { continue }
        try {
            $status = [string](Get-Service -Name $name -ErrorAction Stop).Status
            if ($status -ne $baselineServices[$name] -and $status -ne 'Running') {
                $out += "FAILURE: Service $name changed from $($baselineServices[$name]) to $status during the match"
            }
        } catch {}
    }

    $usn = Get-UsnJournalState
    if ($baselineUsn.Present) {
        if ($usn.Error -eq 'not active') { $out += "FAILURE: USN change journal was deleted during the match" }
        elseif ($usn.Present -and $usn.JournalId -ne $baselineUsn.JournalId) { $out += "FAILURE: USN change journal was recreated during the match (deleted and re-enabled)" }
    }

    foreach ($entry in (Get-RootCertificateThumbprintSet)) {
        if ($baselineRootCerts.Contains($entry)) { continue }
        $parts = $entry -split '\|', 3
        $listedRoots = Get-MicrosoftTrustListThumbprints
        if ($listedRoots.Contains($parts[1])) { continue }
        if ($listedRoots.Count -eq 0 -and $parts[0] -like '*AuthRoot') { continue }
        $short = $parts[2]; if ($short -match 'CN=([^,]+)') { $short = $matches[1] }
        $lvl = if ($parts[2] -match '(?i)microsoft') { 'FAILURE' } else { 'WARNING' }
        $out += "${lvl}: Root certificate installed during match -> '$short' ($($parts[0]))"
    }

    foreach ($line in (Get-ClockChangeAlerts -Since $Since)) {
        if ($line -like 'WARNING*') { $out += $line }
    }

    foreach ($line in (Get-RobloxModuleAlerts)) {
        if ($line -like 'FAILURE*' -or $line -like 'WARNING*' -or $line -like 'INFO: App file signatures:*') { $out += $line }
    }

    $out += @(Get-RobloxMemoryGrowthAlerts -Records $script:RobloxMemoryRecords -Baseline $script:RobloxMemoryBaseline)
    $script:RobloxMemoryRecords = @{}

    foreach ($line in (Get-RobloxMemoryIntegrityAlerts)) {
        if ($line -like 'FAILURE*' -or $line -like 'WARNING*') { $out += $line }
    }

    return $out
}

$step1Categories = @{
    'PowerShell Host Integrity'    = 'pshost'
    'Native Syscall Hooks'         = 'pshost'
    'OBS & App Tamper'             = 'obstamper'
    'Transparent Overlays'         = 'overlay'
    'External / Overlay'           = 'external'
    'Taskmgr & Suspicious modules' = 'taskmgr'
    'Process Explorer & Taskmgr'   = 'taskmgr'
    'Roblox Modules'               = 'integrity'
    'Windows Defender'             = 'defender'
    'Active Defender Threats'      = 'threats'
    'Kernel Drivers'               = 'driver'
    'Memory & Macro Tools'         = 'memtool'
    'Process Scan'                 = 'userprog'
    'Sigma / Spectre Cheat'        = 'stealth'
    'Hidden Programs'              = 'stealth'
    'Task Manager Test'            = 'stealth'
    'Program Watchers'             = 'stealth'
    'Stealth Programs'             = 'stealth'
    'Loaded DLL Files'             = 'stealth'
    'Running Scripts'              = 'stealth'
    'Roblox Installation'          = 'stealth'
}
foreach ($r in $script:SystemCheckResults) {
    if ($step1Categories.ContainsKey($r.Name)) {
        Register-MonitorBaseline -Category $step1Categories[$r.Name] -Lines $r.Lines
    }
}

$baselineRecorders = @{}
foreach ($recName in @('obs64', 'obs32', 'Medal', 'Streamlabs OBS', 'bdcam', 'Action')) {
    $rp = @(Get-Process -Name $recName -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($rp.Count -gt 0) { $baselineRecorders[$recName] = $rp[0].Id }
}
$baselineObsStops = 0
$baselineObsLogPath = $null
try {
    if ($baselineRecorders.ContainsKey('obs64') -or $baselineRecorders.ContainsKey('obs32')) {
        $latestObs = Get-ChildItem -Path "$env:APPDATA\obs-studio\logs" -Filter '*.txt' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestObs) {
            $baselineObsLogPath = $latestObs.FullName
            $baselineObsStops = @([regex]::Matches((Get-Content -LiteralPath $baselineObsLogPath -Raw -ErrorAction SilentlyContinue), '==== Recording (Stop|Pause)')).Count
        }
    }
} catch {}

try {
if (Initialize-PulseApi) { [RoR.Pulse]::Start(20, 300) }
while ($true) {
    if ('RoR.Pulse' -as [type]) {
        foreach ($record in @([RoR.Pulse]::Beat())) { Write-MonitorAlert -Message (ConvertTo-PulseAlert -Record $record) -LogFile $logFile -Category 'tamper' }
    }
    Read-ProgramStarts -NowMilliseconds $liveClock.ElapsedMilliseconds
    Invoke-LiveDetectionChecks -Schedule $liveSchedule -NowMilliseconds $liveClock.ElapsedMilliseconds -LogFile $logFile
    $usbEvent = $null
    if ($usbMonitoringAvailable) {
        $usbEvent = Wait-Event -SourceIdentifier USBChange -Timeout 1 -ErrorAction SilentlyContinue
        Set-MonitorAreaState -Area 'USB Volumes' -State 'RAN'
    } else {
        Start-Sleep -Seconds 1
    }

    if ($usbEvent) {
        $eventType = $usbEvent.SourceEventArgs.NewEvent.EventType
        $driveLetter = $usbEvent.SourceEventArgs.NewEvent.DriveName

        if ($eventType -eq 2) {
            Write-MonitorAlert -Message "INFO: Volume arrival reported during match ($driveLetter)" -LogFile $logFile -Level INFO
        } elseif ($eventType -eq 3) {
            Write-MonitorAlert -Message "INFO: Volume removal reported during match ($driveLetter)" -LogFile $logFile -Level INFO
        }

        Remove-Event -EventIdentifier $usbEvent.EventIdentifier -ErrorAction SilentlyContinue
    }

    try {
        if ('RoR.FastEntropy' -as [type]) {
            foreach ($ev in @([RoR.FastEntropy]::DrainCfgEvents())) {
                $parts = $ev -split '\|', 3
                if ($parts.Count -ge 2) {
                    $act = $parts[0]
                    $cfgFile = $parts[1]
                    $finding = Get-CfgContentFinding -LiteralPath $cfgFile -Context $act
                    if ($finding) { Write-MonitorAlertOnce -Category 'cfgcontent' -Message $finding -LogFile $logFile }
                }
            }
        }
    } catch {}

    if (Test-LiveScanDue -Schedule $liveSchedule -Name 'DefenderExclusionChanges' -IntervalMilliseconds 15000 -NowMilliseconds $liveClock.ElapsedMilliseconds) {
    try {
        $exclusionSnapshot = Get-DefenderExclusionSnapshot
        if (-not $exclusionSnapshot -or $exclusionSnapshot.Incomplete) {
            Write-MonitorAlertOnce -Category 'defenderExclcoverage' -Message $exclusionCoverageMessage -LogFile $logFile -Level WARN
        } else {
            $currentExclusions = @{}
            foreach ($ex in @($exclusionSnapshot.Entries)) { $currentExclusions[$ex] = $true }
            if (-not $exclusionBaselineReady) {
                $previousExclusions = $currentExclusions
                $exclusionBaselineReady = $true
                Write-MonitorAlert -Message 'INFO: Defender exclusion baseline established after inspection became available; earlier changes cannot be reconstructed' -LogFile $logFile -Level INFO
            } else {
                foreach ($ex in $currentExclusions.Keys) {
                    if (-not $previousExclusions.ContainsKey($ex)) {
                        $exclKw = Get-MatchedCheatKeyword -Text $ex
                        if ($exclKw) {
                            Write-MonitorAlert -Message "Defender exclusion added [$exclKw]: $ex" -LogFile $logFile -Level FAIL
                        } else {
                            Write-MonitorAlert -Message "Defender exclusion added during match: $ex" -LogFile $logFile -Level FAIL
                        }
                    }
                }
                foreach ($ex in $previousExclusions.Keys) {
                    if (-not $currentExclusions.ContainsKey($ex)) {
                        Write-MonitorAlert -Message "Exclusion removed: $ex" -LogFile $logFile -Color Yellow
                    }
                }
                $previousExclusions = $currentExclusions
            }
        }
    } catch {
        Write-MonitorAlertOnce -Category 'defenderExclcoverage' -Message $exclusionCoverageMessage -LogFile $logFile -Level WARN
    }
    }
    Set-MonitorAreaState -Area 'Cursor' -State 'RAN'
    foreach ($change in (Get-CursorSchemeChanges -Baseline $baselineCursorScheme -Current (Get-CursorSchemeState))) {
        if (-not $reportedCursorChanges.ContainsKey($change)) {
            $reportedCursorChanges[$change] = $true
            Write-MonitorAlert -Message "Cursor changed: $change" -LogFile $logFile -Color Yellow
        }
    }

    $mainCplScanCounter++
    if ($mainCplScanCounter -ge 5) {
        $mainCplScanCounter = 0
        foreach ($hit in (Get-MainCplProcessHits))     { Write-MonitorAlertOnce -Category 'maincpl'  -Message $hit -LogFile $logFile -Color Yellow }
        foreach ($hit in (Get-RegistryToolProcessHits)) { Write-MonitorAlertOnce -Category 'regtool'  -Message "Registry tool: $hit" -LogFile $logFile -Color Yellow }
        foreach ($hit in (Get-WindhawkProcessHits))     { Write-MonitorAlertOnce -Category 'windhawk' -Message "Windhawk running: $hit" -LogFile $logFile -Level FAIL }
    }

    $defenderScanCounter++
    if ($defenderScanCounter -ge 5) {
        $defenderScanCounter = 0

        try {
            Set-MonitorAreaState -Area 'Defender' -State 'RAN'
            foreach ($line in (Get-DefenderStatusAlerts)) {
                Write-MonitorAlertOnce -Category 'defender' -Message $line -LogFile $logFile -Color Yellow
            }

            foreach ($entry in (Get-DefenderRegistryFingerprints).GetEnumerator()) {
                $root = $entry.Key
                $currentFp = $entry.Value
                $baselineFp = $baselineDefenderReg[$root]
                if ($currentFp -eq $baselineFp) { continue }

                $changeKey = "$root|$currentFp"
                if ($reportedDefenderRegChanges.ContainsKey($changeKey)) { continue }
                $reportedDefenderRegChanges[$changeKey] = $true

                $label = if ($defenderRegLabels.ContainsKey($root)) { $defenderRegLabels[$root] } else { $root }
                Write-MonitorAlert -Message "$label changed: $currentFp" -LogFile $logFile -Color Yellow
            }
        } catch {
            $warnKey = "defender|$($_.Exception.Message)"
            if (-not $script:MainLoopFailureWarned.ContainsKey($warnKey)) {
                $script:MainLoopFailureWarned[$warnKey] = $true
                Write-MonitorAlert -Message "WARNING: Defender status/registry tracking failed ($($_.Exception.Message))" -LogFile $logFile -Color Yellow
            }
        }
    }

    $activeThreatScanCounter++
    if ($activeThreatScanCounter -ge 5) {
        $activeThreatScanCounter = 0
        foreach ($line in (Get-ActiveDefenderThreatAlerts)) {
            if ($line -like 'SUCCESS*') { continue }
            Write-MonitorAlertOnce -Category 'threats' -Message $line -LogFile $logFile -Color Yellow
        }
    }

    $firstAllowedThreatScan = -not $liveSchedule.ContainsKey('DefenderAllowedThreats')
    if (Test-LiveScanDue -Schedule $liveSchedule -Name 'DefenderAllowedThreats' -IntervalMilliseconds 30000 -NowMilliseconds $liveClock.ElapsedMilliseconds) {
        foreach ($line in (Get-AllowedThreatAlerts)) {
            if ($line -like 'SUCCESS:*' -and -not $firstAllowedThreatScan) { continue }
            Write-MonitorAlertOnce -Category 'allowedThreats' -Message $line -LogFile $logFile
        }
    }

    if (Test-LiveScanDue -Schedule $liveSchedule -Name 'RecorderAndAppAudits' -IntervalMilliseconds 30000 -NowMilliseconds $liveClock.ElapsedMilliseconds) {
        foreach ($line in (Get-StreamingProcessIntegrityAlerts -Live)) {
            if ($line -like 'SUCCESS*' -or ($line -like 'INFO*' -and $line -notlike 'INFO: App file signatures:*')) { continue }
            $stLvl = if ($line -like 'INFO:*') { 'INFO' } elseif ($line -like 'FAILURE*') { 'FAIL' } else { 'WARN' }
            Write-MonitorAlertOnce -Category 'obstamper' -Message $line -LogFile $logFile -Level $stLvl
        }

        foreach ($recKey in @($baselineRecorders.Keys)) {
            $oldRecPid = $baselineRecorders[$recKey]
            $curRec = @(Get-Process -Name $recKey -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($curRec.Count -eq 0) {
                Write-MonitorAlertOnce -Category 'obstamper' -Message "FAILURE: Recording software ($recKey PID $oldRecPid) was CLOSED during the match!" -LogFile $logFile -Level FAIL
            } elseif ($curRec[0].Id -ne $oldRecPid) {
                Write-MonitorAlertOnce -Category 'obstamper' -Message "FAILURE: Recording software ($recKey) was RESTARTED during the match (PID $oldRecPid -> $($curRec[0].Id))!" -LogFile $logFile -Level FAIL
            }
        }
        if ($baselineObsLogPath -and (Test-Path -LiteralPath $baselineObsLogPath)) {
            try {
                $curStops = @([regex]::Matches((Get-Content -LiteralPath $baselineObsLogPath -Raw -ErrorAction SilentlyContinue), '==== Recording (Stop|Pause)')).Count
                if ($curStops -gt $baselineObsStops) {
                    $baselineObsStops = $curStops
                    Write-MonitorAlert -Message "FAILURE: OBS Studio recording was STOPPED or PAUSED during the match!" -LogFile $logFile -Level FAIL
                }
            } catch {}
        }

        Set-MonitorAreaState -Area 'Recorder & Apps' -State 'RAN'
        foreach ($line in (Get-TaskManagerIntegrityAlerts)) {
            if ($line -like 'SUCCESS*' -or ($line -like 'INFO*' -and $line -notlike 'INFO: App file signatures:*')) { continue }
            $taskLevel = if ($line -like 'INFO:*') { 'INFO' } elseif ($line -like 'FAILURE*') { 'FAIL' } else { 'WARN' }
            Write-MonitorAlertOnce -Category 'taskmgr' -Message $line -LogFile $logFile -Level $taskLevel
        }

        foreach ($line in (Get-DetachedDriveProcessAlerts)) {
            if ($line -like 'SUCCESS*') { continue }
            Write-MonitorAlertOnce -Category 'detacheddrive' -Message $line -LogFile $logFile -Level INFO
        }
        foreach ($line in (Get-UnsignedUserProgramAlerts)) {
            if ($line -like 'SUCCESS*') { continue }
            Write-MonitorAlertOnce -Category 'userprog' -Message $line -LogFile $logFile
        }

        $driverLines = @(Get-SuspiciousDriverAlerts) + @(Get-VulnerableDriverAlerts) + @(Get-KernelDeviceAlerts)
        Set-MonitorAreaState -Area 'Drivers' -State 'RAN'
        if ($driverLines | Where-Object { $_ -match 'coverage unavailable|could not be (listed|read)' }) { Set-MonitorAreaState -Area 'Drivers' -State 'PARTIAL' }
        foreach ($line in $driverLines) {
            if ($line -like 'SUCCESS*' -or $line -like 'INFO*') { continue }
            Write-MonitorAlertOnce -Category 'driver' -Message $line -LogFile $logFile
        }

    }

    $folderScanCounter++
    if ($folderScanCounter -ge 30) {
        $folderScanCounter = 0
        foreach ($folder in (Get-CheatFolderHits)) {
            if (-not $knownCheatFolders.ContainsKey($folder)) {
                $knownCheatFolders[$folder] = $true
                Write-MonitorAlert -Message "Cheat folder: $folder" -LogFile $logFile -Color Yellow
            }
        }
    }

    $processChangeCounter++
    if ($processChangeCounter -ge 3) {
        $processChangeCounter = 0
        $currentProcessSnapshot = Get-ProcessSnapshot
        $startedProcesses = @()
        if ($null -ne $currentProcessSnapshot) {
            if ($null -ne $lastProcessSnapshot) {
                Update-ProcessChangeMonitor -Previous $lastProcessSnapshot -Current $currentProcessSnapshot -Watched $watchedProcesses -LogFile $logFile
                $startedProcesses = @(foreach ($newId in $currentProcessSnapshot.Keys) {
                    if ($lastProcessSnapshot.ContainsKey($newId)) { continue }
                    [pscustomobject]@{ Name = $currentProcessSnapshot[$newId].Name; ExecutablePath = $currentProcessSnapshot[$newId].Path; ProcessId = $newId }
                })
                if ($startedProcesses.Count -gt 0) {
                    foreach ($line in (Get-MemoryToolAlerts -Processes $startedProcesses)) { Write-MonitorAlertOnce -Category 'memtool' -Message $line -LogFile $logFile }
                }
            }
            $lastProcessSnapshot = $currentProcessSnapshot
            Set-MonitorAreaState -Area 'Processes & Files' -State 'RAN'
        }

        try {
            Invoke-StealthLiveChecks -Schedule $liveSchedule -NowMilliseconds $liveClock.ElapsedMilliseconds -LogFile $logFile -Started $startedProcesses
        } catch {
            Set-MonitorAreaState -Area 'Hidden Programs' -State 'PARTIAL'
            Write-MonitorAlertOnce -Category 'error' -Message "WARNING: Hidden-program tracking failed ($($_.Exception.Message))" -LogFile $logFile
        }
        if ($null -ne $lastProcessSnapshot) {
            Invoke-HardeningLiveChecks -Schedule $liveSchedule -NowMilliseconds $liveClock.ElapsedMilliseconds -LogFile $logFile -Running $lastProcessSnapshot
        }

        $rTarget = Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue | Select-Object -First 1
        $tick = $liveClock.ElapsedMilliseconds
        if ($rTarget) {
            if ($robloxLastSeen -ge 0) { $script:RobloxSeenMilliseconds += $tick - $robloxLastSeen }
            $robloxLastSeen = $tick
        } else { $robloxLastSeen = -1 }
        if ($rTarget) {
            $rbxToken = "$($rTarget.Id)|$($rTarget.StartTime.Ticks)"
            if ($script:LastRobloxBuildAnnounced -ne $rbxToken) {
                $script:LastRobloxBuildAnnounced = $rbxToken
                $v = Get-RobloxVersionInfo
                Write-MonitorAlert -Message "Roblox client running: $($v.VersionHash) (Ver: $($v.FileVersion), PID $($rTarget.Id))" -LogFile $logFile -Level INFO
            }
        } else {
            $script:LastRobloxBuildAnnounced = $null
        }
    }

    $deletionScanCounter++
    if ($deletionScanCounter -ge 10) {
        $deletionScanCounter = 0

        $currentBam = @{}
        foreach ($fp in (Get-BamRegistryFingerprints)) { $currentBam[$fp] = $true }
        foreach ($fp in $script:BaselineBamKeys.Keys) {
            if (-not $currentBam.ContainsKey($fp) -and -not $reportedBamDeletions.ContainsKey($fp)) {
                $reportedBamDeletions[$fp] = $true
                $display = ($fp -split '\|')[-1]
                Write-MonitorAlert -Message "BAM execution-history entry removed: $display" -LogFile $logFile -Level FAIL
            }
        }

        Set-MonitorAreaState -Area 'Evidence Tampering' -State 'RAN'
        $currentPrefetch = @{}
        foreach ($pf in (Get-PrefetchFileNames)) { $currentPrefetch[$pf] = $true }
        foreach ($pf in $currentPrefetch.Keys) {
            if ($script:BaselinePrefetchFiles.ContainsKey($pf) -or $reportedPrefetchHits.ContainsKey($pf)) { continue }
            $pfKw = Get-MatchedCheatKeyword -Text $pf
            if ($pfKw) {
                $reportedPrefetchHits[$pf] = $true
                Write-MonitorAlert -Message "$(Get-CheatKeywordLevel $pfKw): Prefetch added [$pfKw]: $pf" -LogFile $logFile
            }
        }
        foreach ($pf in $script:BaselinePrefetchFiles.Keys) {
            if (-not $currentPrefetch.ContainsKey($pf) -and -not $reportedPrefetchDeletions.ContainsKey($pf)) {
                $pfKw = Get-MatchedCheatKeyword -Text $pf
                if ($pfKw) {
                    $reportedPrefetchDeletions[$pf] = $true
                    Write-MonitorAlert -Message "$(Get-CheatKeywordLevel $pfKw): Prefetch deleted [$pfKw]: $pf" -LogFile $logFile
                }
            }
        }

        foreach ($ev in (Get-TamperLogEvents -Since $monitoringStart -LogFile $logFile)) {
            $eventKey = "$($ev.LogName)|$($ev.RecordId)"
            if ($reportedTamperEvents.ContainsKey($eventKey)) { continue }
            $reportedTamperEvents[$eventKey] = $true
            Write-MonitorAlert -Message "Event log cleared ($($ev.LogName) event $($ev.Id))" -LogFile $logFile -Level FAIL
        }
    }

    if (Test-LiveScanDue -Schedule $liveSchedule -Name 'DeepIntegrity' -IntervalMilliseconds 30000 -NowMilliseconds $liveClock.ElapsedMilliseconds) {
        try {
            $integrityLines = @(Get-MonitorIntegrityAlerts -Since $monitoringStart)
            if (@(Get-RobloxTargetIds).Count -gt 0) {
                Set-MonitorAreaState -Area 'Roblox Integrity' -State 'RAN'
                if ($integrityLines | Where-Object { $_ -match '(?i)incomplete|unavailable \(PID|inspection failed|could not' }) { Set-MonitorAreaState -Area 'Roblox Integrity' -State 'PARTIAL' }
            }
            foreach ($line in $integrityLines) {
                Write-MonitorAlertOnce -Category (Get-IntegrityLineCategory -Line $line) -Message $line -LogFile $logFile
            }
        } catch {
            Write-MonitorAlertOnce -Category 'error' -Message "WARNING: Integrity tracking failed ($($_.Exception.Message))" -LogFile $logFile
        }
    }

    $statusLineCounter++
    if ($statusLineCounter -ge 2) {
        $statusLineCounter = 0
        Write-MonitorStatusLine -Since $monitoringStart
    }
}
} finally {
    if ('RoR.Pulse' -as [type]) { [RoR.Pulse]::Stop() }
    Stop-ProgramTracking
    Stop-ViewerTrap
    Clear-MonitorStatusLine
    $elapsed = (Get-Date) - $monitoringStart
    Write-MonitorAlert -Message ("INFO: Vultar & RoR monitor stopped after {0:hh\:mm\:ss} ({1} fail, {2} warn, {3} info)" -f $elapsed, $script:MonitorAlertCounts.FAIL, $script:MonitorAlertCounts.WARN, $script:MonitorAlertCounts.INFO) -LogFile $logFile -Level INFO
    Get-EventSubscriber -SourceIdentifier USBChange -ErrorAction SilentlyContinue |
        Unregister-Event -Force -ErrorAction SilentlyContinue
    Save-RoRStep3Report -Duration $elapsed -FailCount $script:MonitorAlertCounts.FAIL -WarnCount $script:MonitorAlertCounts.WARN -InfoCount $script:MonitorAlertCounts.INFO -LogFile $logFile
}