# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Custody and bounded extraction for release ZIP verification. A ZIP is read
# through one held handle. Nothing is written until every entry was admitted.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

if(-not ('HyperWatch.ReleaseArchive' -as [type])){
    Add-Type -ReferencedAssemblies 'System.IO.Compression' -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace HyperWatch {
 // Measured on 1.3.7 packages: ZIP 430 MB, 270 entries, 1.03 GB expanded, largest
 // file 928 MB, best ratio 20:1, longest path 57, 5 levels, 20 KB of directory.
 // docs/RELEASE-VERIFICATION.md explains each limit.
 public sealed class ReleaseArchiveLimits {
  public long MaxArchiveBytes = 1L << 30;
  public int MaxEntries = 2000;
  public int MaxDirectoryBytes = 512 * 1024;
  public long MaxEntryBytes = 2L << 30;
  public long MaxTotalBytes = 3L << 30;
  public int MaxRatio = 100;
  public int MaxPathLength = 120;
  public int MaxDepth = 10;
  public long ReserveBytes = 256L << 20;
  public TimeSpan MaxDuration = TimeSpan.FromMinutes(15);
 }
 public sealed class ReleaseArchiveEntry {
  public string RawName, Path;
  public bool Directory;
  public long Bytes, CompressedBytes;
  public uint Crc;
 }
 public static class ReleaseArchive {
  const int BufferBytes = 128 * 1024;
  static Exception Refused(string reason) { return new InvalidDataException("Release archive refused: " + reason); }
  static void CheckTime(Stopwatch clock, ReleaseArchiveLimits limits) {
   if (clock.Elapsed >= limits.MaxDuration) throw new TimeoutException("Release archive refused: it was not processed within the time limit.");
  }
  static void CheckSpace(string path, long needed, ReleaseArchiveLimits limits) {
   long free = new DriveInfo(System.IO.Path.GetPathRoot(System.IO.Path.GetFullPath(path))).AvailableFreeSpace;
   if (free - limits.ReserveBytes < needed) throw new IOException("Not enough free disk space to verify the release archive. Needed: " + (needed + limits.ReserveBytes) + " bytes.");
  }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
  // Without delete sharing, Windows refuses to rename or remove the directory
  // and every directory above it while this handle is open.
  public static SafeFileHandle HoldDirectory(string path) {
   SafeFileHandle handle = CreateFileW(path, 0x81, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
   if (handle.IsInvalid) throw new System.ComponentModel.Win32Exception();
   return handle;
  }
  // No other process can write, rename or delete the file while this handle is open.
  public static FileStream Hold(string path, ReleaseArchiveLimits limits) {
   if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0) throw Refused("it is not a plain file.");
   FileStream file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferBytes);
   try { if (file.Length > limits.MaxArchiveBytes) throw Refused("it is larger than " + limits.MaxArchiveBytes + " bytes."); return file; }
   catch { file.Dispose(); throw; }
  }
  // The copy is read back through a handle that denies writes, so the caller
  // hashes and expands what is in private staging and not what the source was.
  public static FileStream Stage(string source, string destination, ReleaseArchiveLimits limits) {
   Stopwatch clock = Stopwatch.StartNew();
   using (FileStream input = Hold(source, limits)) {
    CheckSpace(destination, input.Length, limits);
    using (FileStream output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferBytes)) {
     byte[] buffer = new byte[BufferBytes]; long copied = 0; int read;
     while ((read = input.Read(buffer, 0, buffer.Length)) > 0) {
      CheckTime(clock, limits);
      copied += read; if (copied > limits.MaxArchiveBytes) throw Refused("it is larger than " + limits.MaxArchiveBytes + " bytes.");
      output.Write(buffer, 0, read);
     }
     output.Flush(true);
    }
   }
   return Hold(destination, limits);
  }
  public static string Sha256(Stream stream) {
   if (stream.CanSeek) stream.Position = 0;
   using (SHA256 hash = SHA256.Create()) return BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
  }
  static byte[] ReadExactly(Stream stream, long offset, int count) {
   byte[] bytes = new byte[count]; int done = 0, read; stream.Position = offset;
   while (done < count) { read = stream.Read(bytes, done, count - done); if (read == 0) throw Refused("it ends early."); done += read; }
   return bytes;
  }
  static readonly HashSet<string> DeviceNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
   "CON","PRN","AUX","NUL","CONIN$","CONOUT$","CLOCK$","COM0","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT0","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9" };
  static string SafePath(string name, ReleaseArchiveLimits limits) {
   // Windows PowerShell 5.1 can write backslashes as separators.
   string path = name.Replace('\\', '/');
   if (path.EndsWith("/", StringComparison.Ordinal)) path = path.Substring(0, path.Length - 1);
   if (path.Length == 0 || path.Length > limits.MaxPathLength) throw Refused("an entry path is empty or longer than " + limits.MaxPathLength + " characters.");
   // Characters Windows reserves, and ~ because it can name another file's 8.3 alias.
   foreach (char c in path) if (c < 0x20 || c > 0x7e || "<>:\"|?*~".IndexOf(c) >= 0) throw Refused("an entry path has an unsafe character.");
   string[] parts = path.Split('/');
   if (parts.Length > limits.MaxDepth) throw Refused("an entry is more than " + limits.MaxDepth + " levels deep.");
   foreach (string part in parts) {
    if (part.Length == 0 || part[0] == ' ' || part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal)) throw Refused("an entry path is not safe on Windows: " + path);
    if (DeviceNames.Contains(part.Split('.')[0].TrimEnd(' '))) throw Refused("an entry path uses a Windows device name: " + path);
   }
   return path;
  }
  // Every name used by the archive, including parent directories, exactly once
  // and in one spelling. The value says whether it is a directory.
  static void Claim(Dictionary<string, KeyValuePair<string, bool>> names, HashSet<string> listed, ReleaseArchiveEntry entry) {
   if (!listed.Add(entry.Path)) throw Refused("two entries have the same path: " + entry.Path);
   for (int slash = entry.Path.IndexOf('/'); ; slash = entry.Path.IndexOf('/', slash + 1)) {
    string name = slash < 0 ? entry.Path : entry.Path.Substring(0, slash);
    bool directory = slash >= 0 || entry.Directory;
    KeyValuePair<string, bool> earlier;
    if (!names.TryGetValue(name, out earlier)) names[name] = new KeyValuePair<string, bool>(name, directory);
    else if (!directory || !earlier.Value || !String.Equals(earlier.Key, name, StringComparison.Ordinal)) throw Refused("two entries collide on Windows: " + entry.Path);
    if (slash < 0) return;
   }
  }
  // Reads the ZIP directory itself. ZipArchive would load an unbounded one first.
  public static List<ReleaseArchiveEntry> Inspect(FileStream file, ReleaseArchiveLimits limits) {
   long length = file.Length;
   if (length > limits.MaxArchiveBytes) throw Refused("it is larger than " + limits.MaxArchiveBytes + " bytes.");
   if (length < 22) throw Refused("it is not a ZIP archive.");
   byte[] end = ReadExactly(file, length - 22, 22);
   if (BitConverter.ToUInt32(end, 0) != 0x06054b50 || BitConverter.ToUInt16(end, 20) != 0) throw Refused("it is not a ZIP archive, or data follows its directory.");
   int count = BitConverter.ToUInt16(end, 10);
   long directoryBytes = BitConverter.ToUInt32(end, 12), directoryOffset = BitConverter.ToUInt32(end, 16);
   if (BitConverter.ToUInt32(end, 4) != 0 || BitConverter.ToUInt16(end, 8) != count) throw Refused("it is split over several files.");
   if (count == 0 || count > limits.MaxEntries) throw Refused("it has no entries or more than " + limits.MaxEntries + ".");
   if (directoryBytes > limits.MaxDirectoryBytes || directoryOffset + directoryBytes != length - 22) throw Refused("its directory is too large or misplaced.");
   byte[] table = ReadExactly(file, directoryOffset, (int)directoryBytes);
   List<ReleaseArchiveEntry> entries = new List<ReleaseArchiveEntry>();
   Dictionary<string, KeyValuePair<string, bool>> names = new Dictionary<string, KeyValuePair<string, bool>>(StringComparer.OrdinalIgnoreCase);
   HashSet<string> listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   long total = 0; int at = 0;
   SortedDictionary<long, long> ranges = new SortedDictionary<long, long>();
   while (at < table.Length) {
    if (table.Length - at < 46 || BitConverter.ToUInt32(table, at) != 0x02014b50) throw Refused("its directory is damaged.");
    int flags = BitConverter.ToUInt16(table, at + 8), method = BitConverter.ToUInt16(table, at + 10);
    int nameBytes = BitConverter.ToUInt16(table, at + 28), extraBytes = BitConverter.ToUInt16(table, at + 30), commentBytes = BitConverter.ToUInt16(table, at + 32);
    uint attributes = BitConverter.ToUInt32(table, at + 38); long offset = BitConverter.ToUInt32(table, at + 42);
    if (table.Length - at - 46 < nameBytes + extraBytes + commentBytes) throw Refused("its directory is damaged.");
    ReleaseArchiveEntry entry = new ReleaseArchiveEntry();
    entry.CompressedBytes = BitConverter.ToUInt32(table, at + 20); entry.Bytes = BitConverter.ToUInt32(table, at + 24); entry.Crc = BitConverter.ToUInt32(table, at + 16);
    for (int i = 0; i < nameBytes; i++) if (table[at + 46 + i] > 0x7e) throw Refused("an entry path has an unsafe character.");
    entry.RawName = Encoding.ASCII.GetString(table, at + 46, nameBytes);
    entry.Path = SafePath(entry.RawName, limits);
    entry.Directory = entry.RawName.EndsWith("/", StringComparison.Ordinal) || entry.RawName.EndsWith("\\", StringComparison.Ordinal);
    // Deflate options, streamed sizes and UTF-8 names. Encryption and patches are not in use.
    if ((flags & ~0x080e) != 0 || (method != 0 && method != 8)) throw Refused("an entry uses an unsupported ZIP feature: " + entry.Path);
    uint unixType = (attributes >> 16) & 0xf000;
    if ((attributes & 0x448) != 0 || (unixType != 0 && unixType != (entry.Directory ? 0x4000u : 0x8000u)) || (!entry.Directory && (attributes & 0x10) != 0)) throw Refused("an entry is a link, a device or ambiguous: " + entry.Path);
    if (entry.Directory && entry.Bytes != 0) throw Refused("a directory entry has content: " + entry.Path);
    if (method == 0 && entry.Bytes != entry.CompressedBytes) throw Refused("an entry has inconsistent sizes: " + entry.Path);
    if (entry.Bytes > limits.MaxEntryBytes) throw Refused("a file expands to more than " + limits.MaxEntryBytes + " bytes: " + entry.Path);
    if (entry.Bytes > entry.CompressedBytes * limits.MaxRatio) throw Refused("a file is compressed more than " + limits.MaxRatio + ":1: " + entry.Path);
    total += entry.Bytes; if (total > limits.MaxTotalBytes) throw Refused("it expands to more than " + limits.MaxTotalBytes + " bytes.");
    // The header before the data must agree, or other ZIP readers see other names
    // or sizes. Extra fields can hold a second name too, and no package needs them.
    if (offset + 30 + nameBytes > directoryOffset || ranges.ContainsKey(offset)) throw Refused("its entries overlap.");
    byte[] local = ReadExactly(file, offset, 30 + nameBytes);
    bool agrees = BitConverter.ToUInt32(local, 0) == 0x04034b50 && BitConverter.ToUInt16(local, 6) == flags && BitConverter.ToUInt16(local, 8) == method && BitConverter.ToUInt16(local, 26) == nameBytes && BitConverter.ToUInt16(local, 28) == 0 && extraBytes == 0;
    // A streamed entry can leave these at zero and state them after the data.
    uint crc = BitConverter.ToUInt32(local, 14), packed = BitConverter.ToUInt32(local, 18), size = BitConverter.ToUInt32(local, 22);
    bool streamed = (flags & 8) != 0 && crc == 0 && packed == 0 && size == 0;
    agrees = agrees && (streamed || (crc == entry.Crc && packed == entry.CompressedBytes && size == entry.Bytes));
    for (int i = 0; agrees && i < nameBytes; i++) agrees = local[30 + i] == table[at + 46 + i];
    if (!agrees) throw Refused("an entry has two different descriptions: " + entry.Path);
    ranges.Add(offset, offset + 30 + nameBytes + entry.CompressedBytes);
    Claim(names, listed, entry);
    entries.Add(entry); at += 46 + nameBytes + extraBytes + commentBytes;
   }
   if (entries.Count != count) throw Refused("its entry count is wrong.");
   long free = 0;
   foreach (KeyValuePair<long, long> range in ranges) { if (range.Key < free) throw Refused("its entries overlap."); free = range.Value; }
   if (free > directoryOffset) throw Refused("its entries overlap.");
   return entries;
  }
  static ZipArchive Open(FileStream file, List<ReleaseArchiveEntry> admitted) {
   file.Position = 0;
   ZipArchive zip = new ZipArchive(file, ZipArchiveMode.Read, true);
   try {
    if (zip.Entries.Count != admitted.Count) throw Refused("its directory is ambiguous.");
    for (int i = 0; i < admitted.Count; i++) {
     ZipArchiveEntry entry = zip.Entries[i];
     if (entry.FullName != admitted[i].RawName || entry.Length != admitted[i].Bytes || entry.CompressedLength != admitted[i].CompressedBytes) throw Refused("its directory is ambiguous.");
    }
    return zip;
   } catch { zip.Dispose(); throw; }
  }
  static readonly uint[] CrcTable = MakeCrcTable();
  static uint[] MakeCrcTable() {
   uint[] table = new uint[256];
   for (uint i = 0; i < 256; i++) { uint value = i; for (int bit = 0; bit < 8; bit++) value = (value & 1) != 0 ? 0xedb88320 ^ (value >> 1) : value >> 1; table[i] = value; }
   return table;
  }
  // .NET Framework does not check the CRC. Counts what really comes out. The declared size is only what was admitted.
  static void Copy(ZipArchiveEntry entry, ReleaseArchiveEntry admitted, Stream output, Stopwatch clock, ReleaseArchiveLimits limits) {
   byte[] buffer = new byte[BufferBytes]; long written = 0; int read; uint crc = 0xffffffff;
   using (Stream input = entry.Open()) {
    while (true) {
     CheckTime(clock, limits);
     read = input.Read(buffer, 0, buffer.Length); if (read == 0) break;
     written += read; if (written > admitted.Bytes) throw Refused("a file is larger than declared: " + admitted.Path);
     for (int i = 0; i < read; i++) crc = CrcTable[(crc ^ buffer[i]) & 0xff] ^ (crc >> 8);
     output.Write(buffer, 0, read);
    }
   }
   if (written != admitted.Bytes) throw Refused("a file is smaller than declared: " + admitted.Path);
   if (~crc != admitted.Crc) throw Refused("a file is damaged: " + admitted.Path);
  }
  public static string EntrySha256(FileStream file, string path, ReleaseArchiveLimits limits) {
   Stopwatch clock = Stopwatch.StartNew();
   List<ReleaseArchiveEntry> admitted = Inspect(file, limits);
   int index = admitted.FindIndex(delegate(ReleaseArchiveEntry e) { return !e.Directory && e.RawName == path; });
   if (index < 0) return null;
   using (ZipArchive zip = Open(file, admitted))
   using (SHA256 hash = SHA256.Create()) {
    using (CryptoStream output = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write)) Copy(zip.Entries[index], admitted[index], output, clock, limits);
    return BitConverter.ToString(hash.Hash).Replace("-", "").ToLowerInvariant();
   }
  }
  // The destination must be private and empty. The caller removes it on failure.
  public static void Extract(FileStream file, string destination, ReleaseArchiveLimits limits) {
   Stopwatch clock = Stopwatch.StartNew();
   List<ReleaseArchiveEntry> admitted = Inspect(file, limits);
   string root = System.IO.Path.GetFullPath(destination).TrimEnd('\\') + "\\"; long total = 0;
   foreach (ReleaseArchiveEntry entry in admitted) {
    total += entry.Bytes;
    if (root.Length + entry.Path.Length > 247) throw Refused("an extracted path would be too long for Windows: " + entry.Path);
   }
   CheckSpace(root, total, limits);
   using (IEnumerator<string> existing = System.IO.Directory.EnumerateFileSystemEntries(root).GetEnumerator()) if (existing.MoveNext()) throw new IOException("Release archives are only extracted into an empty directory.");
   using (ZipArchive zip = Open(file, admitted)) {
    for (int i = 0; i < admitted.Count; i++) {
     string path = System.IO.Path.GetFullPath(root + admitted[i].Path.Replace('/', '\\'));
     if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw Refused("an entry leaves the destination: " + admitted[i].Path);
     if (admitted[i].Directory) { System.IO.Directory.CreateDirectory(path); continue; }
     System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path));
     using (FileStream output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferBytes)) Copy(zip.Entries[i], admitted[i], output, clock, limits);
    }
   }
  }
 }
}
'@
}

function New-HyperWatchArchiveLimits{return [HyperWatch.ReleaseArchiveLimits]::new()}

# An elevated check stages where only SYSTEM and administrators have access, out
# of reach of the same account's ordinary programs. Otherwise the staging belongs
# to the current account, below its own temporary directory.
# A directory inside another one is removed with it, even if this process is stopped.
function New-HyperWatchVerificationDirectory([string]$Parent='',[switch]$Nested){
    $system='S-1-5-18';$administrators='S-1-5-32-544'
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if(-not $Parent){$Parent=if($elevated){[Environment]::GetFolderPath('CommonApplicationData')}else{[IO.Path]::GetTempPath()}}
    $owner=if($elevated){$administrators}else{[string]$identity.User.Value}
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]$owner)
    foreach($sid in @(@($system,$administrators,$owner)|Select-Object -Unique)){
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$sid,[Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    Initialize-HyperWatchStateFileLinks
    $path=Join-Path ([IO.Path]::GetFullPath($Parent)) $(if($Nested){'package'}else{'HyperWatch-Verify-'+[guid]::NewGuid().ToString('N')})
    [HyperWatch.StateFileLinks]::CreateNewDirectory($path,$security.GetSecurityDescriptorBinaryForm())
    $directory=[pscustomobject]@{path=$path;identity=[HyperWatch.StateFileLinks]::DirectoryId($path);hold=$null}
    # Other accounts can have delete rights on a temporary directory, so the path
    # is pinned first. What is checked next then stays what is used. A directory
    # that is not the created one is not ours to clean up.
    $hold=[HyperWatch.ReleaseArchive]::HoldDirectory($path)
    try{$same=[HyperWatch.StateFileLinks]::HandleId($hold,$true) -ceq $directory.identity}catch{$same=$false}
    if(-not $same){$hold.Dispose();throw "Release verification staging was replaced at $path."}
    $directory.hold=$hold
    try{
        for($current=$path;$current;$current=[IO.Path]::GetDirectoryName($current)){
            if([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint){throw "$current is a link."}
        }
        $sections=[Security.AccessControl.AccessControlSections]'Owner,Access'
        $actual=[IO.Directory]::GetAccessControl($path,$sections)
        if($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner -or -not $actual.AreAccessRulesProtected){throw 'its access policy was not applied.'}
        foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.IdentityReference.Value -notin @($system,$administrators,$owner)){throw 'its access policy was not applied.'}
        }
    }catch{
        $reason=$_.Exception.Message
        Remove-HyperWatchVerificationDirectory $directory
        throw "Release verification needs a private staging directory, and $Parent cannot hold one: $reason"
    }
    return $directory
}
function Remove-HyperWatchVerificationDirectory($Directory){
    # The content goes while the path is still pinned. Then only the same, empty
    # directory can be removed. Antivirus can hold a new file for a moment.
    for($attempt=1;;$attempt++){
        try{
            if($null -ne $Directory.hold){
                if([HyperWatch.StateFileLinks]::HandleId($Directory.hold,$true) -cne $Directory.identity){throw 'it was replaced.'}
                foreach($item in [IO.DirectoryInfo]::new($Directory.path).GetFileSystemInfos()){
                    if($item -is [IO.DirectoryInfo]){$item.Delete($true)}else{$item.Attributes=[IO.FileAttributes]::Normal;$item.Delete()}
                }
                $Directory.hold.Dispose();$Directory.hold=$null
            }
            [HyperWatch.StateFileLinks]::RemoveClaimedObject($Directory.path,$true,$Directory.identity)
            return
        }catch{
            if($attempt -ge 10){throw "Release verification staging could not be removed from $($Directory.path): $($_.Exception.Message)"}
        }
        Start-Sleep -Milliseconds 300
    }
}
Export-ModuleMember -Function New-HyperWatchArchiveLimits,New-HyperWatchVerificationDirectory,Remove-HyperWatchVerificationDirectory
