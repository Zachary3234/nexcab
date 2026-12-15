# Dot-source once in a new PowerShell process. Only explicit creation receipts
# are accepted. Enumeration can identify residuals, never authorize removal.
$ErrorActionPreference='Stop'
Add-Type @'
using System;
using System.IO;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RunObject {
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string path,uint access,int share,IntPtr sd,int mode,int flags,IntPtr template);
 [DllImport("kernel32",SetLastError=true)]
 static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,byte[] buf,int size);
 [DllImport("kernel32",SetLastError=true)]
 static extern bool GetFileInformationByHandle(SafeFileHandle h,[Out] byte[] buf);
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool CreateDirectoryW(string p,IntPtr sd);
 public static void Mkdir(string p){
  if(!CreateDirectoryW(p,IntPtr.Zero))throw new IOException("exclusive directory creation failed");
 }
 public static SafeFileHandle Open(string p,bool dir,bool remove){
  uint access=(dir?128u:0x80000000u)|(remove?0x10000u:0);
  var h=CreateFileW(p,access,1,IntPtr.Zero,3,0x2200000,IntPtr.Zero);
  if(h.IsInvalid)throw new IOException("open failed "+Marshal.GetLastWin32Error());
  return h;
 }
 public static string Stamp(SafeFileHandle h,bool dir){
  byte[] info=new byte[52];
  if(!GetFileInformationByHandle(h,info))throw new IOException();
  uint flags=BitConverter.ToUInt32(info,0);
  if((flags&0x400)!=0||((flags&16)!=0)!=dir||(!dir&&BitConverter.ToUInt32(info,40)!=1))
   throw new IOException("unsupported object");
  string id=BitConverter.ToString(info,28,4)+":"+BitConverter.ToString(info,44,8)+":"+BitConverter.ToString(info,4,8);
  if(dir)return id;
  using(var alias=new SafeFileHandle(h.DangerousGetHandle(),false))
  using(var stream=new FileStream(alias,FileAccess.Read))
  using(var sha=SHA256.Create()){
    return id+":"+BitConverter.ToString(sha.ComputeHash(stream));
  }
 }
 public static void DisposeKnown(SafeFileHandle h){
  if(!SetFileInformationByHandle(h,4,BitConverter.GetBytes(1),4))
   throw new IOException("disposition failed "+Marshal.GetLastWin32Error());
 }
 public static int Challenge(string p){
  using(var h=CreateFileW(p,0x10000,3,IntPtr.Zero,3,0x2200000,IntPtr.Zero)){
   return h.IsInvalid?Marshal.GetLastWin32Error():0;
  }
 }
}
'@
function Get-RunStamp($Path,[bool]$Directory) {
    $h=[RunObject]::Open($Path,$Directory,$false)
    try { [RunObject]::Stamp($h,$Directory) } finally { $h.Dispose() }
}
# Keep the last committed receipt outside the mutable JSON. Never bootstrap
# recovery authority from a file discovered on disk.
$script:sealedLedgers=@{}
function Save-RunLedger($Run) {
    $tmp=$Run.Ledger+'.'+[guid]::NewGuid().ToString('N')
    $json=$Run|ConvertTo-Json -Depth 8
    if($script:sealedLedgers.ContainsKey($Run.Ledger)){
        if((Get-RunStamp $Run.Ledger $false) -cne $script:sealedLedgers[$Run.Ledger]){throw 'LEDGER_CHANGED'}
    }elseif([IO.File]::Exists($Run.Ledger)){throw 'LEDGER_ALREADY_EXISTS'}
    [IO.File]::WriteAllText($tmp,$json)
    if([IO.File]::Exists($Run.Ledger)){[IO.File]::Replace($tmp,$Run.Ledger,$Run.Ledger+'.'+[guid]::NewGuid().ToString('N')+'.bak')}
    else{[IO.File]::Move($tmp,$Run.Ledger)}
    $guard=[RunObject]::Open($Run.Ledger,$false,$false)
    try{
        if([IO.File]::ReadAllText($Run.Ledger) -cne $json){throw 'LEDGER_CHANGED'}
        $script:sealedLedgers[$Run.Ledger]=[RunObject]::Stamp($guard,$false)
    }finally{$guard.Dispose()}
}
function New-ReceiptRun([string]$Container,[guid]$RunId=[guid]::NewGuid()) {
    $id=$RunId.ToString('N')
    $root=Join-Path $Container "r04-$id"
    $r=[pscustomobject]@{Root=$root;Ledger="$root.json";Nonce=[guid]::NewGuid().ToString('N');State='prepared';RootStamp='';Items=@()}
    Save-RunLedger $r
    try{[RunObject]::Mkdir($root)}catch{if(Test-Path -LiteralPath $root){throw 'ROOT_PREEXISTED_ABORT'};throw}
    $r.RootStamp=Get-RunStamp $root $true
    $r.State='created'
    Save-RunLedger $r
    $marker=Join-Path $root 'OWNERSHIP.txt'
    $f=[IO.File]::Open($marker,'CreateNew','Write','None')
    try{$bytes=[Text.Encoding]::UTF8.GetBytes($r.Nonce);$f.Write($bytes,0,$bytes.Length)}finally{$f.Dispose()}
    $r.Items+= [pscustomobject]@{Path=$marker;Dir=$false;Stamp=(Get-RunStamp $marker $false);Source='exclusive marker'}
    $r.State='ready'
    Save-RunLedger $r
    $r
}
function Add-RunOutput($Run,[string]$Name,[string]$Source='') {
    if($Run.State -ne 'ready' -or $Name -notmatch '^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(\\[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)*$'){throw 'invalid receipt'}
    $p=Join-Path $Run.Root $Name
    $parent=Split-Path $p
    if($parent -ne $Run.Root -and !($Run.Items|Where-Object {$_.Dir -and $_.Path -eq $parent -and (Get-RunStamp $parent $true) -eq $_.Stamp})){throw 'unregistered parent'}
    $dir=!$Source
    if($dir){[RunObject]::Mkdir($p)}
    else{
        $digest=(Get-FileHash -LiteralPath $Source).Hash
        [IO.File]::Copy($Source,$p,$false)
        if((Get-FileHash -LiteralPath $p).Hash -ne $digest){throw 'copy mismatch'}
    }
    $Run.Items+=[pscustomobject]@{Path=$p;Dir=$dir;Stamp=(Get-RunStamp $p $dir);Source=$Source}
    Save-RunLedger $Run
}
function Clear-ReceiptRun($Run,[string]$GuardTest='') {
    $seal=$script:sealedLedgers[$Run.Ledger]
    if(!$seal){throw 'LEDGER_INCOMPLETE no trusted receipt'}
    $guard=[RunObject]::Open($Run.Ledger,$false,$false)
    try{
        if([RunObject]::Stamp($guard,$false) -cne $seal){throw 'LEDGER_CHANGED'}
        $r=[IO.File]::ReadAllText($Run.Ledger)|ConvertFrom-Json
    }finally{$guard.Dispose()}
    if($r.Pending -or $r.Processes -or $r.Pid){throw 'SKIP_PID producer or process unverified'}
    if(!$r.RootStamp -or !$r.Items -or !$r.State){throw 'LEDGER_INCOMPLETE'}
    if(!$Run.Nonce -or $r.Nonce -cne $Run.Nonce -or $r.Root -ne $Run.Root -or $r.Ledger -ne $Run.Ledger){throw 'ledger mismatch'}
    $final='cleaned'
    if($r.ProfileObserved){
        Write-Host "RETAINED profile_home $($r.ProfileObserved) reason=unproven_exclusive"
        $final='cleaned_with_retained'
    }
    if($r.State -eq $final -and !(Test-Path -LiteralPath $r.Root)){Write-Host 'ALREADY_CLEANED';return $final}
    if($r.State -ne 'ready' -or !$r.RootStamp -or $r.RootStamp -ne (Get-RunStamp $r.Root $true)){throw 'unverified root'}
    $marker=Join-Path $r.Root 'OWNERSHIP.txt'
    if($r.Items.Count -lt 1 -or $r.Items[0].Path -ne $marker -or (Get-RunStamp $marker $false) -ne $r.Items[0].Stamp -or [IO.File]::ReadAllText($marker) -ne $r.Nonce){throw 'LEDGER_CHANGED invalid marker'}
    $dirs=@{}
    $dirs[$r.Root]=$r.RootStamp
    foreach($item in $r.Items){
        if(![IO.Path]::GetFullPath($item.Path).StartsWith($r.Root+'\',[StringComparison]::Ordinal) -or [IO.Path]::GetFullPath($item.Path) -cne $item.Path -or !$dirs.ContainsKey((Split-Path $item.Path))){throw 'outside run'}
        if($item.Dir){$dirs[$item.Path]=$item.Stamp}
    }
    $incomplete=$false
    $rows=@($r.Items)
    [array]::Reverse($rows)
    $rows+=[pscustomobject]@{Path=$r.Root;Dir=$true;Stamp=$r.RootStamp}
    foreach($item in $rows){
        $p=$item.Path
        if($incomplete -and ($p -eq $marker -or $p -eq $r.Root)){continue}
        $pins=@()
        try{
            $ancestors=@()
            for($a=Split-Path $p;$dirs.ContainsKey($a);$a=Split-Path $a){$ancestors=@($a)+$ancestors}
            foreach($a in $ancestors){
                $pin=[RunObject]::Open($a,$true,$false)
                $pins+=$pin
                if([RunObject]::Stamp($pin,$true) -ne $dirs[$a]){throw 'changed ancestor'}
            }
            if(!(Test-Path -LiteralPath $p)){Write-Host "ALREADY_ABSENT $p";continue}
            if($p -eq $marker -and @(Get-ChildItem -LiteralPath $r.Root -Force|Where-Object {$_.FullName -ne $marker}).Count){throw 'RESIDUAL'}
            $h=[RunObject]::Open($p,$item.Dir,$true)
            try{
                if([RunObject]::Stamp($h,$item.Dir) -ne $item.Stamp){throw 'SKIP_OBJECT_CHANGED'}
                if($item.Dir -and @(Get-ChildItem -LiteralPath $p -Force).Count){throw 'RESIDUAL'}
                if($p -eq $GuardTest){
                    $err=[RunObject]::Challenge($p)
                    if($err -ne 32){throw "unexpected guard result $err"}
                    Write-Host "guard_conflict=$err"
                }
                [RunObject]::DisposeKnown($h)
            }finally{$h.Dispose()}
            if(Test-Path -LiteralPath $p){throw 'path still present'}
            Write-Host "REMOVED $p"
        }catch{$incomplete=$true;Write-Host "RETAINED $p $_"}
        finally{foreach($pin in $pins){$pin.Dispose()}}
    }
    if($incomplete){return 'incomplete'}
    $r.State=$final
    Save-RunLedger $r
    return $final
}
