/**
 * Windows installers, for Windows PowerShell 5.1 (present on every Windows 10 and 11) run as
 * administrator. The agent becomes the "excalibash-agent" service (LocalSystem): the binary
 * goes to %ProgramFiles%\Excalibash, its configuration (machine key) to %ProgramData%\Excalibash,
 * readable only by SYSTEM and Administrators.
 */

const psString = (s: string) => `'${s.replace(/'/g, "''")}'`;

/**
 * The line to paste in PowerShell. On a self-signed instance it first makes Windows accept only
 * the server's certificate (by its SHA-256), for this session: the script and the agent download
 * are then as safe as with curl --pinnedpubkey; the agent itself checks the SPKI pin.
 */
export function windowsCommand(url: string, certHash: string | null): string {
  const tls12 = "[Net.ServicePointManager]::SecurityProtocol=3072; ";
  if (!certHash) return `${tls12}irm ${url} | iex`;
  const check =
    `[Net.ServicePointManager]::ServerCertificateValidationCallback={param($s,$c)` +
    `([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData())) -replace '-') -eq '${certHash.replace(/[^A-F0-9]/gi, "")}'}; `;
  return `${tls12}${check}irm ${url} | iex`;
}

const preamble = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Lance PowerShell en administrateur (clic droit sur PowerShell, Exécuter en tant qu'administrateur), puis recommence."
}
$Dir = Join-Path $env:ProgramFiles 'Excalibash'
$Data = Join-Path $env:ProgramData 'Excalibash'
$Bin = Join-Path $Dir 'excalibash-agent.exe'
$Config = Join-Path $Data 'agent.json'
$Service = 'excalibash-agent'

# Any account can create a folder in ProgramData, and keeps full control of what it created: a
# folder prepared before us would give it the machine key and the SYSTEM service.
function Test-Trusted($Path) {
  $Item = Get-Item -LiteralPath $Path -Force
  if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
  $Owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  return @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) -contains $Owner
}
`;

/** Installer for `irm …/p/<code>.ps1 | iex`: download the agent, pair, then run it as a service. */
export function pairScriptWindows(server: string, code: string, pin: string | null): string {
  const safe = code.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12);
  return `# Excalibash : installe l'agent de cette machine Windows (service excalibash-agent).
${preamble}$Server = ${psString(server)}
$Code = ${psString(safe)}
${pin ? `$Pin = ${psString(pin.replace(/[^A-Za-z0-9+/=]/g, ""))}\n` : ""}if ([Environment]::OSVersion.Version.Build -lt 17763) {
  throw "L'agent a besoin de Windows 10 version 1809 ou plus récent (pseudo-console ConPTY)."
}
$Arch = $env:PROCESSOR_ARCHITEW6432
if (-not $Arch) { $Arch = $env:PROCESSOR_ARCHITECTURE }
switch ($Arch) { 'AMD64' { $Arch = 'amd64' } 'ARM64' { $Arch = 'arm64' } default { throw "Architecture non supportée : $Arch" } }

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
# The machine key stays readable by SYSTEM and Administrators only: the folder is created with these
# rights, and one that already exists must already be theirs, with all it contains.
$Acl = New-Object Security.AccessControl.DirectorySecurity
$Acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
if (-not (Test-Path -LiteralPath $Data)) {
  if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $Data), $Acl) }
  else { [IO.Directory]::CreateDirectory($Data, $Acl) | Out-Null }
}
$Refused = "$Data a été créé par un autre compte que l'administrateur : regarde ce qu'il contient, supprime-le, puis recommence."
if (-not (Test-Trusted $Data)) { throw $Refused }
Set-Acl -LiteralPath $Data -AclObject $Acl
foreach ($Item in Get-ChildItem -LiteralPath $Data -Force) {
  if (-not (Test-Trusted $Item.FullName)) { throw $Refused }
}

$Existing = Get-Service -Name $Service -ErrorAction SilentlyContinue
if ($Existing) { Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue }

Write-Host "-> téléchargement de l'agent windows/$Arch"
Invoke-WebRequest -UseBasicParsing -Uri "$Server/downloads/excalibash-agent-windows-$Arch" -OutFile "$Bin.tmp"
Move-Item -Force -Path "$Bin.tmp" -Destination $Bin

$env:EXCALIBASH_PAIR = $Code # not an argument: those are readable by other accounts
& $Bin --server $Server${pin ? " --pin $Pin" : ""} --pair-only --name $env:COMPUTERNAME --config $Config
$Paired = $LASTEXITCODE
Remove-Item Env:EXCALIBASH_PAIR
if ($Paired -ne 0) { throw "Appairage échoué." }

$BinPath = '"' + $Bin + '" --service --config "' + $Config + '"'
if ($Existing) {
  # Through CIM, not sc.exe: Windows PowerShell 5.1 mangles quotes inside a native argument.
  $Changed = Get-CimInstance Win32_Service -Filter "Name='$Service'" | Invoke-CimMethod -MethodName Change -Arguments @{ PathName = $BinPath; StartMode = 'Automatic' }
  if ($Changed.ReturnValue -ne 0) { throw "Mise à jour du service impossible (code $($Changed.ReturnValue))." }
} else {
  New-Service -Name $Service -BinaryPathName $BinPath -DisplayName 'Excalibash agent' -Description "Relie cette machine à Excalibash ($Server)." -StartupType Automatic | Out-Null
}
# Should the supervisor itself die, Windows starts it again.
sc.exe failure $Service reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
Start-Service -Name $Service
Write-Host "OK : agent installé en service Windows, il démarre avec la machine."
Write-Host "   Journal : $Data\\agent.log"
Write-Host "   Les shells ouverts depuis Excalibash tournent en SYSTEM (comme un agent root sous Linux)."
`;
}

/** Removes the Windows agent: service, program, configuration and keys. Nothing secret in it. */
export function uninstallScriptWindows(): string {
  return `# Excalibash : retire l'agent de cette machine Windows (service, programme, configuration et clés).
${preamble}if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
  Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
  sc.exe delete $Service | Out-Null
  Write-Host "OK : service retiré"
}
Start-Sleep -Seconds 1
if (Test-Path $Dir) { Remove-Item -Recurse -Force -Path $Dir; Write-Host "OK : programme supprimé ($Dir)" }
if ((Test-Path $Data) -and -not (Test-Trusted $Data)) { throw "$Data n'appartient pas à l'administrateur : supprime-le à la main." }
if (Test-Path $Data) { Remove-Item -Recurse -Force -Path $Data; Write-Host "OK : configuration et clés supprimées ($Data)" }
Write-Host "Agent Excalibash retiré de cette machine."
`;
}
