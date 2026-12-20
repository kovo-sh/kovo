# Kovo installer for Windows (x64/arm64), Windows PowerShell 5.1+ or PowerShell 7. No admin rights needed; uses your
# Node when it is new enough.
#
#   irm https://kovo.sh/install.ps1 | iex
#
# Options (env vars, because `irm | iex` cannot pass arguments):
#   $env:KOVO_INSTALL_REF = '<tag or branch>'   # default: the latest @kovo-sh/cli release from npm
#   $env:KOVO_INSTALL_NO_SETUP = '1'             # install only; do not run `kovo setup`
# Or run it as a script block to pass arguments through to `kovo setup`:
#   & ([scriptblock]::Create((irm https://kovo.sh/install.ps1))) --no-setup
#
# What it does, all inside %USERPROFILE%\.kovo:
#   1. reuses the `node` on PATH when it is >= $NodeMinVersion; otherwise downloads the pinned Node LTS zip from
#      nodejs.org, checks its SHA-256 against the hash pinned below AND the official SHASUMS256.txt, and installs it
#      to .kovo\runtime\node;
#   2. installs the Kovo CLI to .kovo\cli. Default: `@kovo-sh/cli` from https://registry.npmjs.org at the exact version
#      of its `latest` dist-tag, with that Node's own npm (--ignore-scripts, npm's sha512 integrity check, then
#      `npm audit signatures`). With KOVO_INSTALL_REF (testers): packages\cli from that GitHub ref's source zip instead
#      (recording the ref and commit in .kovo\cli\install.json for `kovo --version`). Each case has one path: a failed
#      install stops, it never falls back to the other;
#   3. writes the .kovo\bin\kovo.cmd shim and adds .kovo\bin to the *user* PATH (and to this session);
#   4. runs `kovo setup` unless --no-setup / KOVO_INSTALL_NO_SETUP=1.
# Everything lives in one function so errors `throw` instead of `exit` (which would close an `iex` caller's shell).

function Install-Kovo {
  param([string[]]$PassThru)

  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue' # Invoke-WebRequest is ~10x slower with the progress bar on PS 5.1.
  Set-StrictMode -Version 2.0

  # The CLI's own minimum (packages/cli/package.json `engines.node`; tests/cli-installer.test.ts pins them equal).
  $NodeMinVersion = '20.11.0'
  $NodeVersion = '24.24.0'
  # Pinned SHA-256 per platform for node-v24.24.0 (from https://nodejs.org/dist/v24.24.0/SHASUMS256.txt).
  $NodeSha256 = @{
    'x64'   = '97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'
    'arm64' = 'e182bd1026a6811c5ef22d8380dcc0bbb78006f752ee911f830f9b418e0da22f'
  }
  $GithubRepo = 'kovo-sh/kovo'
  $NodeBaseUrl = 'https://nodejs.org/dist'
  $CliBaseUrl = 'https://codeload.github.com'
  $NpmRegistry = 'https://registry.npmjs.org'
  $CliPackage = '@kovo-sh/cli'
  # `npm audit signatures` verifies registry signatures and provenance attestations from npm 9.5.0 on.
  $NpmAuditMinVersion = '9.5.0'

  # Test-only overrides, honored ONLY for loopback http://127.0.0.1 fixture servers (mirrors install.sh).
  $testNodeBase = $env:KOVO_INSTALL_TEST_NODE_BASE_URL
  $testCliBase = $env:KOVO_INSTALL_TEST_CLI_BASE_URL
  $testRegistry = $env:KOVO_INSTALL_TEST_NPM_REGISTRY_URL
  $testSha = $env:KOVO_INSTALL_TEST_NODE_SHA256
  foreach ($u in @($testNodeBase, $testCliBase, $testRegistry)) {
    if ($u -and -not $u.StartsWith('http://127.0.0.1:')) { throw 'kovo-install: KOVO_INSTALL_TEST_* URLs must be http://127.0.0.1 fixtures.' }
  }
  if ($testSha -and -not $testNodeBase) { throw 'kovo-install: KOVO_INSTALL_TEST_NODE_SHA256 requires KOVO_INSTALL_TEST_NODE_BASE_URL.' }
  if ($testNodeBase) { $NodeBaseUrl = $testNodeBase }
  if ($testCliBase) { $CliBaseUrl = $testCliBase }
  if ($testRegistry) { $NpmRegistry = $testRegistry }

  function Say([string]$msg) { Write-Host "kovo-install: $msg" }
  # GitHub (git archive) zips carry the commit id as the zip file comment (end-of-central-directory record, the
  # Windows PowerShell 5.1 ZipArchive cannot read it). Returns 40 lowercase hex, or '' when absent.
  function Get-ZipCommit([string]$zip) {
    # Only the tail: the record (22 bytes + a comment of at most 65535) ends the file.
    $stream = [System.IO.File]::OpenRead($zip)
    try {
      $size = [int][Math]::Min($stream.Length, 65557)
      [void]$stream.Seek(-$size, [System.IO.SeekOrigin]::End)
      $bytes = New-Object byte[] $size
      $read = 0
      while ($read -lt $size) {
        $n = $stream.Read($bytes, $read, $size - $read)
        if ($n -le 0) { return '' }
        $read += $n
      }
    } finally { $stream.Dispose() }
    for ($i = $bytes.Length - 22; $i -ge 0; $i--) {
      if ($bytes[$i] -eq 0x50 -and $bytes[$i + 1] -eq 0x4b -and $bytes[$i + 2] -eq 0x05 -and $bytes[$i + 3] -eq 0x06) {
        $len = [BitConverter]::ToUInt16($bytes, $i + 20)
        if ($i + 22 + $len -ne $bytes.Length) { continue }
        $comment = [System.Text.Encoding]::ASCII.GetString($bytes, $i + 22, $len).Trim()
        if ($comment -cmatch '^[0-9a-f]{40}$') { return $comment }
        return ''
      }
    }
    return ''
  }

  $runSetup = -not ($env:KOVO_INSTALL_NO_SETUP -eq '1' -or ($PassThru -contains '--no-setup'))
  $setupArgs = @($PassThru | Where-Object { $_ -ne '--no-setup' })

  # PS 5.1 defaults to TLS 1.0/1.1 on older Windows builds; nodejs.org and GitHub require TLS 1.2+.
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

  # Platform --------------------------------------------------------------------------------------------------
  $arch = $null
  try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant() } catch { }
  if (-not $arch) {
    $raw = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $arch = switch ($raw) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } default { "$raw" } }
  }
  if (-not $NodeSha256.ContainsKey($arch)) { throw "kovo-install: unsupported CPU architecture '$arch' (need x64 or arm64)." }
  $expectedSha = if ($testSha) { $testSha } else { $NodeSha256[$arch] }
  $nodeDist = "node-v$NodeVersion-win-$arch"
  $nodeZip = "$nodeDist.zip"

  $kovoDir = Join-Path $env:USERPROFILE '.kovo'
  $binDir = Join-Path $kovoDir 'bin'
  $runtimeDir = Join-Path $kovoDir 'runtime'
  $nodeDir = Join-Path $runtimeDir 'node'
  $cliDir = Join-Path $kovoDir 'cli'

  New-Item -ItemType Directory -Force -Path $kovoDir | Out-Null
  $stage = Join-Path $kovoDir ".install-tmp.$PID"
  if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem

  try {
    # 1. Node runtime: the system `node` when it is new enough, else the pinned download ---------------------
    $systemNode = ''
    $systemNodeVersion = ''
    $found = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) {
      $foundVersion = (& $found.Source -p process.versions.node 2>$null | Out-String).Trim()
      if ($foundVersion -match '^\d+\.\d+\.\d+$' -and [version]$foundVersion -ge [version]$NodeMinVersion) {
        # The real binary, not a version-manager shim that could pick another Node later.
        $exec = (& $found.Source -p process.execPath 2>$null | Out-String).Trim()
        if ($exec -and (Test-Path -LiteralPath $exec -PathType Leaf)) { $systemNode = $exec; $systemNodeVersion = $foundVersion }
        # The npm path installs with the npm that ships beside that Node; without one, use the pinned runtime (it has npm).
        if ($systemNode -and -not $env:KOVO_INSTALL_REF -and
          -not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $systemNode) 'node_modules\npm\bin\npm-cli.js'))) {
          Say "your Node.js v$systemNodeVersion at $systemNode has no npm beside it; using Kovo's own Node.js"
          $systemNode = ''
          $systemNodeVersion = ''
        }
      } else {
        Say "the node on PATH is '$foundVersion'; Kovo needs $NodeMinVersion or newer"
      }
    }

    if ($systemNode) {
      Say "using your Node.js v$systemNodeVersion at $systemNode (no download needed)"
    } else {
      Say "downloading Node.js v$NodeVersion (win-$arch)"
      $zipPath = Join-Path $stage $nodeZip
      $sumsPath = Join-Path $stage 'SHASUMS256.txt'
      Invoke-WebRequest -UseBasicParsing -Uri "$NodeBaseUrl/v$NodeVersion/$nodeZip" -OutFile $zipPath
      Invoke-WebRequest -UseBasicParsing -Uri "$NodeBaseUrl/v$NodeVersion/SHASUMS256.txt" -OutFile $sumsPath

      $published = $null
      foreach ($line in Get-Content -LiteralPath $sumsPath) {
        $parts = $line -split '\s+'
        if ($parts.Count -ge 2 -and $parts[1] -eq $nodeZip) { $published = $parts[0].ToLowerInvariant() }
      }
      if (-not $published) { throw "kovo-install: SHASUMS256.txt has no entry for $nodeZip." }
      if ($published -ne $expectedSha) { throw "kovo-install: SHASUMS256.txt hash for $nodeZip does not match the hash pinned in this installer. Aborting." }
      $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
      if ($actual -ne $expectedSha) { throw "kovo-install: checksum mismatch for $nodeZip (expected $expectedSha, got $actual). Aborting." }
      Say "verified SHA-256 $expectedSha"

      $nodeExtract = Join-Path $stage 'node-extract'
      [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $nodeExtract)
      $stagedNode = Join-Path (Join-Path $nodeExtract $nodeDist) 'node.exe'
      if (-not (Test-Path -LiteralPath $stagedNode)) { throw "kovo-install: $nodeZip has no $nodeDist\node.exe." }
      $stagedVersion = (& $stagedNode --version 2>$null | Out-String).Trim()
      if ($stagedVersion -ne "v$NodeVersion") { throw "kovo-install: downloaded Node reports '$stagedVersion', expected v$NodeVersion." }
    }

    # 2. Kovo CLI: @kovo-sh/cli from npm (default) or packages/cli from a GitHub ref (KOVO_INSTALL_REF) ----------
    $ref = $env:KOVO_INSTALL_REF
    $commit = ''
    if (-not $ref) {
      Say "looking up the latest $CliPackage release on $NpmRegistry"
      $distTagsUrl = "$NpmRegistry/-/package/@kovo-sh%2fcli/dist-tags"
      $tags = Invoke-RestMethod -UseBasicParsing -Uri $distTagsUrl
      $cliVersion = if ($tags -and $tags.PSObject.Properties['latest']) { [string]$tags.latest } else { '' }
      # release.yml only ever tags a plain X.Y.Z release `latest` (prereleases go to `next`).
      if ($cliVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
        throw "kovo-install: $distTagsUrl has no plain X.Y.Z ``latest`` version (got '$cliVersion')."
      }
      $installLabel = "$CliPackage@$cliVersion"
      $reinstallRef = "v$cliVersion"

      # The npm that ships with the chosen Node, run as `node npm-cli.js` so no .cmd quoting or PATH lookup is involved.
      $nodeExe = if ($systemNode) { $systemNode } else { Join-Path (Join-Path $nodeExtract $nodeDist) 'node.exe' }
      $npmCli = Join-Path (Split-Path -Parent $nodeExe) 'node_modules\npm\bin\npm-cli.js'
      # A private project dir and cache inside the staging dir: nothing is written outside .kovo. The user's own npm
      # config (proxy, min-release-age, before, ...) still applies; only registry, scripts and the install target are set.
      $npmProject = Join-Path $stage 'npm'
      New-Item -ItemType Directory -Force -Path $npmProject | Out-Null
      Set-Content -LiteralPath (Join-Path $npmProject 'package.json') -Value '{"name":"kovo-cli-install","private":true}' -Encoding ASCII
      $npmScope = @('--prefix', $npmProject, '--cache', (Join-Path $stage 'npm-cache'), '--registry', $NpmRegistry,
        "--@kovo-sh:registry=$NpmRegistry")
      # Native stderr must not become a terminating error under ErrorActionPreference=Stop (Windows PowerShell 5.1).
      function Invoke-Npm([string[]]$NpmArgs) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { & $nodeExe $npmCli @NpmArgs @npmScope | Out-Host; return $LASTEXITCODE } finally { $ErrorActionPreference = $previous }
      }
      function Get-NpmOutput([string[]]$NpmArgs) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { return (& $nodeExe $npmCli @NpmArgs @npmScope 2>$null | Out-String).Trim() } finally { $ErrorActionPreference = $previous }
      }
      $npmVersion = Get-NpmOutput @('--version')
      if ($npmVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+') { throw "kovo-install: could not run npm ($npmCli --version)." }
      Say "installing $installLabel with npm $npmVersion"
      $code = Invoke-Npm @('install', "$CliPackage@$cliVersion", '--ignore-scripts', '--save-exact', '--global=false',
        '--no-audit', '--no-fund', '--no-update-notifier')
      if ($code -ne 0) {
        foreach ($setting in @('before', 'min-release-age')) {
          $value = Get-NpmOutput @('config', 'get', $setting)
          if ($value -and @('null', 'undefined', '0') -notcontains $value) {
            Say "your npm config sets $setting=$value; it can hide a release this new. Kovo does not override it."
          }
        }
        throw "kovo-install: npm could not install $installLabel from $NpmRegistry (npm output above). Nothing was changed."
      }
      $npmCore = ($npmVersion -split '-')[0]
      if ([version]$npmCore -ge [version]$NpmAuditMinVersion) {
        if ((Invoke-Npm @('audit', 'signatures')) -ne 0) {
          throw "kovo-install: npm audit signatures could not verify $installLabel (npm output above). Nothing was changed."
        }
        Say "verified registry signatures for $installLabel"
      } else {
        Say "npm $npmVersion cannot verify registry signatures (needs $NpmAuditMinVersion+); relying on npm's sha512 check"
      }
      $cliStage = Join-Path $npmProject 'node_modules\@kovo-sh\cli'
      if (-not (Test-Path -LiteralPath (Join-Path $cliStage 'bin\kovo.mjs')) -or -not (Test-Path -LiteralPath (Join-Path $cliStage 'src\cli.mjs'))) {
        throw "kovo-install: $installLabel has no bin/kovo.mjs."
      }
      $installedVersion = [string](Get-Content -Raw -LiteralPath (Join-Path $cliStage 'package.json') | ConvertFrom-Json).version
      if ($installedVersion -ne $cliVersion) {
        throw "kovo-install: npm installed $CliPackage '$installedVersion', expected exactly $cliVersion. Aborting."
      }
    } else {
      if ($ref -notmatch '^[A-Za-z0-9._/-]+$' -or $ref.StartsWith('-') -or $ref.StartsWith('/') -or $ref.EndsWith('/') -or $ref.Contains('..')) {
        throw "kovo-install: KOVO_INSTALL_REF '$ref' is not a valid git ref name."
      }
      $installLabel = $ref
      $reinstallRef = $ref
      Say "downloading Kovo CLI at $ref"
      $srcZip = Join-Path $stage 'kovo-src.zip'
      Invoke-WebRequest -UseBasicParsing -Uri "$CliBaseUrl/$GithubRepo/zip/$ref" -OutFile $srcZip
      $commit = Get-ZipCommit $srcZip

      # Extract only <top>/packages/cli/** entry by entry: the full repo has paths that overflow MAX_PATH.
      $cliStage = Join-Path $stage 'cli'
      $archive = [System.IO.Compression.ZipFile]::OpenRead($srcZip)
      try {
        foreach ($entry in $archive.Entries) {
          $name = $entry.FullName -replace '\\', '/'
          $slash = $name.IndexOf('/')
          if ($slash -lt 0) { continue }
          $rest = $name.Substring($slash + 1)
          if (-not $rest.StartsWith('packages/cli/')) { continue }
          $rel = $rest.Substring('packages/cli/'.Length)
          if (-not $rel -or $rel.Split('/') -contains '..') { continue }
          $dest = Join-Path $cliStage ($rel -replace '/', '\')
          if ($name.EndsWith('/')) { New-Item -ItemType Directory -Force -Path $dest | Out-Null; continue }
          New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
          [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dest, $true)
        }
      } finally { $archive.Dispose() }
      if (-not (Test-Path -LiteralPath (Join-Path $cliStage 'bin\kovo.mjs')) -or -not (Test-Path -LiteralPath (Join-Path $cliStage 'src\cli.mjs'))) {
        throw "kovo-install: ref $ref has no packages/cli (is it a Kovo ref?)."
      }
    }

    # Swap into place -------------------------------------------------------------------------------------------
    New-Item -ItemType Directory -Force -Path $runtimeDir, $binDir | Out-Null
    foreach ($d in @($nodeDir, $cliDir)) {
      if (Test-Path -LiteralPath $d) {
        try { Remove-Item -Recurse -Force -LiteralPath $d }
        catch { throw "kovo-install: could not replace $d (is kovo still running? close it and retry): $($_.Exception.Message)" }
      }
    }
    # A system-Node install also drops an older private runtime, so the shim never runs a stale copy.
    if (-not $systemNode) { Move-Item -LiteralPath (Join-Path $nodeExtract $nodeDist) -Destination $nodeDir }
    Move-Item -LiteralPath $cliStage -Destination $cliDir
    if ($ref) {
      # Install metadata for `kovo --version`, the same install.json install.sh writes ($ref passed the ref check above,
      # $commit is 40 hex or empty: no JSON escaping needed). An npm install needs none: its package.json says it all.
      Set-Content -LiteralPath (Join-Path $cliDir 'install.json') -Value "{`"ref`":`"$ref`",`"commit`":`"$commit`"}" -Encoding ASCII
    }

    # 3. Shim + user PATH ---------------------------------------------------------------------------------------
    # Prefer the private runtime when present, else the system Node found above; anything else is one clear error.
    $minParts = $NodeMinVersion -split '\.'
    $nodeOk = "var v=process.versions.node.split('.').map(Number),m=[$($minParts -join ',')];" +
      'for(var i=0;i<3;i++){if(v[i]>m[i])process.exit(0);if(v[i]<m[i])process.exit(1)}'
    $reinstall = if ($ref) {
      "`$env:KOVO_INSTALL_REF='$ref'; irm https://raw.githubusercontent.com/$GithubRepo/$ref/install/install.ps1 ^| iex"
    } else {
      "irm https://raw.githubusercontent.com/$GithubRepo/$reinstallRef/install/install.ps1 ^| iex"
    }
    $shim = @(
      '@echo off',
      'rem Kovo CLI shim (written by install.ps1): runs the CLI in %USERPROFILE%\.kovo with the private Node runtime',
      'rem when present, otherwise with the system Node the installer found (empty when it downloaded the runtime).',
      'setlocal',
      'set "KOVO_ROOT=%~dp0.."',
      "set `"SYSTEM_NODE=$($systemNode.Replace('%', '%%'))`"",
      'if exist "%KOVO_ROOT%\runtime\node\node.exe" goto private',
      'if not defined SYSTEM_NODE goto stale',
      'if not exist "%SYSTEM_NODE%" goto stale',
      "`"%SYSTEM_NODE%`" -e `"$nodeOk`" >nul 2>&1 || goto stale",
      '"%SYSTEM_NODE%" "%KOVO_ROOT%\cli\bin\kovo.mjs" %*',
      'exit /b %ERRORLEVEL%',
      ':private',
      '"%KOVO_ROOT%\runtime\node\node.exe" "%KOVO_ROOT%\cli\bin\kovo.mjs" %*',
      'exit /b %ERRORLEVEL%',
      ':stale',
      'if not defined SYSTEM_NODE set "SYSTEM_NODE=%KOVO_ROOT%\runtime\node\node.exe"',
      ">&2 echo kovo: Node.js %SYSTEM_NODE% is missing or older than $NodeMinVersion; re-run the Kovo installer in PowerShell: $reinstall",
      'exit /b 1'
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $binDir 'kovo.cmd') -Value $shim -Encoding ASCII

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) { $entries = @($userPath -split ';' | Where-Object { $_ }) }
    if ($entries | Where-Object { $_.TrimEnd('\') -ieq $binDir }) {
      Say "PATH already contains $binDir"
    } else {
      [Environment]::SetEnvironmentVariable('Path', (@($binDir) + $entries) -join ';', 'User')
      Say "added $binDir to your user PATH"
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $binDir })) { $env:Path = "$binDir;$env:Path" }

    if ($systemNode) { Say "installed Kovo CLI ($installLabel) into $kovoDir, running on your Node.js v$systemNodeVersion" }
    else { Say "installed Kovo CLI ($installLabel) with Node.js v$NodeVersion into $kovoDir" }
    Say 'kovo works in this PowerShell session now; other already-open terminals need a restart.'
  } finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue }
  }

  if (-not $runSetup) {
    Say 'skipping setup (--no-setup). Next: kovo setup'
    return
  }
  & (Join-Path $binDir 'kovo.cmd') setup @setupArgs
  if ($LASTEXITCODE -ne 0) { Say "kovo setup exited with code $LASTEXITCODE; rerun 'kovo setup' to resume." }
}

Install-Kovo -PassThru $args
