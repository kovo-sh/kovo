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
#      `npm audit signatures`). With KOVO_INSTALL_REF (testers): packages\cli from a GitHub source zip instead, at the
#      commit whose server images (ghcr.io sha-<commit>) are published, so CLI and server come from one commit (main and
#      tags: the newest published first-parent commit; any other branch: its tip, with the nearest published
#      ancestor's server when the tip has none), recorded in .kovo\cli\install.json. Each case has one path: a failed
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
  $GithubApiUrl = 'https://api.github.com'
  $GhcrUrl = 'https://ghcr.io'
  # How many first-parent commits of KOVO_INSTALL_REF to check for published server images before giving up.
  $ImageWalkMaxCommits = '50'
  $NpmRegistry = 'https://registry.npmjs.org'
  $CliPackage = '@kovo-sh/cli'
  # `npm audit signatures` verifies registry signatures and provenance attestations from npm 9.5.0 on.
  $NpmAuditMinVersion = '9.5.0'

  # Test-only overrides, honored ONLY for loopback http://127.0.0.1 fixture servers (mirrors install.sh).
  $testNodeBase = $env:KOVO_INSTALL_TEST_NODE_BASE_URL
  $testCliBase = $env:KOVO_INSTALL_TEST_CLI_BASE_URL
  $testRegistry = $env:KOVO_INSTALL_TEST_NPM_REGISTRY_URL
  $testSha = $env:KOVO_INSTALL_TEST_NODE_SHA256
  $testGithubApi = $env:KOVO_INSTALL_TEST_GITHUB_API_URL
  $testGhcr = $env:KOVO_INSTALL_TEST_GHCR_URL
  foreach ($u in @($testNodeBase, $testCliBase, $testRegistry, $testGithubApi, $testGhcr)) {
    if ($u -and -not $u.StartsWith('http://127.0.0.1:')) { throw 'kovo-install: KOVO_INSTALL_TEST_* URLs must be http://127.0.0.1 fixtures.' }
  }
  if ($testSha -and -not $testNodeBase) { throw 'kovo-install: KOVO_INSTALL_TEST_NODE_SHA256 requires KOVO_INSTALL_TEST_NODE_BASE_URL.' }
  if ($testNodeBase) { $NodeBaseUrl = $testNodeBase }
  if ($testCliBase) { $CliBaseUrl = $testCliBase }
  if ($testRegistry) { $NpmRegistry = $testRegistry }
  if ($testGithubApi) { $GithubApiUrl = $testGithubApi }
  if ($testGhcr) { $GhcrUrl = $testGhcr }

  function Say([string]$msg) { Write-Host "kovo-install: $msg" }

  # Put $Dir first on the user PATH; $false when it is there already. The registry value is read and written as it is, with its kind:
  # [Environment]::GetEnvironmentVariable fills in %USERPROFILE% and the like, and would write that back into other programs' entries.
  # The CLI does the same (packages/cli/src/windows-user-path.mjs).
  function Add-UserPathEntry([string]$Dir) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
      $raw = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      # Windows itself makes this value a REG_EXPAND_SZ.
      $kind = if ($null -eq $raw) { 'ExpandString' } else { [string]$key.GetValueKind('Path') }
      if (@('String', 'ExpandString') -notcontains $kind) { throw "The user PATH in the registry is not text ($kind), so Kovo left it as it is." }
      foreach ($entry in ([string]$raw).Split(';')) {
        $place = if ($kind -eq 'ExpandString') { [Environment]::ExpandEnvironmentVariables($entry) } else { $entry }
        if ($place.TrimEnd('\') -ieq $Dir) { return $false }
      }
      $value = if ([string]$raw -eq '') { $Dir } else { "$Dir;$raw" }
      $key.SetValue('Path', $value, [Microsoft.Win32.RegistryValueKind]$kind)
    } finally { $key.Close() }
    # Changes nothing (no such variable exists), but .NET tells the running programs then that the environment has changed.
    [Environment]::SetEnvironmentVariable('KOVO_PATH_CHANGED', [NullString]::Value, 'User')
    return $true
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

  # A failed first install removes the ~\.kovo it created, so a failed install changes nothing.
  $kovoExisted = Test-Path -LiteralPath $kovoDir
  $installed = $false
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
        # `kovo` sends its requests through a proxy with this function of Node.js (packages/cli/src/outside-request.mjs).
        if ($systemNode -and ($env:HTTPS_PROXY -or $env:HTTP_PROXY)) {
          $canUseProxy = (& $systemNode -p "typeof require('http').setGlobalProxyFromEnv" 2>$null | Out-String).Trim()
          if ($canUseProxy -ne 'function') {
            Say "your Node.js v$systemNodeVersion at $systemNode is too old to use your proxy; using Kovo's own Node.js"
            $systemNode = ''
            $systemNodeVersion = ''
          }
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
    $nodeExe = if ($systemNode) { $systemNode } else { Join-Path (Join-Path $nodeExtract $nodeDist) 'node.exe' }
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
      $reinstallRef = $ref
      # The picker (Node's fetch; NODE_USE_ENV_PROXY honors HTTPS_PROXY on Node 24+) is shared verbatim with install.sh.
      $pickJs = @'
// Embedded verbatim in install/install.sh and install/install.ps1 (tests/cli-installer.test.ts pins the copies equal).
// Picks the commit whose server images exist, so a git-ref install runs the server built from its own commit.
// main and tags install the CLI from the picked commit (exact pair); any other branch keeps its tip CLI and pins the
// nearest ancestor with images when its tip has none. argv, one of:
//   pick <ref> <owner/repo> <GitHub API base> <ghcr.io base> <walk limit>
//   download <url> <file>   (the source archive of the picked commit, so every GitHub call has the same retry rule)
// `pick` stdout: line 1 = the commit to install the CLI from, line 2 = install.json `server` (JSON), line 3 only when newer
// commits were skipped = install.json `behind` (JSON). Notes go to stderr.
import { createWriteStream } from 'node:fs'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

const [command, ...args] = process.argv.slice(2)
const manifestTypes = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ')
const say = msg => process.stderr.write(`kovo-install: ${msg}\n`)
const fail = msg => {
  process.stderr.write(`kovo-install: error: ${msg}\n`)
  process.exit(1)
}
const short = sha => sha.slice(0, 7)
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

// Seconds to wait before each new try of a call that got HTTP 500-599 or lost its connection.
const RETRY_PAUSES = [2, 4, 8]
const AGAIN = 'Wait a minute, then run the same line again.'
const toldRetry = new Set()

// `HTTP 404: <GitHub's message>`; the status alone when the body is not JSON (an outage page is HTML).
function statusOf(answer) {
  let message
  try {
    message = JSON.parse(answer.body)?.message
  } catch {
    message = undefined
  }
  return typeof message === 'string' && message !== '' ? `HTTP ${answer.status}: ${message}` : `HTTP ${answer.status}`
}
// When a rate limit ends: `retry-after` (seconds or a date), else the reset time of a used-up quota.
function limitEnd(headers) {
  const after = headers.get('retry-after')
  const reset = headers.get('x-ratelimit-reset')
  let at = NaN
  if (after) at = /^\d+$/.test(after) ? Date.now() + Number(after) * 1000 : Date.parse(after)
  else if (reset && (headers.get('x-ratelimit-remaining') ?? '0') === '0') at = Number(reset) * 1000
  const end = new Date(Math.ceil(at / 60_000) * 60_000)
  if (Number.isNaN(end.getTime())) return AGAIN
  const minutes = Math.max(1, Math.ceil((at - Date.now()) / 60_000))
  const clock = `${String(end.getHours()).padStart(2, '0')}:${String(end.getMinutes()).padStart(2, '0')}`
  return `Run the same line again after ${clock} (in ${plural(minutes, 'minute')}).`
}

// Every call to GitHub and ghcr.io. Resolves { status, body } for an answer the caller must judge; an outage that
// outlasts the retries and a rate limit stop the install here. `what` starts the error message.
async function ask(service, what, url, init = {}, read = res => res.text()) {
  // Only a loopback fixture can shorten the pauses.
  const secondMs = url.startsWith('http://127.0.0.1:') ? Number(process.env.KOVO_INSTALL_TEST_SECOND_MS ?? 1000) : 1000
  const headers = { 'user-agent': 'kovo-install', ...init.headers }
  for (let attempt = 0; ; attempt += 1) {
    let problem
    let advice = AGAIN
    try {
      const res = await fetch(url, { redirect: 'manual', ...init, headers })
      const answer = { status: res.status, body: await read(res) }
      // ghcr.io also answers 403 for an image that is not public.
      if (res.status === 429 || (res.status === 403 && service === 'GitHub')) {
        fail(`${what}: ${service} limits how many requests it takes from this network (${statusOf(answer)}). ${limitEnd(res.headers)}`)
      }
      if (res.status < 500) return answer
      problem = statusOf(answer)
    } catch (error) {
      // fetch wraps every network error; a bare system error is this computer's (a full disk).
      if (error?.syscall) fail(`${what}: ${error.message}`)
      problem = `no answer from ${new URL(url).origin}: ${error?.cause?.message || error?.cause?.code || error?.message || error}`
      advice = `Check your internet connection. ${AGAIN}`
    }
    if (attempt === RETRY_PAUSES.length) fail(`${what} (${problem}). ${advice}`)
    if (!toldRetry.has(service)) say(`${service} has a problem (${problem}); trying again`)
    toldRetry.add(service)
    await new Promise(resolve => setTimeout(resolve, RETRY_PAUSES[attempt] * secondMs))
  }
}
const isOk = answer => answer.status >= 200 && answer.status < 300
function parsed(answer) {
  try {
    return JSON.parse(answer.body)
  } catch {
    return null
  }
}

if (command === 'download') {
  const [url, file] = args
  const what = `could not download ${url}`
  const save = async res => {
    if (!res.ok || res.body === null) return res.text()
    await pipeline(Readable.fromWeb(res.body), createWriteStream(file))
    return ''
  }
  const answer = await ask('GitHub', what, url, { headers: { 'accept-encoding': 'identity' } }, save)
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  process.exit(0)
}

const [ref, repo, apiBase, ghcrBase, walkLimit] = args
const owner = repo.split('/')[0]
const images = [`${owner}/kovo`, `${owner}/kovo-worker`]
const githubJson = { headers: { accept: 'application/vnd.github+json' } }

// One page of `git log <sha>` (newest first), indexed by commit id. A long list takes GitHub seconds, and one of the
// newest commits nearly always has images: ask for few, and for more each time none of them fits (GitHub's maximum is 100).
const commits = new Map()
let pageSize = 10
async function loadHistory(start) {
  const url = `${apiBase}/repos/${repo}/commits?sha=${encodeURIComponent(start)}&per_page=${pageSize}`
  pageSize = Math.min(pageSize * 3, 100)
  const what = `GitHub could not list the commits of ${start} in ${repo}`
  const answer = await ask('GitHub', what, url, githubJson)
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  const page = parsed(answer)
  if (!Array.isArray(page) || page.length === 0) fail(`GitHub listed no commits for ${start} in ${repo}.`)
  for (const commit of page) {
    if (typeof commit?.sha !== 'string' || !/^[0-9a-f]{40}$/.test(commit.sha)) {
      fail(`GitHub returned a malformed commit for ${start} in ${repo}.`)
    }
    commits.set(commit.sha, commit)
  }
  return page[0].sha
}

// Anonymous pull token per image (the public ghcr.io token endpoint), then a HEAD on the tag's manifest.
const tokens = new Map()
async function pullToken(image) {
  if (!tokens.has(image)) {
    const url = `${ghcrBase}/token?scope=repository:${image}:pull&service=ghcr.io`
    const what = `ghcr.io gave no anonymous pull token for ${image}`
    const answer = await ask('ghcr.io', what, url)
    if (!isOk(answer)) fail(`${what} (HTTP ${answer.status}).`)
    const body = parsed(answer)
    if (typeof body?.token !== 'string' || body.token === '') fail(`ghcr.io sent no pull token for ${image}.`)
    tokens.set(image, body.token)
  }
  return tokens.get(image)
}
const registryHeaders = async image => ({ accept: manifestTypes, authorization: `Bearer ${await pullToken(image)}` })
async function hasImage(image, tag) {
  const url = `${ghcrBase}/v2/${image}/manifests/${tag}`
  const headers = await registryHeaders(image)
  const what = `cannot tell whether ghcr.io/${image}:${tag} is published`
  const { status } = await ask('ghcr.io', what, url, { method: 'HEAD', headers })
  if (status === 200) return true
  if (status === 404) return false
  return fail(`${what} (HTTP ${status}).`)
}
// A manifest or an image's config, as JSON; null when ghcr.io has none of that name.
async function registryJson(image, path) {
  const what = `cannot read ${path} of ghcr.io/${image}`
  // ghcr.io redirects a config to its storage; fetch does not send the token there.
  const init = { redirect: 'follow', headers: await registryHeaders(image) }
  const answer = await ask('ghcr.io', what, `${ghcrBase}/v2/${image}/${path}`, init)
  if (answer.status === 404) return null
  if (!isOk(answer)) fail(`${what} (HTTP ${answer.status}).`)
  return parsed(answer) ?? fail(`${what} (it is not JSON).`)
}
// Whether the image under this tag says, on every platform, that it was built from exactly this commit.
async function isBuiltFrom(image, tag, sha) {
  const top = await registryJson(image, `manifests/${tag}`)
  if (top === null) return false
  // An index also lists what the build says about itself, under no real platform.
  const builds = Array.isArray(top.manifests)
    ? await Promise.all(
        top.manifests.filter(m => m?.platform?.os === 'linux').map(m => registryJson(image, `manifests/${m.digest}`)),
      )
    : [top]
  const configs = await Promise.all(builds.map(build => build && registryJson(image, `blobs/${build.config?.digest}`)))
  return configs.length > 0 && configs.every(c => c?.config?.Labels?.['org.opencontainers.image.revision'] === sha)
}
// The tag under which both images of a commit are published, or null. The full commit names it. Commits published before that
// name existed have only the first 7 characters, which another commit can share: there the images themselves must name the commit.
async function publishedTag(sha) {
  const all = async test => (await Promise.all(images.map(test))).every(Boolean)
  const full = `sha-${sha}`
  if (await all(image => hasImage(image, full))) return full
  const old = `sha-${short(sha)}`
  return (await all(image => isBuiltFrom(image, old, sha))) ? old : null
}

async function isTag(name) {
  const what = `GitHub could not look up tag ${name} in ${repo}`
  const answer = await ask('GitHub', what, `${apiBase}/repos/${repo}/git/ref/tags/${name}`, githubJson)
  if (answer.status === 404) return false
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  return true
}

// First-parent history, newest first: the commits main was actually at, each of which published its own images.
const cliFollowsImage = ref === 'main' || (await isTag(ref))
const tip = await loadHistory(ref)
let sha = tip
let picked = null
let imageTag = null
let walked = 0
while (walked < Number(walkLimit)) {
  if (!commits.has(sha)) await loadHistory(sha)
  walked += 1
  imageTag = await publishedTag(sha)
  if (imageTag !== null) {
    picked = sha
    break
  }
  const parent = commits.get(sha).parents?.[0]?.sha
  if (typeof parent !== 'string') break
  sha = parent
}
if (picked === null) {
  fail(
    `none of the newest ${plural(walked, 'first-parent commit')} of ${ref} has both ghcr.io/${images[0]} and ` +
      `ghcr.io/${images[1]} sha- images. Images publish about 5 minutes after a push to main: retry then, or ` +
      'install the latest release (unset KOVO_INSTALL_REF).',
  )
}

const skipped = walked - 1
if (picked === tip) {
  process.stdout.write(`${tip}\n${JSON.stringify({ kind: 'exact', imageTag })}\n`)
} else if (cliFollowsImage) {
  say(
    `skipped ${plural(skipped, 'newer commit')} on ${ref} whose server images are still building; ` +
      `installing ${short(picked)} (CLI and server from the same commit)`,
  )
  const behind = JSON.stringify({ newestCommit: tip, skipped })
  process.stdout.write(`${picked}\n${JSON.stringify({ kind: 'exact', imageTag })}\n${behind}\n`)
} else {
  say(
    `warning: ${ref} (${short(tip)}) has no published server image, so the server is older than the CLI: ` +
      `it runs ${imageTag}, the nearest ancestor with images (${plural(skipped, 'commit')} older).`,
  )
  process.stdout.write(`${tip}\n${JSON.stringify({ kind: 'nearest_image', imageTag, imageCommit: picked })}\n`)
}
'@
      $pickPath = Join-Path $stage 'pick-commit.mjs'
      [System.IO.File]::WriteAllText($pickPath, $pickJs)
      Say "looking up the newest commit of $ref with published server images"
      # Native stderr must not become a terminating error under ErrorActionPreference=Stop (Windows PowerShell 5.1).
      function Invoke-Picker([string[]]$PickerArgs) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $previousProxyFlag = $env:NODE_USE_ENV_PROXY
        $env:NODE_USE_ENV_PROXY = '1'
        try { & $nodeExe $pickPath @PickerArgs; $pickerCode = $LASTEXITCODE }
        finally { $ErrorActionPreference = $previous; $env:NODE_USE_ENV_PROXY = $previousProxyFlag }
        if ($pickerCode -ne 0) { throw 'kovo-install: the install stopped. The error line above says why and what to do.' }
      }
      $pick = @(Invoke-Picker @('pick', $ref, $GithubRepo, $GithubApiUrl, $GhcrUrl, $ImageWalkMaxCommits))
      $commit = if ($pick.Count -ge 1) { [string]$pick[0] } else { '' }
      $serverJson = if ($pick.Count -ge 2) { [string]$pick[1] } else { '' }
      $behindMember = if ($pick.Count -ge 3) { ",`"behind`":$([string]$pick[2])" } else { '' }
      if ($commit -cnotmatch '^[0-9a-f]{40}$' -or -not $serverJson.StartsWith('{')) {
        throw "kovo-install: could not pick a commit of $ref (got '$commit')."
      }
      $installLabel = "$ref @ $($commit.Substring(0, 12))"
      Say "downloading Kovo CLI at $installLabel"
      $srcZip = Join-Path $stage 'kovo-src.zip'
      Invoke-Picker @('download', "$CliBaseUrl/$GithubRepo/zip/$commit", $srcZip)

      # Extract only <top>/packages/cli/** and the guide's pages, entry by entry: the full repo has paths that overflow MAX_PATH.
      $cliStage = Join-Path $stage 'cli'
      $archive = [System.IO.Compression.ZipFile]::OpenRead($srcZip)
      try {
        # get_Entries() as a method call: a throwing property getter is swallowed by PowerShell, which would turn an
        # unreadable archive (e.g. a tracked path with a control character) into an empty loop and blame the ref.
        try { $entries = @($archive.get_Entries()) }
        catch { throw "kovo-install: the source archive of $installLabel is unreadable on Windows: $($_.Exception.Message)" }
        if ($entries.Count -eq 0) { throw "kovo-install: the source archive of $installLabel has no entries (download truncated?)." }
        foreach ($entry in $entries) {
          $name = $entry.FullName -replace '\\', '/'
          $slash = $name.IndexOf('/')
          if ($slash -lt 0) { continue }
          $rest = $name.Substring($slash + 1)
          # The pages are what `kovo guide` prints, as the npm package brings them. INVENTORY.md is not one of them.
          if ($rest -match '^docs/llms-install/([^/]+\.md)$' -and $Matches[1] -ne 'INVENTORY.md') { $rel = "guide/$($Matches[1])" }
          elseif ($rest.StartsWith('packages/cli/')) { $rel = $rest.Substring('packages/cli/'.Length) }
          else { continue }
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
      # A ref from before `kovo guide` has pages, but no guide.md.
      $guideStage = Join-Path $cliStage 'guide'
      if ((Test-Path -LiteralPath $guideStage) -and -not (Test-Path -LiteralPath (Join-Path $guideStage 'guide.md'))) {
        Remove-Item -Recurse -Force -LiteralPath $guideStage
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
      # Install metadata for `kovo --version` and the server image pin, the same install.json install.sh writes ($ref
      # passed the ref check above, $commit is 40 hex, $serverJson is the picker's own JSON.stringify: no escaping needed).
      # An npm install needs none: it pins v<version>. `behind` lists the newer commits this install skipped.
      Set-Content -LiteralPath (Join-Path $cliDir 'install.json') -Value "{`"ref`":`"$ref`",`"commit`":`"$commit`",`"server`":$serverJson$behindMember}" -Encoding ASCII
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
    # The one envelope an agent reads on stdout when there is no Node.js to print it. cmd.exe prints `|` inside double quotes as
    # it is, so no string in it may hold a double quote.
    $setRef = if ($ref) { "`$env:KOVO_INSTALL_REF='$ref'; " } else { '' }
    $fixRef = if ($ref) { $ref } else { $reinstallRef }
    $fix = "`$env:KOVO_INSTALL_NO_SETUP='1'; ${setRef}irm https://raw.githubusercontent.com/$GithubRepo/$fixRef/install/install.ps1 | iex"
    $noNode = '{"schemaVersion":"kovo.agent/v1","command":"kovo","status":"env_missing","exitCode":4,"data":{"message":' +
      '"The Node.js that runs Kovo is missing or older than ' + $NodeMinVersion +
      '. Re-run the Kovo installer in PowerShell: it keeps your setup and data."},"warnings":[],"remediation":[{"code":"next_step",' +
      '"message":"Re-run the Kovo installer in PowerShell, then run the same kovo command again","command":"' + $fix +
      '"}],"telemetry":{"durationMs":0,"runId":null}}'
    $shim = @(
      '@echo off',
      'rem Kovo CLI shim (written by the Kovo installer): runs the CLI in %USERPROFILE%\.kovo with the private Node runtime',
      'rem when present, otherwise with the system Node the installer found (empty when it downloaded the runtime),',
      'rem otherwise with the node.exe on PATH: an update can remove the folder the found Node was in.',
      'setlocal',
      'set "KOVO_ROOT=%~dp0.."',
      "set `"SYSTEM_NODE=$($systemNode.Replace('%', '%%'))`"",
      'if exist "%KOVO_ROOT%\runtime\node\node.exe" goto private',
      'if not defined SYSTEM_NODE goto onpath',
      'if not exist "%SYSTEM_NODE%" goto onpath',
      "`"%SYSTEM_NODE%`" -e `"$nodeOk`" >nul 2>&1 || goto onpath",
      '"%SYSTEM_NODE%" "%KOVO_ROOT%\cli\bin\kovo.mjs" %*',
      'exit /b %ERRORLEVEL%',
      ':onpath',
      # Searches PATH only, never the current folder (which `node` alone or `where node` would try first).
      'set "PATH_NODE="',
      'for %%N in (node.exe) do set "PATH_NODE=%%~$PATH:N"',
      'if not defined PATH_NODE goto stale',
      "`"%PATH_NODE%`" -e `"$nodeOk`" >nul 2>&1 || goto stale",
      '"%PATH_NODE%" "%KOVO_ROOT%\cli\bin\kovo.mjs" %*',
      'exit /b %ERRORLEVEL%',
      ':private',
      '"%KOVO_ROOT%\runtime\node\node.exe" "%KOVO_ROOT%\cli\bin\kovo.mjs" %*',
      'exit /b %ERRORLEVEL%',
      ':stale',
      'if "%~1"=="" goto plain',
      'if "%~1"=="--json" goto json',
      'shift /1',
      'goto stale',
      ':json',
      "echo $noNode",
      'exit /b 4',
      ':plain',
      'if not defined SYSTEM_NODE set "SYSTEM_NODE=%KOVO_ROOT%\runtime\node\node.exe"',
      ">&2 echo kovo: Node.js %SYSTEM_NODE% is missing or older than $NodeMinVersion; re-run the Kovo installer in PowerShell: $reinstall",
      'exit /b 1'
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $binDir 'kovo.cmd') -Value $shim -Encoding ASCII

    if (Add-UserPathEntry $binDir) { Say "added $binDir to your user PATH" } else { Say "PATH already contains $binDir" }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $binDir })) { $env:Path = "$binDir;$env:Path" }

    if ($systemNode) { Say "installed Kovo CLI ($installLabel) into $kovoDir, running on your Node.js v$systemNodeVersion" }
    else { Say "installed Kovo CLI ($installLabel) with Node.js v$NodeVersion into $kovoDir" }
    if (Test-Path -LiteralPath (Join-Path $cliDir 'guide\guide.md')) {
      Say 'coding agents: go on with the guide of this Kovo, unless you have read it already (then do not open it again):'
      Say '    & "$HOME\.kovo\bin\kovo.cmd" guide'
    } else {
      # An older Kovo has no `kovo guide`: its guide is on the web.
      $guideRef = if ($ref) { $commit } else { $reinstallRef }
      Say 'coding agents: go on with the guide for this version:'
      Say "    https://raw.githubusercontent.com/$GithubRepo/$guideRef/docs/llms-install.md"
    }
    Say 'kovo works in this PowerShell session now; other already-open terminals need a restart.'
    $installed = $true
  } finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue }
    if (-not $installed -and -not $kovoExisted -and (Test-Path -LiteralPath $kovoDir)) {
      Remove-Item -Recurse -Force -LiteralPath $kovoDir -ErrorAction SilentlyContinue
    }
  }

  if (-not $runSetup) {
    Say 'skipping setup (--no-setup). Next: kovo setup'
    return
  }
  & (Join-Path $binDir 'kovo.cmd') setup @setupArgs
  if ($LASTEXITCODE -ne 0) { Say "kovo setup exited with code $LASTEXITCODE; rerun 'kovo setup' to resume." }
}

Install-Kovo -PassThru $args
