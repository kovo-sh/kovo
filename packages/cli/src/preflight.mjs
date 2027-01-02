// `kovo setup` preflight: OS/version gate + sandbox backend, CPU arch, RAM, free disk, Windows virtualization,
// proxy/custom-CA hints, and reachability of the download hosts. Every host probe goes through injected
// `exec` / `fetch` / `statfs` so tests run hermetically. Of a proxy only host and port are reported (its value may embed credentials).
import { statfs } from 'node:fs/promises'
import { arch, release, totalmem } from 'node:os'
import { OPENROUTER_PLACE, providerAt } from './model-providers.mjs'
import { outsideFetch, ProxyError, proxyUse } from './outside-request.mjs'
import { sandboxOnDisk } from './sandbox-disk.mjs'
import { assertNever } from './util.mjs'

export const MIN_WINDOWS_BUILD = 19045
export const WINDOWS_11_BUILD = 22000
export const RECOMMENDED_RAM_BYTES = 8 * 1024 ** 3
/**
 * A whole new install. Kovo's two images take 5.4 GiB of it (measured, `sandbox-disk.mjs`); the rest is an estimate for the
 * sandbox's own system and the images, build cache and data of a lab. An install with one lab was seen to take 8.6 GB.
 */
export const REQUIRED_DISK_BYTES = 12 * 1024 ** 3
/**
 * Below this nothing works, also when all images are there. An estimate: Docker's programs or the VM's system image (0.2 GiB,
 * `runtime/vm-manifests.mjs`) may have to come back, and containers, logs and Kovo's database need room to write.
 */
export const MIN_DISK_BYTES = 1024 ** 3
export const REACHABILITY_TIMEOUT_MS = 5000
/** @param {string} endpoint the address of the model provider */
const reachabilityTargets = endpoint => [
  { host: 'ghcr.io', url: 'https://ghcr.io/v2/', purpose: 'Kovo container images' },
  { host: 'nodejs.org', url: 'https://nodejs.org/dist/', purpose: 'the pinned Node runtime' },
  { host: new URL(endpoint).host, url: `${endpoint}/models`, purpose: 'the model provider' },
]
const PROXY_VARS = [
  'HTTPS_PROXY',
  'https_proxy',
  'HTTP_PROXY',
  'http_proxy',
  'ALL_PROXY',
  'all_proxy',
  'NO_PROXY',
  'no_proxy',
]
const CA_VARS = [
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'REQUESTS_CA_BUNDLE',
  'CURL_CA_BUNDLE',
]
const TLS_TRUST_CODES = new Set([
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_UNTRUSTED',
])

/**
 * @typedef {{text: string, command: string | null}} Remediation
 * @typedef {{kind:'ok', id:string, summary:string}
 *   | {kind:'warn', id:string, summary:string, reason:string, remediation:Remediation[]}
 *   | {kind:'blocked', id:string, summary:string, reason:string, remediation:Remediation[]}} PreflightCheck
 * @typedef {'docker'|'wsl2'|'vz'|'qemu'} SandboxBackend
 * @typedef {{platform:string, osVersion:string|null, arch:string, totalMemBytes:number, freeDiskBytes:number|null,
 *   backend:SandboxBackend|null, windows:{virtualizationEnabled:boolean|null, vmPlatformEnabled:boolean|null}|null,
 *   proxyVars:string[], caVars:string[]}} PreflightFacts
 * @typedef {import('./outside-request.mjs').ProxyUse} ProxyUse
 * @typedef {{kind:'ready', facts:PreflightFacts, checks:PreflightCheck[], warnings:PreflightCheck[]}
 *   | {kind:'blocked', reason:string, remediation:Remediation[], facts:PreflightFacts, checks:PreflightCheck[],
 *       blockers:PreflightCheck[], warnings:PreflightCheck[]}} PreflightReport
 * @typedef {(command:string, args:string[], options?:{timeoutMs?:number}) =>
 *   Promise<{code:number, stdout:string, stderr:string}>} Exec
 * @typedef {{platform:string, arch:string, osRelease:string, totalMemBytes:number, kovoHome:string,
 *   env:Record<string,string|undefined>, exec:Exec, fetch:(url:string, init:{method:string, signal:AbortSignal}) =>
 *   Promise<{status:number}>, statfs:(path:string) => Promise<{bavail:number|bigint, bsize:number|bigint}>,
 *   sandbox:() => Promise<import('./sandbox-disk.mjs').SandboxOnDisk>, modelEndpoint?:string, timeoutMs?:number}} PreflightContext
 *   `sandbox`: what is already here of the sandbox; asked only when the disk has no room for a new install; `modelEndpoint`: the
 *   address of the AI model, absent for OpenRouter's
 */

const ok = (id, summary) => ({ kind: 'ok', id, summary })
const warn = (id, summary, reason, remediation) => ({
  kind: 'warn',
  id,
  summary,
  reason,
  remediation,
})
const blocked = (id, summary, reason, remediation) => ({
  kind: 'blocked',
  id,
  summary,
  reason,
  remediation,
})
const manual = text => ({ text, command: null })
/** RAM/disk as shown to the user, to one decimal (an "8 GB" VM reports a little under 8 GiB after firmware). */
const gibTenths = bytes => Math.round((bytes / 1024 ** 3) * 10) / 10
const gib = bytes => `${gibTenths(bytes).toFixed(1)} GB`

/** Windows build number from `os.release()` (`10.0.22631` -> 22631), or null. */
export function windowsBuild(osRelease) {
  const m = /^\d+\.\d+\.(\d+)/.exec(String(osRelease))
  return m ? Number(m[1]) : null
}

/** Major macOS version from `sw_vers -productVersion` output (`14.5` -> 14), or null. */
export function macosMajor(productVersion) {
  const m = /^(\d+)(?:\.\d+)*\s*$/.exec(String(productVersion).trim())
  return m ? Number(m[1]) : null
}

/** @param {PreflightContext} ctx @returns {Promise<{check:PreflightCheck, osVersion:string|null, backend:SandboxBackend|null}>} */
async function checkOs(ctx) {
  switch (ctx.platform) {
    case 'win32': {
      const build = windowsBuild(ctx.osRelease)
      const name = build !== null && build >= WINDOWS_11_BUILD ? 'Windows 11' : 'Windows 10'
      if (build === null || build < MIN_WINDOWS_BUILD) {
        return {
          osVersion: ctx.osRelease,
          backend: null,
          check: blocked(
            'os',
            `Windows ${ctx.osRelease}`,
            `Kovo needs Windows 10 build ${MIN_WINDOWS_BUILD} (22H2) or Windows 11 for WSL2.`,
            [
              manual(
                'Install the latest Windows updates (Settings > Windows Update), then run setup again.',
              ),
            ],
          ),
        }
      }
      return {
        osVersion: ctx.osRelease,
        backend: 'wsl2',
        check: ok('os', `${name} (build ${build}); sandbox: WSL2`),
      }
    }
    case 'darwin': {
      const res = await ctx.exec('sw_vers', ['-productVersion'], {
        timeoutMs: ctx.timeoutMs ?? REACHABILITY_TIMEOUT_MS,
      })
      const version = res.code === 0 ? res.stdout.trim() : ''
      const major = macosMajor(version)
      if (major === null) {
        return {
          osVersion: null,
          backend: null,
          check: blocked(
            'os',
            'macOS (unknown version)',
            'Could not read the macOS version with sw_vers.',
            [
              manual(
                'Run `sw_vers -productVersion` in Terminal; if it fails, repair or update macOS, then run setup again.',
              ),
            ],
          ),
        }
      }
      if (major >= 13)
        return {
          osVersion: version,
          backend: 'vz',
          check: ok('os', `macOS ${version}; sandbox: Apple Virtualization (vz)`),
        }
      if (major >= 11) {
        return {
          osVersion: version,
          backend: 'qemu',
          check: warn(
            'os',
            `macOS ${version}; sandbox: QEMU`,
            'macOS 11-12 lacks Apple Virtualization; the lab will run on slower QEMU emulation.',
            [
              manual(
                'Update to macOS 13 or newer for faster labs (System Settings > General > Software Update).',
              ),
            ],
          ),
        }
      }
      return {
        osVersion: version,
        backend: null,
        check: blocked(
          'os',
          `macOS ${version}`,
          'Kovo needs macOS 11 or newer to run its sandbox VM.',
          [manual('Update macOS to version 13 or newer, then run setup again.')],
        ),
      }
    }
    case 'linux':
      // Only the plan: the runtime step chooses, and its own record (`details.engine`) names the choice.
      return {
        osVersion: ctx.osRelease,
        backend: 'docker',
        check: ok('os', `Linux ${ctx.osRelease}; planned sandbox: the Kovo VM, or Docker on this machine without KVM`),
      }
    default:
      return {
        osVersion: ctx.osRelease,
        backend: null,
        check: blocked(
          'os',
          `${ctx.platform} ${ctx.osRelease}`,
          `Kovo supports macOS, Windows and Linux, not "${ctx.platform}".`,
          [manual('Run Kovo on a macOS, Windows or Linux machine.')],
        ),
      }
  }
}

/** @param {PreflightContext} ctx */
function checkArch(ctx) {
  if (ctx.arch === 'x64' || ctx.arch === 'arm64') return ok('arch', `CPU architecture ${ctx.arch}`)
  return blocked(
    'arch',
    `CPU architecture ${ctx.arch}`,
    `Kovo images are built for x64 and arm64 only, not ${ctx.arch}.`,
    [manual('Use a 64-bit x86 or ARM machine.')],
  )
}

/** @param {PreflightContext} ctx */
function checkRam(ctx) {
  // Compared as displayed, so the check never warns "under 8 GB" beside "8.0 GB RAM".
  if (gibTenths(ctx.totalMemBytes) >= gibTenths(RECOMMENDED_RAM_BYTES)) return ok('ram', `${gib(ctx.totalMemBytes)} RAM`)
  return warn(
    'ram',
    `${gib(ctx.totalMemBytes)} RAM`,
    'Under 8 GB of RAM: the sandbox and your app may run slowly or run out of memory.',
    [manual('Close other heavy apps before booting the lab, or use a machine with 8 GB or more.')],
  )
}

/** @param {PreflightContext} ctx @param {string} path @returns {Promise<number>} */
async function freeBytes(ctx, path) {
  const st = await ctx.statfs(path)
  return Number(st.bavail) * Number(st.bsize)
}

/**
 * What this install still needs: setup stops below `need`, and warns below `want`.
 * @param {import('./sandbox-disk.mjs').SandboxOnDisk} sandbox @returns {{need:number, want:number}}
 */
function diskNeed(sandbox) {
  switch (sandbox.kind) {
    case 'new': {
      const need = Math.max(MIN_DISK_BYTES, REQUIRED_DISK_BYTES - sandbox.bytes)
      return { need, want: need }
    }
    case 'kept': {
      // Only the missing images are certain. What labs still take is not: the kept data may have them already.
      const need = MIN_DISK_BYTES + sandbox.missingImageBytes
      return { need, want: Math.max(need, REQUIRED_DISK_BYTES - sandbox.bytes) }
    }
    case 'unknown':
      return { need: MIN_DISK_BYTES, want: REQUIRED_DISK_BYTES }
    default:
      return assertNever(sandbox, 'sandbox on disk')
  }
}

/** @param {import('./sandbox-disk.mjs').SandboxOnDisk} sandbox @param {number} want @returns {string} */
function lowDiskReason(sandbox, want) {
  return sandbox.kind === 'unknown'
    ? `Kovo could not tell how much of it is already on this computer (${sandbox.reason}). A new install needs about ${gib(want)}.`
    : `Kovo can start with the data it kept here, but a new lab may need more: about ${gib(want)} free is safe.`
}

/** @param {PreflightContext} ctx @returns {Promise<{check:PreflightCheck, freeDiskBytes:number|null}>} */
async function checkDisk(ctx) {
  let home
  try {
    home = await freeBytes(ctx, ctx.kovoHome)
  } catch (error) {
    return {
      freeDiskBytes: null,
      check: warn(
        'disk',
        'Free disk unknown',
        `Could not measure free disk space (${error.message}).`,
        [manual(`Make sure about ${gib(REQUIRED_DISK_BYTES)} is free in your home folder.`)],
      ),
    }
  }
  const result = check => ({ freeDiskBytes: home, check })
  // Enough for everything: no need to look at what is there, which can take a while.
  if (home >= REQUIRED_DISK_BYTES) return result(ok('disk', `${gib(home)} free disk`))
  const sandbox = await ctx.sandbox()
  const { need, want } = diskNeed(sandbox)
  // The sandbox may grow on another disk than the home folder (`/var/lib/docker`). A folder this computer does not have is in
  // the VM of that Docker, whose disk is in the home folder.
  const elsewhere = sandbox.folder === null ? null : await freeBytes(ctx, sandbox.folder).catch(() => null)
  const free = elsewhere ?? home
  const stop = (has, needs, where) =>
    result(blocked(
      'disk',
      `${gib(has)} free disk`,
      `Kovo needs about ${gib(needs)} free in ${where} for the sandbox and images.`,
      [manual(`Free up at least ${gib(needs - has)} of disk space, then run setup again.`)],
    ))
  if (free < need) return stop(free, need, free === home ? 'your home folder' : sandbox.folder)
  if (home < MIN_DISK_BYTES) return stop(home, MIN_DISK_BYTES, 'your home folder')
  if (free >= want) return result(ok('disk', `${gib(free)} free disk`))
  return result(warn('disk', `${gib(free)} free disk`, lowDiskReason(sandbox, want), [
    manual('Setup goes on. If the disk gets full, free some space and run setup again.'),
  ]))
}

// One non-admin PowerShell call: firmware virtualization per CPU, whether a hypervisor already runs (Windows reports
// VirtualizationFirmwareEnabled=False while Hyper-V/WSL2 is active), and the VirtualMachinePlatform install state.
export const WINDOWS_VIRT_SCRIPT = [
  '$p=@(Get-CimInstance Win32_Processor | ForEach-Object { $_.VirtualizationFirmwareEnabled })',
  '$h=(Get-CimInstance Win32_ComputerSystem).HypervisorPresent',
  '$f=Get-CimInstance Win32_OptionalFeature -Filter "Name=\'VirtualMachinePlatform\'"',
  '[pscustomobject]@{firmware=$p;hypervisorPresent=$h;vmPlatform=if($f){[int]$f.InstallState}else{$null}} | ConvertTo-Json -Compress',
].join('; ')

/** @param {PreflightContext} ctx */
async function checkWindowsVirtualization(ctx) {
  const res = await ctx.exec(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', WINDOWS_VIRT_SCRIPT],
    {
      timeoutMs: (ctx.timeoutMs ?? REACHABILITY_TIMEOUT_MS) * 3,
    },
  )
  let parsed = null
  if (res.code === 0) {
    try {
      parsed = JSON.parse(res.stdout.trim())
    } catch {
      parsed = null
    }
  }
  if (parsed === null || typeof parsed !== 'object') {
    return {
      facts: { virtualizationEnabled: null, vmPlatformEnabled: null },
      checks: [
        warn(
          'virtualization',
          'Virtualization status unknown',
          'Could not query virtualization through PowerShell.',
          [manual('Open Task Manager > Performance > CPU and confirm "Virtualization: Enabled".')],
        ),
      ],
    }
  }
  const firmware = [parsed.firmware].flat().filter(v => typeof v === 'boolean')
  const enabled =
    parsed.hypervisorPresent === true || (firmware.length > 0 && firmware.every(Boolean))
  const vmPlatformEnabled =
    parsed.vmPlatform === 1
      ? true
      : parsed.vmPlatform === null || parsed.vmPlatform === undefined
        ? null
        : false
  const checks = [
    enabled
      ? ok('virtualization', 'Hardware virtualization enabled')
      : blocked(
          'virtualization',
          'Hardware virtualization disabled',
          'Virtualization is turned off in your PC firmware, so WSL2 cannot start.',
          [
            manual(
              'Restart into UEFI/BIOS setup and enable Intel VT-x or AMD-V (SVM), then run setup again.',
            ),
          ],
        ),
    vmPlatformEnabled === true
      ? ok('vm_platform', 'Virtual Machine Platform already enabled')
      : ok(
          'vm_platform',
          'Virtual Machine Platform not enabled yet; setup enables it (one admin prompt, then a restart)',
        ),
  ]
  return { facts: { virtualizationEnabled: enabled, vmPlatformEnabled }, checks }
}

/**
 * What of Kovo does not use the proxy yet. Each part was read from the code: the engines get no proxy setting, the gate of a lab
 * build connects directly, and the Kovo server refuses a proxy for its requests.
 * @param {string} platform
 */
function proxyGap(platform) {
  switch (platform) {
    case 'win32':
      return "the installation of Docker in Kovo's WSL sandbox, image downloads and lab builds in it, and the Kovo server when it " +
        'calls the model'
    case 'darwin':
      return 'lab builds, and the Kovo server when it calls the model. For image downloads in Kovo\'s Mac VM it is not known'
    default:
      return "the installation of Docker in the Kovo VM, image downloads and lab builds (in the VM and in Kovo's own Docker), and the " +
        'Kovo server when it calls the model. A Docker you installed yourself downloads images through the proxy only if you gave it one'
  }
}

/** What Kovo does with the proxy; none is no check of its own. @param {ProxyUse} proxy @param {string[]} vars @param {string} platform */
function checkProxy(proxy, vars, platform) {
  const summary = `Detected proxy (${vars.join(', ')})`
  switch (proxy.kind) {
    case 'none':
      return []
    case 'unused':
      return [warn('proxy', summary, proxy.reason, [manual(proxy.fix)])]
    case 'used':
      return [warn(
        'proxy',
        summary,
        `Kovo's own downloads and the OpenRouter sign-in go through the proxy ${proxy.address}. Not yet through it: ${proxyGap(platform)}.`,
        [manual('If this computer reaches the internet only through the proxy, setup will stop at one of these parts. Use a network ' +
          'that also lets this computer out directly.')],
      )]
    default:
      return assertNever(proxy, 'proxy use')
  }
}

/**
 * What `kovo setup` tells the user of the proxy while setup goes on: a later step can stop because of it. Null: nothing.
 * @param {{checks?: PreflightCheck[]}} report @returns {string | null}
 */
export function proxyNote({ checks = [] }) {
  const check = checks.find(c => c.id === 'proxy')
  return check?.kind === 'warn' ? [check.reason, ...check.remediation.map(r => r.text)].join(' ') : null
}

/** Names (never values) of the variables of `names` that are set. @param {Record<string,string|undefined>} env @param {string[]} names */
const setVars = (env, names) => names.filter(k => typeof env[k] === 'string' && env[k] !== '')

/** @param {string[]} caVars @param {ProxyUse} proxy */
function checkCustomCa(caVars, proxy) {
  if (caVars.length === 0) return proxy.kind === 'none' ? [ok('network_hints', 'No proxy or custom CA configured')] : []
  return [warn(
    'network_hints',
    `Detected custom CA (${caVars.join(', ')})`,
    'The sandbox and lab containers must trust the same CA as this machine.',
    [manual('If image pulls or model calls fail, make sure that your CA bundle is readable.')],
  )]
}

/**
 * @param {PreflightContext} ctx @param {ProxyUse} proxy @param {{host:string, url:string, purpose:string}} target
 * @returns {Promise<PreflightCheck>}
 */
async function checkReachable(ctx, proxy, target) {
  const id = `reach_${target.host}`
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), ctx.timeoutMs ?? REACHABILITY_TIMEOUT_MS)
  try {
    const res = await ctx.fetch(target.url, { method: 'HEAD', signal: controller.signal })
    return ok(id, `${target.host} reachable (HTTP ${res.status})`)
  } catch (error) {
    const code = error?.cause?.code ?? error?.code
    if (TLS_TRUST_CODES.has(code)) {
      return warn(
        id,
        `${target.host} TLS not trusted`,
        `A TLS-intercepting proxy or custom CA blocked ${target.host} (${code}).`,
        [
          manual(
            'Point NODE_EXTRA_CA_CERTS at your organization CA bundle (PEM), then run setup again.',
          ),
        ],
      )
    }
    if (error instanceof ProxyError) {
      return warn(
        id,
        `${target.host} unreachable`,
        `Could not reach ${target.host}, needed for ${target.purpose}: ${error.message.replace(/\.$/, '')}.`,
        [manual(proxy.kind === 'unused'
          ? proxy.fix
          : `Check the proxy settings of this computer (${PROXY_VARS.filter(k => ctx.env[k]).join(', ')}), then run setup again.`)],
      )
    }
    const timedOut = proxy.kind === 'used' ? `timed out; ${proxy.variable} names the proxy ${proxy.address}` : 'timed out'
    const why = controller.signal.aborted ? timedOut : code ? String(code) : 'connection failed'
    return warn(
      id,
      `${target.host} unreachable`,
      `Could not reach ${target.host}, needed for ${target.purpose} (${why}).`,
      [manual(`Check your internet connection, VPN or proxy settings for ${target.host}.`)],
    )
  } finally {
    clearTimeout(timer)
  }
}

/**
 * None of the download hosts can be reached.
 * @param {ProxyUse} proxy @param {PreflightCheck} first the check of the first host @param {string} modelHost @returns {PreflightCheck}
 */
function offline(proxy, first, modelHost) {
  const none = `None of ghcr.io, nodejs.org or ${modelHost} is reachable, so Kovo cannot download its sandbox or call the model.`
  if (proxy.kind === 'none' || first.kind === 'ok') {
    return blocked('network', 'Offline', none, [manual('Connect to the internet (or configure HTTPS_PROXY), then run setup again.')])
  }
  return blocked('network', proxy.kind === 'used' ? 'No way out through the proxy' : 'Offline', `${none} ${first.reason}`, first.remediation)
}

/**
 * Run every preflight probe and fold them into a typed report. Blocked when any check blocks, or when none of the
 * download hosts is reachable (offline).
 * @param {PreflightContext} ctx @returns {Promise<PreflightReport>}
 */
export async function preflight(ctx) {
  const proxy = proxyUse(ctx.env)
  const targets = reachabilityTargets(ctx.modelEndpoint ?? providerAt(OPENROUTER_PLACE).endpoint)
  const [osResult, disk, windows, reach] = await Promise.all([
    checkOs(ctx),
    checkDisk(ctx),
    ctx.platform === 'win32' ? checkWindowsVirtualization(ctx) : Promise.resolve(null),
    Promise.all(targets.map(t => checkReachable(ctx, proxy, t))),
  ])
  const [proxyVars, caVars] = [setVars(ctx.env, PROXY_VARS), setVars(ctx.env, CA_VARS)]
  const checks = [
    osResult.check,
    checkArch(ctx),
    checkRam(ctx),
    disk.check,
    ...(windows?.checks ?? []),
    ...checkProxy(proxy, proxyVars, ctx.platform),
    ...checkCustomCa(caVars, proxy),
    ...reach,
  ]
  if (reach.every(c => c.kind !== 'ok')) {
    checks.push(offline(proxy, reach[0], targets[2].host))
  }
  const facts = {
    platform: ctx.platform,
    osVersion: osResult.osVersion,
    arch: ctx.arch,
    totalMemBytes: ctx.totalMemBytes,
    freeDiskBytes: disk.freeDiskBytes,
    backend: osResult.backend,
    windows: windows?.facts ?? null,
    proxyVars,
    caVars,
  }
  const blockers = checks.filter(c => c.kind === 'blocked')
  const warnings = checks.filter(c => c.kind === 'warn')
  if (blockers.length === 0) return { kind: 'ready', facts, checks, warnings }
  return {
    kind: 'blocked',
    reason: blockers.map(b => b.reason).join(' '),
    remediation: blockers.flatMap(b => b.remediation),
    facts,
    checks,
    blockers,
    warnings,
  }
}

/**
 * Real host probes for `preflight`, built from the CLI context (`createContext`): its runner, env and platform.
 * @param {ReturnType<typeof import('./util.mjs').createContext>} cliCtx @param {string} kovoHome
 * @returns {PreflightContext}
 */
export function hostPreflightContext(cliCtx, kovoHome) {
  return {
    platform: cliCtx.platform,
    arch: arch(),
    osRelease: release(),
    totalMemBytes: totalmem(),
    kovoHome,
    env: cliCtx.env,
    exec: cliCtx.runner,
    fetch: outsideFetch,
    statfs: path => statfs(path),
    sandbox: () => sandboxOnDisk(cliCtx, kovoHome),
  }
}
