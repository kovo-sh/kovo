// `kovo doctor`: structured PASS/WARN/FAIL diagnostics for the local Kovo stack; independent probes run in
// parallel and every check carries informational `durationMs` plus a remediation `hint` when not PASS.
import { existsSync, readFileSync } from 'node:fs'
import { request } from 'node:http'
import { release } from 'node:os'
import { join } from 'node:path'
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { activeDockerEndpoint } from './docker-socket.mjs'
import { dockerApiHint, dockerDownCheck, behindDocker, hostNeeds, profileBehindDocker, refusalOf } from './doctor-engine-down.mjs'
import {
  check, containerLimitsChecks, engineHost, FAIL, firstLine, foldersCheck, isProbeFailure, LIMITS_TITLE, PASS, SCAN_WORKER_TITLE,
  scanWorkerCheck, WARN,
} from './doctor-scan-checks.mjs'
import { keptData, keptDataChecks } from './kept-data.mjs'
import { inspectGate } from './lab-copy-gate.mjs'
import { DEGRADED_DOCKER_HINT, checkHealth, degradedDockerRemediation, describeHealth, resolveHome } from './rpc.mjs'
import { offSinceDown } from './runtime/index.mjs'
import { engineProcess, SERVICE_NAME } from './runtime/linux.mjs'
import { checkBuildx, checkCompose, updateDockerTool } from './runtime/docker-tools.mjs'
import { engineInUse, reusedDockerNote } from './runtime/reused-docker.mjs'
import { KEEPER_BY_HAND, keeperState, keepWslUp } from './runtime/wsl-guest.mjs'
import { offText } from './sandbox-stop.mjs'
import { setupLogFile } from './setup-log.mjs'
import { selectedLinuxEngine, setupStatePath } from './setup-state.mjs'
import {
  BUNDLED_COMPOSE, BUNDLED_SECCOMP, MIN_DOCKER_API_VERSION, checkChromiumSandbox, checkDockerApiVersion, compose, localLabConsent,
  maybePrintUpdateHint, resolveStackConfig, runCompose, runStackDocker, stackDockerSocket, stackPaths,
} from './stack.mjs'
import { checkServer, describePin, describeRunning, nearestImageWarning, runningFromLabels, serverFixCommand } from './server-pin.mjs'
import { printedCommand } from './user-command.mjs'
import { CliError, table } from './util.mjs'
import { MIN_NODE_VERSION, compareVersions, nodeRuntimeLabel } from './version.mjs'

const ENGINE_PROFILE_TIMEOUT_MS = 3_000
/** Container-side path where docker-proxy mounts the host engine socket (bundled docker-compose.yml). */
const PROXY_SOCK_TARGET = '/var/run/docker.sock'
/** `stackDockerSocket` source for the engine inside the kovo WSL distro (its socket is not reachable from Windows). */
const WSL_SOCKET_SOURCE = 'kovo WSL distro'
/** The checks that ask Docker or the Kovo server. */
const TITLES = Object.freeze({
  docker: 'Docker CLI & daemon',
  'docker-api': `Docker Engine API >= ${MIN_DOCKER_API_VERSION}`,
  'apparmor-userns': 'Chromium sandbox (user namespaces)',
  compose: 'docker compose v2',
  buildx: 'docker buildx (lab image builds)',
  health: 'Kovo /health',
  isolation: 'Docker isolation (docker-proxy EXEC=0, no docker.sock in kovo)',
  'worker-image': 'kovo-worker image',
  'server-image': 'Kovo server image matches this CLI',
  'scan-worker': SCAN_WORKER_TITLE,
  'container-limits': LIMITS_TITLE,
})
/** Those of them that Kovo needs whether or not its server runs. */
const ALWAYS_REQUIRED = new Set(['docker', 'docker-api', 'compose', 'buildx', 'container-limits'])

const isDockerSock = path => /(^|\/)docker\.sock$/.test(String(path ?? ''))

function parseJson(text) {
  try {
    return JSON.parse(String(text ?? ''))
  } catch {
    return undefined
  }
}

async function containerId(ctx, config, service) {
  const res = await compose(ctx, config, ['ps', '-q', service])
  return res.code === 0 ? firstLine(res.stdout) : ''
}

async function inspectContainer(probes, id) {
  if (!id) return null
  const res = await probes.docker(['inspect', id])
  const parsed = res.code === 0 ? parseJson(res.stdout) : undefined
  return Array.isArray(parsed) ? parsed[0] ?? null : null
}

/** Static isolation contract from the resolved compose model (`docker compose config --format json`). */
export function evaluateComposeIsolation(model) {
  const problems = []
  const kovo = model?.services?.kovo
  const proxy = model?.services?.['docker-proxy']
  if (!kovo || !proxy) return ['compose model is missing the kovo or docker-proxy service']
  for (const v of kovo.volumes ?? []) {
    const source = typeof v === 'string' ? v.split(':')[0] : v?.source
    const target = typeof v === 'string' ? v.split(':')[1] : v?.target
    if (isDockerSock(source) || isDockerSock(target)) problems.push('kovo mounts the Docker socket')
  }
  if (kovo.privileged === true) problems.push('kovo runs privileged')
  const env = Array.isArray(proxy.environment)
    ? Object.fromEntries(proxy.environment.map(e => String(e).split('=')))
    : proxy.environment ?? {}
  if (String(env.EXEC) !== '0') problems.push('docker-proxy does not set EXEC=0')
  if (!(kovo.security_opt ?? []).some(o => /^seccomp[=:]/.test(String(o)) && !/unconfined/.test(String(o)))) {
    problems.push('kovo has no Chromium seccomp profile (security_opt seccomp=...)')
  }
  return problems
}

/**
 * Runtime isolation contract from `docker inspect` of the running containers. Each side is
 * `{ id, inspected }`: a running container (non-empty id) that could not be inspected fails closed.
 */
export function evaluateRuntimeIsolation(kovo, proxy) {
  const problems = []
  if (kovo.id && !kovo.inspected) problems.push('cannot inspect running kovo container')
  if (kovo.inspected) {
    const k = kovo.inspected
    if ((k.Mounts ?? []).some(m => isDockerSock(m.Source) || isDockerSock(m.Destination))) {
      problems.push('running kovo container mounts /var/run/docker.sock')
    }
    if (k.HostConfig?.Privileged === true) problems.push('running kovo container is privileged')
    const opts = (k.HostConfig?.SecurityOpt ?? []).map(String)
    // `docker inspect` inlines a custom profile as `seccomp=<json>`; only the literal `unconfined` disables it.
    if (!opts.some(o => /^seccomp[=:]/.test(o) && o.slice('seccomp='.length).trim() !== 'unconfined')) {
      problems.push('running kovo container has no seccomp profile')
    }
    if (!opts.some(o => /^no-new-privileges(?:[=:]true)?$/.test(o))) problems.push('running kovo container lacks no-new-privileges')
    if (!(k.HostConfig?.CapDrop ?? []).some(c => String(c).toUpperCase() === 'ALL')) {
      problems.push('running kovo container does not drop ALL capabilities')
    }
  }
  if (proxy.id && !proxy.inspected) problems.push('cannot inspect running docker-proxy container')
  if (proxy.inspected) {
    const env = new Set(proxy.inspected.Config?.Env ?? [])
    if (!env.has('EXEC=0')) problems.push('running docker-proxy lacks EXEC=0')
  }
  return problems
}

/**
 * Times one check: `durationMs` is informational telemetry (never a pass/fail threshold). Each check is an
 * independent promise so `runDoctor` overlaps every Docker / HTTP probe while keeping the report order fixed.
 */
async function timed(ctx, build) {
  const started = ctx.now()
  const result = await build()
  return { ...result, durationMs: Math.max(0, ctx.now() - started) }
}

async function dockerEndpoint(ctx) {
  const endpoint = await activeDockerEndpoint(ctx)
  if (!endpoint) throw new Error('Could not resolve the active Docker context. Check `docker context inspect`.')
  return endpoint
}

function readEngine(socketPath, path, signal) {
  return new Promise((resolve, reject) => {
    const fail = error => reject(new Error(`${path}: ${error.message}`, { cause: error }))
    const req = request(
      { socketPath, path, signal, agent: false, headers: { host: 'docker' } },
      res => {
        res.on('error', fail)
        if (res.statusCode < 200 || res.statusCode > 299) {
          res.destroy()
          fail(new Error(`HTTP ${res.statusCode}`))
          return
        }
        if (path === '/_ping') {
          res.on('end', () => resolve(res.headers))
          res.resume()
          return
        }
        let body = ''
        res.setEncoding('utf8')
        res.on('data', chunk => {
          body += chunk
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(body))
          } catch (error) {
            fail(error)
          }
        })
      },
    )
    req.on('error', fail)
    req.end()
  })
}

function stringFact(value) {
  return typeof value === 'string' ? value : ''
}

/**
 * Engine API reader over a host-reachable Unix socket.
 * @returns {{ version: () => Promise<any>, info: () => Promise<any>, ping: () => Promise<Record<string, string>>,
 *   libpodInfo: () => Promise<any> }}
 */
function socketEngineReader(socketPath, signal) {
  return {
    version: () => readEngine(socketPath, '/version', signal),
    info: () => readEngine(socketPath, '/info', signal),
    ping: () => readEngine(socketPath, '/_ping', signal),
    libpodInfo: () => readEngine(socketPath, '/libpod/info', signal),
  }
}

/**
 * Engine reader through the runtime adapter, for an engine whose socket lives inside a VM boundary the host cannot
 * open (the kovo WSL distro). The docker CLI reports the same /version server and /info documents; it has no
 * /_ping headers, so the builder is unreported.
 */
function cliEngineReader(probes) {
  const json = async args => {
    const res = await probes.docker(args)
    if (res.code !== 0) throw new Error(`docker ${args[0]} failed: ${firstLine(res.stderr) || `exit ${res.code}`}`)
    return JSON.parse(String(res.stdout))
  }
  return {
    version: () => json(['version', '--format', '{{json .Server}}']),
    info: () => json(['info', '--format', '{{json .}}']),
    ping: async () => ({}),
    libpodInfo: async () => {
      throw new Error('Podman is not used inside the kovo WSL distro.')
    },
  }
}

async function engineProfile(ctx, reader) {
  const [version, info, ping] = await Promise.all([reader.version(), reader.info(), reader.ping()])
  const components = Array.isArray(version?.Components)
    ? version.Components.map(component => component?.Name)
    : []
  const podman = components.includes('Podman Engine')
  if (!podman && !components.includes('Engine')) {
    throw new Error('/version did not report a Docker Engine or Podman Engine component.')
  }
  const libpod = podman ? (await reader.libpodInfo())?.host : undefined
  const security = Array.isArray(info?.SecurityOptions) ? info.SecurityOptions : []
  const hasOption = name =>
    security.some(
      option => typeof option === 'string' && option.split(',').includes(`name=${name}`),
    )
  const rootless = hasOption('rootless') || libpod?.security?.rootless === true
  const selinux = hasOption('selinux') || libpod?.security?.selinuxEnabled === true
  const backend = stringFact(libpod?.networkBackend)
  const serverKernel = stringFact(info?.KernelVersion) || stringFact(version.KernelVersion)
  const hostKernel = release()
  const builder = podman
    ? { kind: 'buildah', rootless }
    : ping['builder-version'] === undefined
      ? { kind: 'unreported' }
      : ping['builder-version'].trim() === '2'
        ? { kind: 'buildkit', rootless }
        : { kind: 'classic' }
  return {
    engine: podman ? 'podman' : 'docker',
    serverVersion: stringFact(version.Version),
    apiVersion: stringFact(version.ApiVersion),
    rootless,
    usernsRemap: hasOption('userns'),
    vm: {
      backed: ctx.platform !== 'linux' || serverKernel !== hostKernel,
      operatingSystem: stringFact(info?.OperatingSystem),
      serverKernel,
      hostKernel,
      hostPlatform: ctx.platform,
    },
    selinux: { enabled: selinux, scratchMountLabel: selinux ? 'Z' : 'none' },
    builder,
    network: podman ? { kind: 'podman', backend } : { kind: 'docker_bridge' },
    labBridgeIpv4: podman && backend === 'netavark' ? 'omit_inhibit_ipv4' : 'inhibit_ipv4',
  }
}

async function doctorRuntimeProfile(ctx, config, probes) {
  const allowLocalLab = ctx.env.KOVO_ALLOW_LOCAL_LAB === '1' || localLabConsent(config.home).kind === 'enabled'
  const controller = new AbortController()
  let timer
  try {
    if (ctx.platform === 'win32' && (await stackDockerSocket(ctx, config)).source === WSL_SOCKET_SOURCE) {
      const profile = await engineProfile(ctx, cliEngineReader(probes))
      return { status: 'profiled', allowLocalLab, socketPath: PROXY_SOCK_TARGET, profile }
    }
    const endpoint = await dockerEndpoint(probes.dockerCtx)
    const socketPath = /^unix:\/\/(\/[^/?#\0\r\n][^?#\0\r\n]*)$/.exec(endpoint)?.[1]
    if (!socketPath) {
      const url = URL.canParse(endpoint) ? new URL(endpoint) : null
      const proxy =
        url?.hostname.toLowerCase() === 'docker-proxy' && /^(?:tcp|https?):$/.test(url.protocol)
      const plaintext = /^(?:tcp|http):\/\//i.test(endpoint)
      return {
        status: 'refused',
        allowLocalLab,
        code: proxy
          ? 'LAB_REQUIRES_HOST_DOCKER'
          : plaintext
            ? 'PLAINTEXT_TCP_ENGINE'
            : 'UNSUPPORTED_ENGINE_ENDPOINT',
        detail: proxy
          ? 'The compose docker-proxy does not allow local-lab network, volume or build operations.'
          : plaintext
            ? 'Plaintext TCP engine endpoints are unauthenticated.'
            : 'This engine endpoint has no local Unix socket.',
        hint: 'Use a local engine Unix socket to inspect the runtime profile.',
      }
    }
    timer = setTimeout(() => controller.abort(), ENGINE_PROFILE_TIMEOUT_MS)
    const profile = await engineProfile(probes.dockerCtx, socketEngineReader(socketPath, controller.signal))
    return { status: 'profiled', allowLocalLab, socketPath, profile }
  } catch (error) {
    const timeout = controller.signal.aborted
    return {
      status: timeout ? 'timeout' : 'unavailable',
      allowLocalLab,
      detail: timeout
        ? `The engine socket did not answer within ${ENGINE_PROFILE_TIMEOUT_MS} ms.`
        : error.message,
      hint: 'Check that the local engine is running and its socket is reachable.',
    }
  } finally {
    clearTimeout(timer)
    controller.abort()
  }
}

/** Local-lab targets are a consent state, never a failure: `kovo lab boot` writes the overlay when it is needed. */
export function localLabCheck(home) {
  const consent = localLabConsent(home)
  return check('local-lab', 'Local lab targets', false, PASS, consent.kind === 'enabled'
    ? `enabled by consent (${consent.file})`
    : 'not enabled (`kovo lab boot` enables it when you test an app in a local lab)')
}

/** The lab copy gate; no row while this Kovo has none. */
async function copyGateChecks(home, config, probes) {
  const gate = await inspectGate(home, probes.docker, config.project)
  if (gate === null) return []
  const row = (required, status, detail, hint) => [check('lab-copy-gate', 'Private copies of labs', required, status, detail, hint)]
  switch (gate.kind) {
    case 'ok':
      return row(false, PASS, 'the lab copy gate runs, closed off from everything but the Kovo server')
    case 'not_running':
      return row(false, WARN, `the lab copy gate does not run: ${gate.why}. Scans run without copies`,
        'See `kovo logs --service lab-copy-gate`, then run `kovo up`.')
    case 'open':
      return row(true, FAIL, `the lab copy gate is not closed off: ${gate.problems.join('; ')}`,
        'Remove what changes it from compose.override.yml, then run `kovo up`.')
    default:
      throw new Error(`unhandled copy gate: ${JSON.stringify(gate)}`)
  }
}

/**
 * How the Linux engine Kovo uses runs: information, never a failure (a background process works, it only starts again
 * with the next `kovo` command after a reboot). No row when Kovo's own Docker is not installed on this machine.
 */
async function engineProcessChecks(ctx, probes) {
  if (ctx.platform !== 'linux') return []
  const row = (status, detail, hint) => [check('engine-process', "How Kovo's Docker engine runs", false, status, detail, hint)]
  try {
    if (selectedLinuxEngine(resolveHome(ctx)) !== 'native') return []
    const engine = await engineProcess(engineHost(ctx))
    const used = engine.kind === 'not_installed' ? null : await engineInUse(probes.docker, ctx.homedir)
    if (used?.kind === 'other') {
      return row(PASS, `Kovo uses another Docker engine of this computer (its data is in ${used.dataRoot}) and does not start or stop `
        + "it; Kovo's own engine is installed but not used")
    }
    switch (engine.kind) {
      case 'not_installed':
        return []
      case 'user_service':
        return row(PASS, `systemd user service (${SERVICE_NAME})`)
      case 'background':
        return row(PASS, `background process (pid ${engine.pid}), not a systemd user service; after a reboot the next kovo `
          + `command starts it. ${setupLogFile(join(ctx.homedir, '.kovo'))} says why`)
      case 'not_running':
        return row(PASS, "Kovo's own engine is installed but not running")
      default:
        throw new Error(`unhandled engine process: ${JSON.stringify(engine)}`)
    }
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(WARN, `could not tell: ${error.message}`, error.hint)
  }
}

/**
 * Inside WSL 2: does the process run that keeps this distro up while Kovo is on? Finding the engine starts it again, so
 * `before` is how it was when doctor began. No row anywhere else.
 * @param {object} ctx @param {import('./runtime/wsl-guest.mjs').KeeperState} before @param {boolean} engineRuns
 */
async function wslKeeperChecks(ctx, before, engineRuns) {
  const title = 'Windows keeps this Linux running while Kovo is on'
  const row = (status, detail, hint) => [check('wsl-keeper', title, false, status, detail, hint)]
  const stops = 'Windows stops this Linux about 15 seconds after its last window closes, with Kovo and a running scan'
  switch (before.kind) {
    case 'not_wsl':
      return []
    case 'off':
      return row(PASS, 'off since `kovo down`; the next `kovo setup` or `kovo up` turns it on')
    case 'runs':
      return row(PASS, `a small process of Kovo (pid ${before.pids.join(', ')}) keeps it running; \`kovo down\` ends it`)
    case 'missing': {
      if (!engineRuns) {
        return row(WARN, `the process that does this is missing, and Kovo's engine does not answer. ${stops}`, 'Run `kovo setup --json`.')
      }
      const kept = await keepWslUp({ ...engineHost(ctx), sleep: ctx.sleep })
      if (kept.kind === 'failed') return row(WARN, `the process that does this is missing: ${kept.reason}. ${stops}`, `${KEEPER_BY_HAND}.`)
      return row(WARN, 'the process that does this was missing; this command started it again',
        'Nothing to do now. If it goes missing again, look for what ends the processes of this Linux.')
    }
    default:
      throw new Error(`unhandled WSL keeper: ${JSON.stringify(before)}`)
  }
}

/** Whose Docker answers, for a Kovo that is on this Linux computer and not in its VM. @param {boolean} inUse */
async function reusedNote(ctx, home, inUse, probes) {
  if (!inUse || selectedLinuxEngine(home) !== 'native') return ''
  const note = await reusedDockerNote(probes.docker, ctx.homedir)
  return note === null ? '' : `. ${note}`
}

/**
 * The pinned vs running server pair: a running server must be the pinned image (required); no running server is a
 * WARN. `pinned` / `running` carry the pair for `--json`.
 */
function serverImageCheck(config, { kovoId }, kovoInspected, dir) {
  const title = TITLES['server-image']
  const pinned = describePin(config.pin)
  if (!kovoId) {
    const row = check('server-image', title, false, WARN, `pins ${pinned}; server not running`, 'Start it with `kovo up`.')
    return { ...row, pinned: config.pin, running: null }
  }
  const running = kovoInspected
    ? runningFromLabels(kovoInspected.Config?.Labels)
    : { kind: 'unreadable', reason: 'docker inspect failed' }
  const result = checkServer(config.pin, running)
  const fix = serverFixCommand(dir)
  const warning = nearestImageWarning(config.pin)
  const detail = `pins ${pinned}; running ${describeRunning(result.running)}`
  const row = result.kind === 'match'
    ? check('server-image', title, true, warning ? WARN : PASS, detail, warning)
    : check('server-image', title, true, FAIL, detail, `Unset any KOVO_IMAGE override and drop --tag, then run \`${fix}\`.`)
  return { ...row, pinned: config.pin, running: result.running }
}

/** Host source path the running docker-proxy container actually mounted at PROXY_SOCK_TARGET, or null. */
function mountedProxySocket(inspected) {
  const mount = (Array.isArray(inspected?.Mounts) ? inspected.Mounts : []).find(m => m?.Destination === PROXY_SOCK_TARGET)
  return typeof mount?.Source === 'string' && mount.Source ? mount.Source : null
}

/**
 * Degraded-health diagnostic: the socket the running docker-proxy mounted (from `docker inspect`) versus the socket
 * `kovo up` would detect now. A drift names both paths, since only recreating the proxy picks up the live socket.
 */
async function describeStackSocket(ctx, config, proxyInspected) {
  let sock
  try {
    sock = await stackDockerSocket(ctx, config)
  } catch (error) {
    return `docker-proxy socket did not resolve: ${error.message}`
  }
  const present = existsSync(sock.path) ? 'present' : 'MISSING on this host'
  const detected = `${sock.path} (resolved from ${sock.source}; ${present})`
  if (!proxyInspected) return `docker-proxy mounts ${detected}.`
  const mounted = mountedProxySocket(proxyInspected)
  if (!mounted) return `The running docker-proxy mounts no host socket at ${PROXY_SOCK_TARGET}; the detected live socket is ${detected}.`
  if (mounted !== sock.path) {
    return `Stale socket mount: the running docker-proxy mounts ${mounted}, but the detected live engine socket is ${detected}; `
      + `recreate docker-proxy so it mounts ${sock.path}.`
  }
  return `The running docker-proxy mounts ${detected}, matching the detected socket.`
}

function stackFilesCheck(home, paths) {
  const haveCompose = existsSync(paths.compose)
  const haveSeccomp = existsSync(paths.seccomp)
  let seccompValid = false
  if (haveSeccomp) {
    const parsed = parseJson(readFileSync(paths.seccomp, 'utf8'))
    seccompValid = Boolean(parsed && typeof parsed === 'object' && Array.isArray(parsed.syscalls))
  }
  if (!haveCompose && !haveSeccomp) {
    return check('stack-files', 'Stack files', false, WARN, `not materialized in ${home}`,
      'Run `kovo up` to materialize and start the stack.')
  }
  if (!haveCompose || !haveSeccomp || !seccompValid) {
    const missing = [
      !haveCompose && 'docker-compose.yml',
      !haveSeccomp && 'docker/chromium-seccomp.json',
      haveSeccomp && !seccompValid && 'valid chromium-seccomp.json',
    ]
      .filter(Boolean).join(', ')
    return check('stack-files', 'Stack files', true, FAIL, `missing ${missing} in ${home}`,
      'Run `kovo up` to restore the bundled stack files.')
  }
  const drift = [
    readFileSync(paths.compose, 'utf8') !== readFileSync(BUNDLED_COMPOSE, 'utf8') && 'docker-compose.yml',
    readFileSync(paths.seccomp, 'utf8') !== readFileSync(BUNDLED_SECCOMP, 'utf8') && 'chromium-seccomp.json',
  ].filter(Boolean)
  return check('stack-files', 'Stack files', true, drift.length ? WARN : PASS,
    drift.length
      ? `${drift.join(', ')} differ from this CLI's bundled copy`
      : `docker-compose.yml + docker/chromium-seccomp.json in ${home}`,
    'Run `kovo up` to resync (edited files are backed up first).')
}

/**
 * `docker buildx version` through the client Kovo drives: lab boot refuses to build without it, so a missing or broken
 * plugin fails here rather than only at the first lab boot. On macOS setup installs Kovo's pinned buildx for any
 * engine's client (`runtime/macos.mjs`); elsewhere only for Kovo's own engine.
 * @param {{ code: number, stdout?: string, stderr?: string }} res @param {import('./runtime/docker-tools.mjs').KovoPlatform} platform
 * @param {string} composeSaid what `docker compose version --short` printed: a new Compose needs a new buildx
 */
function buildxCheck(res, platform, composeSaid) {
  const ok = res.code === 0
  const fit = ok ? checkBuildx(String(res.stdout ?? ''), composeSaid) : null
  if (fit?.kind === 'too_old') return check('buildx', TITLES.buildx, true, FAIL, fit.reason, updateDockerTool('buildx', platform))
  // The first error line: docker ends a missing-plugin error with its `Run 'docker --help'` pointer.
  const firstError = String(res.stderr ?? '').trim().split('\n')[0]?.slice(0, 200)
  const detail = ok
    ? firstLine(res.stdout)
    : firstError || firstLine(res.stdout) || `docker buildx version exited ${res.code}`
  return check('buildx', TITLES.buildx, true, ok ? PASS : FAIL, detail, buildxHint(platform))
}

/** @param {string} platform */
function buildxHint(platform) {
  return platform === 'darwin'
    ? 'Run `kovo setup --json`: it installs Kovo\'s pinned buildx plugin for the docker client Kovo runs (in Kovo\'s ' +
        'own docker config dir, never ~/.docker).'
    : 'For Kovo\'s own sandbox engine, run `kovo setup --json` to reinstall its buildx plugin; for a Docker engine you ' +
        'run yourself, install its buildx plugin (https://docs.docker.com/build/install-buildx/).'
}

/**
 * `kovo doctor --json` as the standard `kovo.agent/v1` envelope: the report is `data`, each failed required check's
 * hint a remediation (with its exact command when the check has one).
 * @param {{ now: () => number }} ctx @param {number} started
 * @param {{ ok: boolean, dir: string, checks: any[], runtimeProfile: unknown }} report
 * @param {string} allPassed what it says when no required check failed
 */
function doctorEnvelope(ctx, started, report, allPassed) {
  const failed = report.checks.filter(c => c.required && c.status === FAIL)
  const status = report.ok ? 'ok' : 'error'
  const message = report.ok
    ? allPassed
    : `kovo doctor: required checks failed: ${failed.map(c => c.id).join(', ')}.`
  return {
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'doctor',
    status,
    exitCode: AGENT_EXIT_CODES[status],
    data: { ...report, message },
    warnings: [],
    remediation: failed.map(c => ({
      code: 'next_step',
      message: `${c.title}: ${c.hint ?? c.detail}`,
      command: c.remediation?.[0]?.command ?? null,
    })),
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  }
}

/**
 * Docker probes over the same runtime `kovo up` / `kovo setup` use (system Docker, Kovo's rootless engine under
 * ~/.kovo/runtime, Colima or the kovo WSL distro). A runtime that cannot be resolved becomes a failed probe carrying
 * the runtime's own reason, never a spawn ENOENT for a `docker` that is not on PATH.
 */
function runtimeProbes(ctx, config) {
  const viaRuntime = async run => {
    try {
      return await run()
    } catch (error) {
      if (!(error instanceof CliError)) throw error
      return { code: 1, stdout: '', refused: refusalOf(error), stderr: error.hint ? `${error.message} ${error.hint}` : error.message }
    }
  }
  const docker = (args, options = {}) => viaRuntime(() => runStackDocker(ctx, config, args, options))
  return {
    docker,
    composeVersion: () => viaRuntime(() => runCompose(ctx, config, ['version', '--short'], { cwd: ctx.cwd })),
    /** Context for docker-socket.mjs helpers that shell out to `docker`. */
    dockerCtx: { ...ctx, runner: (command, args, options) => (command === 'docker' ? docker(args, options) : ctx.runner(command, args, options)) },
  }
}

const ALL_PASSED = 'kovo doctor: all required checks passed.'

/** @param {object} ctx */
function nodeCheck(ctx) {
  const nodeOk = compareVersions(ctx.nodeVersion, MIN_NODE_VERSION) >= 0
  return check('node', 'Node.js runtime', true, nodeOk ? PASS : FAIL,
    `v${ctx.nodeVersion} ${nodeRuntimeLabel(ctx)}, need >= ${MIN_NODE_VERSION}`,
    `Install Node.js ${MIN_NODE_VERSION} or newer (https://nodejs.org).`)
}

/**
 * The report while Kovo's machine is off since `kovo down`: only what can be checked without starting it, which would take the
 * memory again that the user wanted back. Every other check is a WARN that says so, never a PASS.
 * @param {object} ctx @param {{ json?: boolean, dir?: string }} flags
 */
async function doctorWhileOff(ctx, flags) {
  const started = ctx.now()
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const on = 'The next `kovo setup` or `kovo up` starts both.'
  const rows = await Promise.all([
    timed(ctx, async () => nodeCheck(ctx)),
    timed(ctx, async () => stackFilesCheck(home, stackPaths(home))),
    timed(ctx, async () => localLabCheck(home)),
  ])
  const unchecked = Object.entries(TITLES).map(([id, title]) =>
    ({ ...check(id, title, ALWAYS_REQUIRED.has(id), WARN, 'not checked: Kovo is off'), durationMs: 0 }))
  const checks = [...rows, ...unchecked, ...keptDataChecks(await keptData(ctx)).map(row => ({ ...row, durationMs: 0 }))]
  const allPassed = `kovo doctor: ${offText(ctx)} That is no fault. ${on} What needs Kovo on was not checked.`
  const allowLocalLab = ctx.env.KOVO_ALLOW_LOCAL_LAB === '1' || localLabConsent(home).kind === 'enabled'
  const runtimeProfile = { status: 'unavailable', allowLocalLab, detail: offText(ctx), hint: on }
  return reportDoctor(ctx, flags, { started, home, checks, runtimeProfile, tag: config.tag, allPassed })
}

export async function runDoctor(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  if (!flags.url && (await offSinceDown(ctx, home))) return doctorWhileOff(ctx, flags)
  const started = ctx.now()
  const config = resolveStackConfig(ctx, home, flags)
  const paths = stackPaths(home)
  const haveCompose = existsSync(paths.compose)
  const probes = runtimeProbes(ctx, config)
  const inUse = ctx.platform === 'linux' && (haveCompose || existsSync(setupStatePath(home)))
  // Before the probes: finding the engine starts a missing keeper again.
  const keeper = inUse
    ? await keeperState({ ...engineHost(ctx), sleep: ctx.sleep })
    : { kind: /** @type {const} */ ('not_wsl') }

  // Independent probes start immediately; dependent checks chain on exactly the facts they need.
  const dockerInfo = probes.docker(['info', '--format', '{{.ServerVersion}}'])
  const dockerOkP = dockerInfo.then(info => info.code === 0)
  const hostNeedsP = dockerInfo.then(info => (info.code === 0 ? { kind: 'nothing' } : hostNeeds(ctx, home, info)))
  const composeVersion = probes.composeVersion()
  const composeOkP = composeVersion.then(cv => cv.code === 0 && compareVersions(firstLine(cv.stdout).replace(/^v/, ''), '2.0.0') >= 0)
  const canComposeP = Promise.all([dockerOkP, composeOkP]).then(([d, c]) => d && c && haveCompose)
  const idsP = canComposeP.then(async can => {
    if (!can) return { kovoId: '', proxyId: '' }
    const [kovoId, proxyId] = await Promise.all([containerId(ctx, config, 'kovo'), containerId(ctx, config, 'docker-proxy')])
    return { kovoId, proxyId }
  })
  const proxyInspectedP = idsP.then(({ proxyId }) => inspectContainer(probes, proxyId))
  const kovoInspectedP = idsP.then(({ kovoId }) => inspectContainer(probes, kovoId))
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }

  const healthP = checkHealth(ctx, conn)
  const runtimeProfileP = timed(ctx, () => doctorRuntimeProfile(ctx, config, probes))
  const checks = await Promise.all([
    // 1. Node.js runtime
    timed(ctx, async () => nodeCheck(ctx)),

    // 2. Docker CLI + daemon
    timed(ctx, async () => {
      const info = await dockerInfo
      if (info.code !== 0) return dockerDownCheck(info, await hostNeedsP)
      const note = await reusedNote(ctx, home, inUse, probes)
      return check('docker', TITLES.docker, true, PASS, `server ${firstLine(info.stdout)}${note}`)
    }),

    // 2b. Docker Engine 26+ (API >= 1.45) for worker volume-subpath scratch mounts
    timed(ctx, async () => {
      const api = (await dockerOkP) ? await checkDockerApiVersion(ctx, config) : null
      return api
        ? check('docker-api', TITLES['docker-api'], true, api.ok ? PASS : FAIL, api.detail, api.hint)
        : check('docker-api', TITLES['docker-api'], false, WARN, 'skipped (Docker daemon unavailable)',
          dockerApiHint(await hostNeedsP))
    }),

    // 2c. Chromium sandbox where Kovo runs it: a sandboxed launch in the kovo container (`sandbox-userns.mjs`); a probe
    // that cannot run is a WARN, never a PASS. On native Linux the host AppArmor userns sysctl explains (and fails) it.
    // A probe that throws (CliError, spawn failure) is one required FAIL row; the other checks still report.
    timed(ctx, async () => {
      const title = TITLES['apparmor-userns']
      let sandbox
      try {
        sandbox = await checkChromiumSandbox(ctx, config)
      } catch (error) {
        if (!isProbeFailure(error)) throw error
        return check('apparmor-userns', title, true, FAIL, `sandbox probe failed: ${error.message}`,
          error.hint ?? 'Run `kovo up`, then re-run `kovo doctor`.')
      }
      const status = { pass: PASS, fail: FAIL, unknown: WARN }[sandbox.kind]
      return check('apparmor-userns', title, sandbox.kind !== 'unknown', status, sandbox.detail, sandbox.hint)
    }),

    // 3. docker compose v2
    timed(ctx, async () => {
      const cv = await composeVersion
      const version = firstLine(cv.stdout).replace(/^v/, '')
      const fit = (await composeOkP) ? checkCompose(version) : null
      if (fit?.kind === 'too_old') return check('compose', TITLES.compose, true, FAIL, fit.reason, updateDockerTool('Compose', ctx.platform))
      const row = check('compose', TITLES.compose, true, (await composeOkP) ? PASS : FAIL,
        cv.code === 0 ? `v${version}` : firstLine(cv.stderr) || 'docker compose unavailable',
        'Install the Docker Compose v2 plugin (https://docs.docker.com/compose/install/).')
      return behindDocker(row, await hostNeedsP)
    }),

    // 3b. docker buildx through the same client lab boot drives (`lab-build.mjs` builds lab images only with buildx)
    timed(ctx, async () => {
      const [buildx, cv] = await Promise.all([probes.docker(['buildx', 'version']), composeVersion])
      return behindDocker(buildxCheck(buildx, ctx.platform, String(cv.stdout ?? '')), await hostNeedsP)
    }),

    // 4. Materialized stack files (compose + seccomp)
    timed(ctx, async () => stackFilesCheck(home, paths)),

    // 5. Kovo /health (required once the stack runs or an explicit --url is given)
    timed(ctx, async () => {
      const [health, { kovoId }] = await Promise.all([healthP, idsP])
      const running = Boolean(kovoId)
      // A server that answers `degraded` is up but cannot reach Docker: always a required failure.
      const required = running || Boolean(flags.url) || health.degraded
      let hint = running ? 'Check `kovo logs --service kovo`; the server may still be starting.' : 'Start the stack with `kovo up`.'
      if (!health.degraded) {
        return check('health', TITLES.health, required, health.ok ? PASS : required ? FAIL : WARN,
          `${conn.origin}/health -> ${describeHealth(health)}`, hint)
      }
      const remediation = degradedDockerRemediation(flags.dir)
      hint = `${DEGRADED_DOCKER_HINT} ${await describeStackSocket(ctx, config, await proxyInspectedP)} Then run: ${remediation.command}`
      const row = check('health', TITLES.health, true, FAIL, `${conn.origin}/health -> ${describeHealth(health)}`, hint)
      return { ...row, remediation: [remediation] }
    }),

    // 6. Isolation: compose model + running containers
    timed(ctx, async () => {
      const title = TITLES.isolation
      if (!(await canComposeP)) {
        return check('isolation', title, false, WARN, 'skipped (no stack or Docker unavailable)',
          'Run `kovo up`, then re-run `kovo doctor`.')
      }
      const { kovoId, proxyId } = await idsP
      const [cfg, kovoInspected, proxyInspected] = await Promise.all([
        compose(ctx, config, ['config', '--format', 'json']),
        kovoInspectedP,
        proxyInspectedP,
      ])
      const problems = []
      const model = cfg.code === 0 ? parseJson(cfg.stdout) : undefined
      if (model) problems.push(...evaluateComposeIsolation(model))
      else problems.push('`docker compose config` failed')
      let isolationDetail = 'compose model (stack not running)'
      if (kovoId || proxyId) {
        problems.push(...evaluateRuntimeIsolation({ id: kovoId, inspected: kovoInspected }, { id: proxyId, inspected: proxyInspected }))
        isolationDetail = 'compose model + running containers'
      }
      return check('isolation', title, true, problems.length ? FAIL : PASS,
        problems.length ? problems.join('; ') : `ok (${isolationDetail})`,
        'Restore the bundled topology with `kovo up` and never mount /var/run/docker.sock into kovo.')
    }),

    // 7. Pinned worker image present locally
    timed(ctx, async () => {
      const worker = (await dockerOkP)
        ? await probes.docker(['image', 'inspect', '--format', '{{.Id}}', config.workerImage])
        : { code: 1 }
      return check('worker-image', TITLES['worker-image'], false, worker.code === 0 ? PASS : WARN,
        `${config.workerImage}${worker.code === 0 ? ' present' : ' not pulled yet'}`,
        `Run \`kovo up --pull\` (or \`${printedCommand('docker', ['pull', config.workerImage])}\`).`)
    }),

    // 8. Local-lab consent (informational: the server refuses lab origins until the user chooses an app in a lab)
    timed(ctx, async () => localLabCheck(home)),

    // 9. The running server is the image this CLI pins (the CLI and its server move together)
    timed(ctx, async () => serverImageCheck(config, await idsP, await kovoInspectedP, flags.dir)),

    // 10. One real scan worker, with the limits a scan gives it
    timed(ctx, async () => scanWorkerCheck(ctx, home, flags, config.pin, await healthP)),
  ])

  // After the Docker probes: resolving the runtime may just have started the engine.
  const engineRows = await timed(ctx, async () => ({
    rows: [...(await engineProcessChecks(ctx, probes)), ...(await containerLimitsChecks(ctx, probes)),
      ...(await wslKeeperChecks(ctx, keeper, await dockerOkP)), ...(await copyGateChecks(home, config, probes)),
      ...(await foldersCheck(ctx, config)),
      ...keptDataChecks(await keptData(ctx))],
  }))
  checks.push(...engineRows.rows.map(row => ({ ...row, durationMs: engineRows.durationMs })))
  const runtimeProfile = profileBehindDocker(await runtimeProfileP, await hostNeedsP)
  return reportDoctor(ctx, flags, { started, home, checks, runtimeProfile, tag: config.tag, allPassed: ALL_PASSED })
}

/**
 * @param {object} ctx @param {{ json?: boolean }} flags
 * @param {{ started: number, home: string, checks: any[], runtimeProfile: any, tag: string, allPassed: string }} report
 */
async function reportDoctor(ctx, flags, { started, home, checks, runtimeProfile, tag, allPassed }) {
  const ok = checks.every(c => !c.required || c.status !== FAIL)
  if (flags.json) {
    emitAgentEnvelope(doctorEnvelope(ctx, started, { ok, dir: home, checks, runtimeProfile }, allPassed), { write: ctx.write })
  } else {
    ctx.out(table(checks.map(c => [c.status, c.title, c.detail]), ['STATUS', 'CHECK', 'DETAIL']))
    if (runtimeProfile.status === 'profiled') {
      const { engine, serverVersion, rootless, builder, network } = runtimeProfile.profile
      const networkName = network.kind === 'podman' ? network.backend || 'unreported' : 'bridge'
      ctx.out(`Container runtime: ${engine} ${serverVersion}, ${rootless ? 'rootless' : 'rootful'}, ${builder.kind}, ${networkName}`)
    } else {
      ctx.out(`tip: ${runtimeProfile.detail} ${runtimeProfile.hint}`)
    }
    const hints = checks.filter(c => c.status !== PASS && c.hint)
    if (hints.length) {
      ctx.out('')
      for (const c of hints) {
        ctx.out(`${c.status === FAIL ? 'fix' : 'tip'}: ${c.hint}`)
        for (const r of c.remediation ?? []) ctx.out(`  run: ${r.command}`)
      }
    }
    ctx.out('')
    ctx.out(ok ? allPassed : 'kovo doctor: required checks failed.')
    // Informational only: never changes the exit code and stays silent when offline.
    await maybePrintUpdateHint(ctx, flags, tag)
  }
  return ok ? 0 : 1
}
