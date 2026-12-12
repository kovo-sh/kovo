// `kovo doctor`: structured PASS/WARN/FAIL diagnostics for the local Kovo stack; independent probes run in
// parallel and every check carries informational `durationMs` plus a remediation `hint` when not PASS.
import { existsSync, readFileSync } from 'node:fs'
import { request } from 'node:http'
import { release } from 'node:os'
import { checkHealth, resolveHome } from './rpc.mjs'
import {
  BUNDLED_COMPOSE, BUNDLED_SECCOMP, MIN_DOCKER_API_VERSION, checkAppArmorUserns, checkDockerApiVersion, compose, maybePrintUpdateHint,
  resolveStackConfig, stackPaths,
} from './stack.mjs'
import { table } from './util.mjs'
import { MIN_NODE_VERSION, compareVersions } from './version.mjs'

const PASS = 'PASS'
const WARN = 'WARN'
const FAIL = 'FAIL'
const ENGINE_PROFILE_TIMEOUT_MS = 3_000

const isDockerSock = path => /(^|\/)docker\.sock$/.test(String(path ?? ''))

function check(id, title, required, status, detail, hint) {
  return { id, title, required, status, detail, ...(status === PASS ? {} : hint ? { hint } : {}) }
}

function firstLine(text) {
  return String(text ?? '').trim().split('\n').filter(Boolean).at(-1)?.slice(0, 200) ?? ''
}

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

async function inspectContainer(ctx, id) {
  if (!id) return null
  const res = await ctx.runner('docker', ['inspect', id], {})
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
  const host = ctx.env.DOCKER_HOST?.trim()
  if (!ctx.env.DOCKER_CONTEXT && host) return host
  const endpoint = await ctx.runner(
    'docker',
    ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
    {
      env: ctx.env,
      timeoutMs: ENGINE_PROFILE_TIMEOUT_MS,
    },
  )
  if (endpoint.code !== 0 || !endpoint.stdout.trim()) {
    throw new Error('Could not resolve the active Docker context. Check `docker context inspect`.')
  }
  return endpoint.stdout.trim()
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

async function engineProfile(ctx, socketPath, signal) {
  const [version, info, ping] = await Promise.all([
    readEngine(socketPath, '/version', signal),
    readEngine(socketPath, '/info', signal),
    readEngine(socketPath, '/_ping', signal),
  ])
  const components = Array.isArray(version?.Components)
    ? version.Components.map(component => component?.Name)
    : []
  const podman = components.includes('Podman Engine')
  if (!podman && !components.includes('Engine')) {
    throw new Error('/version did not report a Docker Engine or Podman Engine component.')
  }
  const libpod = podman ? (await readEngine(socketPath, '/libpod/info', signal))?.host : undefined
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

async function doctorRuntimeProfile(ctx) {
  const allowLocalLab = ctx.env.KOVO_ALLOW_LOCAL_LAB === '1'
  const controller = new AbortController()
  let timer
  try {
    const endpoint = await dockerEndpoint(ctx)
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
    const profile = await engineProfile(ctx, socketPath, controller.signal)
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

export async function runDoctor(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const paths = stackPaths(home)
  const haveCompose = existsSync(paths.compose)

  // Independent probes start immediately; dependent checks chain on exactly the facts they need.
  const dockerInfo = ctx.runner('docker', ['info', '--format', '{{.ServerVersion}}'], {})
  const dockerOkP = dockerInfo.then(info => info.code === 0)
  const composeVersion = ctx.runner('docker', ['compose', 'version', '--short'], {})
  const composeOkP = composeVersion.then(cv => cv.code === 0 && compareVersions(firstLine(cv.stdout).replace(/^v/, ''), '2.0.0') >= 0)
  const canComposeP = Promise.all([dockerOkP, composeOkP]).then(([d, c]) => d && c && haveCompose)
  const idsP = canComposeP.then(async can => {
    if (!can) return { kovoId: '', proxyId: '' }
    const [kovoId, proxyId] = await Promise.all([containerId(ctx, config, 'kovo'), containerId(ctx, config, 'docker-proxy')])
    return { kovoId, proxyId }
  })
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }

  const runtimeProfileP = timed(ctx, () => doctorRuntimeProfile(ctx))
  const checks = await Promise.all([
    // 1. Node.js runtime
    timed(ctx, async () => {
      const nodeOk = compareVersions(ctx.nodeVersion, MIN_NODE_VERSION) >= 0
      return check('node', 'Node.js runtime', true, nodeOk ? PASS : FAIL, `v${ctx.nodeVersion} (need >= ${MIN_NODE_VERSION})`,
        `Install Node.js ${MIN_NODE_VERSION} or newer (https://nodejs.org).`)
    }),

    // 2. Docker CLI + daemon
    timed(ctx, async () => {
      const info = await dockerInfo
      const dockerOk = info.code === 0
      return check('docker', 'Docker CLI & daemon', true, dockerOk ? PASS : FAIL,
        dockerOk ? `server ${firstLine(info.stdout)}` : firstLine(info.stderr) || `docker info exited ${info.code}`,
        info.code === 127
          ? 'Install Docker (https://docs.docker.com/get-docker/).'
          : 'Start the Docker daemon / Docker Desktop and make sure your user can reach it.')
    }),

    // 2b. Docker Engine 26+ (API >= 1.45) for worker volume-subpath scratch mounts
    timed(ctx, async () => {
      const api = (await dockerOkP) ? await checkDockerApiVersion(ctx) : null
      return api
        ? check('docker-api', `Docker Engine API >= ${MIN_DOCKER_API_VERSION}`, true, api.ok ? PASS : FAIL, api.detail, api.hint)
        : check('docker-api', `Docker Engine API >= ${MIN_DOCKER_API_VERSION}`, false, WARN, 'skipped (Docker daemon unavailable)',
          'Start the Docker daemon, then re-run `kovo doctor`.')
    }),

    // 2c. Host AppArmor userns gate (Ubuntu 23.10+/24.04) for the Chromium sandbox
    timed(ctx, async () => {
      const userns = checkAppArmorUserns(ctx)
      return check('apparmor-userns', 'Host AppArmor userns (Chromium sandbox)', true, userns.ok ? PASS : FAIL, userns.detail, userns.hint)
    }),

    // 3. docker compose v2
    timed(ctx, async () => {
      const cv = await composeVersion
      const version = firstLine(cv.stdout).replace(/^v/, '')
      return check('compose', 'docker compose v2', true, (await composeOkP) ? PASS : FAIL,
        cv.code === 0 ? `v${version}` : firstLine(cv.stderr) || 'docker compose unavailable',
        'Install the Docker Compose v2 plugin (https://docs.docker.com/compose/install/).')
    }),

    // 4. Materialized stack files (compose + seccomp)
    timed(ctx, async () => stackFilesCheck(home, paths)),

    // 5. Kovo /health (required once the stack runs or an explicit --url is given)
    timed(ctx, async () => {
      const [health, { kovoId }] = await Promise.all([checkHealth(ctx, conn), idsP])
      const running = Boolean(kovoId)
      return check('health', 'Kovo /health', running || Boolean(flags.url), health.ok ? PASS : running || flags.url ? FAIL : WARN,
        `${conn.origin}/health -> ${health.ok ? '200 ok' : health.status || health.error || 'unreachable'}`,
        running ? 'Check `kovo logs --service kovo`; the server may still be starting.' : 'Start the stack with `kovo up`.')
    }),

    // 6. Isolation: compose model + running containers
    timed(ctx, async () => {
      const title = 'Docker isolation (docker-proxy EXEC=0, no docker.sock in kovo)'
      if (!(await canComposeP)) {
        return check('isolation', title, false, WARN, 'skipped (no stack or Docker unavailable)',
          'Run `kovo up`, then re-run `kovo doctor`.')
      }
      const { kovoId, proxyId } = await idsP
      const [cfg, kovoInspected, proxyInspected] = await Promise.all([
        compose(ctx, config, ['config', '--format', 'json']),
        inspectContainer(ctx, kovoId),
        inspectContainer(ctx, proxyId),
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
        ? await ctx.runner('docker', ['image', 'inspect', '--format', '{{.Id}}', config.workerImage], {})
        : { code: 1 }
      return check('worker-image', 'kovo-worker image', false, worker.code === 0 ? PASS : WARN,
        `${config.workerImage}${worker.code === 0 ? ' present' : ' not pulled yet'}`,
        `Run \`kovo up --pull\` (or \`docker pull ${config.workerImage}\`).`)
    }),
  ])

  const runtimeProfile = await runtimeProfileP
  const ok = checks.every(c => !c.required || c.status !== FAIL)
  if (flags.json) {
    ctx.out(JSON.stringify({ ok, dir: home, checks, runtimeProfile }, null, 2))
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
      for (const c of hints) ctx.out(`${c.status === FAIL ? 'fix' : 'tip'}: ${c.hint}`)
    }
    ctx.out('')
    ctx.out(ok ? 'kovo doctor: all required checks passed.' : 'kovo doctor: required checks failed.')
    // Informational only: never changes the exit code and stays silent when offline.
    await maybePrintUpdateHint(ctx, flags, config.tag)
  }
  return ok ? 0 : 1
}
