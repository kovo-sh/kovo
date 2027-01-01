// What the container engine says of itself, for the runtime profile of `kovo doctor`: read over its Unix socket, or through the
// docker CLI when the host cannot open that socket.
import { request } from 'node:http'
import { release } from 'node:os'
import { activeDockerEndpoint } from './docker-socket.mjs'
import { PROXY_SOCK_TARGET } from './doctor-isolation.mjs'
import { firstLine } from './doctor-scan-checks.mjs'
import { localLabConsent, stackDockerSocket } from './stack.mjs'
import { isQuestion } from './util.mjs'

const ENGINE_PROFILE_TIMEOUT_MS = 3_000
/** `stackDockerSocket` source for the engine inside the kovo WSL distro (its socket is not reachable from Windows). */
const WSL_SOCKET_SOURCE = 'kovo WSL distro'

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

/**
 * Whether SELinux keeps the running docker-proxy from the engine's socket: the engine labels its containers, and this one was made
 * without `label=disable`, as Kovo made it before its Compose file had the option.
 * @param {any} runtimeProfile of {@link doctorRuntimeProfile} @param {any} proxyInspected `docker inspect` of it, null when unknown
 */
export function selinuxHoldsProxy(runtimeProfile, proxyInspected) {
  if (runtimeProfile.status !== 'profiled' || !runtimeProfile.profile.selinux.enabled || !proxyInspected) return false
  return !(proxyInspected.HostConfig?.SecurityOpt ?? []).some(option => /^label[=:]disable$/.test(option))
}

export async function doctorRuntimeProfile(ctx, config, probes) {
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
    if (isQuestion(error)) throw error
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
