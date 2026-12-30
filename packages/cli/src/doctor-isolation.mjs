// The rules `kovo doctor` holds the stack's sandbox to: what the compose model and the running containers may mount and may do, and
// which engine socket docker-proxy has.
import { existsSync } from 'node:fs'
import { stackDockerSocket } from './stack.mjs'
import { isQuestion } from './util.mjs'

/** Container-side path where docker-proxy mounts the host engine socket (bundled docker-compose.yml). */
export const PROXY_SOCK_TARGET = '/var/run/docker.sock'

const isDockerSock = path => /(^|\/)docker\.sock$/.test(String(path ?? ''))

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

/** Host source path the running docker-proxy container actually mounted at PROXY_SOCK_TARGET, or null. */
function mountedProxySocket(inspected) {
  const mount = (Array.isArray(inspected?.Mounts) ? inspected.Mounts : []).find(m => m?.Destination === PROXY_SOCK_TARGET)
  return typeof mount?.Source === 'string' && mount.Source ? mount.Source : null
}

/**
 * Degraded-health diagnostic: the socket the running docker-proxy mounted (from `docker inspect`) versus the socket
 * `kovo up` would detect now. A drift names both paths, since only recreating the proxy picks up the live socket.
 */
export async function describeStackSocket(ctx, config, proxyInspected) {
  let sock
  try {
    sock = await stackDockerSocket(ctx, config)
  } catch (error) {
    if (isQuestion(error)) throw error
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
