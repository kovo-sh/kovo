// Host-side Docker engine socket for the docker-proxy sidecar (`${KOVO_DOCKER_SOCK:-/var/run/docker.sock}` in
// docker-compose.yml). A rootless engine listens on `$XDG_RUNTIME_DIR/docker.sock` (or whatever `DOCKER_HOST`
// names); mounting the absent rootful socket instead makes the proxy answer every Docker API call with HTTP 503.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { CliError } from './util.mjs'

const ROOTFUL_DOCKER_SOCK = '/var/run/docker.sock'
const ENGINE_QUERY_TIMEOUT_MS = 5_000
// Absolute, and safe inside compose's `<source>:<target>:ro` short volume syntax.
const MOUNTABLE_SOCKET_RE = /^\/[^:\0\r\n]+$/

/** `unix:///abs/path` -> `/abs/path`; anything else (tcp://, ssh://, npipe://, empty) -> null. */
function unixSocketPath(endpoint) {
  return /^unix:\/\/(\/[^?#\0\r\n]+)$/.exec(String(endpoint ?? '').trim())?.[1] ?? null
}

/**
 * The active engine endpoint the docker CLI would use: `DOCKER_HOST` (unless `DOCKER_CONTEXT` overrides it), else
 * the current context's `Endpoints.docker.Host`. Null when neither resolves.
 */
export async function activeDockerEndpoint(ctx) {
  const host = ctx.env.DOCKER_HOST?.trim()
  if (!ctx.env.DOCKER_CONTEXT && host) return host
  const res = await ctx.runner(
    'docker',
    ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
    {
      env: ctx.env,
      timeoutMs: ENGINE_QUERY_TIMEOUT_MS,
    },
  )
  const endpoint = String(res.stdout ?? '').trim()
  return res.code === 0 && endpoint ? endpoint : null
}

/** Engine-reported fact: `docker info` SecurityOptions carry `name=rootless`. Null when the engine is unreachable. */
async function engineIsRootless(ctx) {
  const res = await ctx.runner('docker', ['info', '--format', '{{json .SecurityOptions}}'], {
    env: ctx.env,
    timeoutMs: ENGINE_QUERY_TIMEOUT_MS,
  })
  if (res.code !== 0) return null
  let options
  try {
    options = JSON.parse(String(res.stdout ?? '').trim())
  } catch {
    return null
  }
  if (!Array.isArray(options)) return null
  return options.some(o => typeof o === 'string' && o.split(',').includes('name=rootless'))
}

function runtimeDirSocket(ctx) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined
  const runtimeDir =
    ctx.env.XDG_RUNTIME_DIR?.trim() || (uid === undefined ? '' : `/run/user/${uid}`)
  if (!runtimeDir) return null
  const candidate = join(runtimeDir, 'docker.sock')
  return MOUNTABLE_SOCKET_RE.test(candidate) && existsSync(candidate) ? candidate : null
}

/**
 * Resolve the socket docker-proxy mounts, as `{ path, source }`:
 *   1. explicit `KOVO_DOCKER_SOCK` (process env, then `<home>/.env` — compose would read the same `.env`);
 *   2. the active engine's Unix socket (`DOCKER_HOST` / `docker context inspect`). A socket other than the rootful
 *      default is used only when `docker info` does not report a rootful engine: Docker Desktop / colima contexts
 *      point at a host-side forwarder the engine VM cannot bind-mount, where `/var/run/docker.sock` is correct;
 *   3. `$XDG_RUNTIME_DIR/docker.sock` (else `/run/user/<uid>/docker.sock`) when it exists;
 *   4. `/var/run/docker.sock`.
 */
export async function resolveDockerSocket(ctx, dotenv) {
  const explicit = ctx.env.KOVO_DOCKER_SOCK?.trim() || dotenv.KOVO_DOCKER_SOCK?.trim()
  if (explicit) {
    if (!MOUNTABLE_SOCKET_RE.test(explicit)) {
      throw new CliError(
        `KOVO_DOCKER_SOCK must be an absolute socket path without ':' (got "${explicit}").`,
      )
    }
    return { path: explicit, source: 'KOVO_DOCKER_SOCK' }
  }
  const endpoint = await activeDockerEndpoint(ctx)
  const active = unixSocketPath(endpoint)
  if (active && MOUNTABLE_SOCKET_RE.test(active)) {
    if (active === ROOTFUL_DOCKER_SOCK) return { path: active, source: 'docker-endpoint' }
    const rootless = await engineIsRootless(ctx)
    if (rootless !== false) return { path: active, source: 'docker-endpoint' }
    return { path: ROOTFUL_DOCKER_SOCK, source: 'rootful-engine' }
  }
  const runtimeSock = runtimeDirSocket(ctx)
  if (runtimeSock) return { path: runtimeSock, source: 'xdg-runtime-dir' }
  return { path: ROOTFUL_DOCKER_SOCK, source: 'default' }
}
