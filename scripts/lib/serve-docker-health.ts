// `GET /health` Docker engine leg: the server reaches Docker only through `DOCKER_HOST` (compose: the
// docker-socket-proxy sidecar). A proxy that answers 503 (e.g. it mounted a missing rootful socket on a rootless
// host) or cannot be reached reports `degraded` with HTTP 503, never `ok`.
import { request } from 'node:http'
import type { ServerResponse } from 'node:http'
import { sendJson } from './serve-http-guards.ts'

/** Ping budget, kept under the Dockerfile HEALTHCHECK `--timeout=5s`. */
const DOCKER_HEALTH_PING_TIMEOUT_MS = 2_000

export type DockerEngineEndpoint =
  | { kind: 'not_configured' }
  | { kind: 'unsupported'; endpoint: string }
  | { kind: 'unix'; endpoint: string; socketPath: string }
  | { kind: 'tcp'; endpoint: string; host: string; port: number }

type DockerEngineProbe =
  | { kind: 'not_configured' }
  | { kind: 'unprobed'; endpoint: string; reason: 'unsupported_scheme' }
  | { kind: 'reachable'; endpoint: string; httpStatus: number }
  | { kind: 'http_error'; endpoint: string; httpStatus: number }
  | { kind: 'unreachable'; endpoint: string; error: string }

export function parseDockerEngineEndpoint(raw: string | undefined): DockerEngineEndpoint {
  const endpoint = (raw ?? '').trim()
  if (!endpoint) return { kind: 'not_configured' }
  const unix = /^unix:\/\/(\/[^?#\0\r\n]+)$/.exec(endpoint)
  if (unix) return { kind: 'unix', endpoint, socketPath: unix[1]! }
  if (!URL.canParse(endpoint)) return { kind: 'unsupported', endpoint }
  const url = new URL(endpoint)
  if ((url.protocol !== 'tcp:' && url.protocol !== 'http:') || !url.hostname)
    return { kind: 'unsupported', endpoint }
  return {
    kind: 'tcp',
    endpoint,
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: Number(url.port || 2375),
  }
}

function probeDockerEngine(
  target: DockerEngineEndpoint,
  timeoutMs: number = DOCKER_HEALTH_PING_TIMEOUT_MS,
): Promise<DockerEngineProbe> {
  switch (target.kind) {
    case 'not_configured':
      return Promise.resolve({ kind: 'not_configured' })
    case 'unsupported':
      return Promise.resolve({
        kind: 'unprobed',
        endpoint: target.endpoint,
        reason: 'unsupported_scheme',
      })
    case 'unix':
    case 'tcp':
      return pingEngine(target, timeoutMs)
    default:
      return assertNeverEndpoint(target)
  }
}

function assertNeverEndpoint(value: never): never {
  throw new Error(`unhandled Docker engine endpoint: ${JSON.stringify(value)}`)
}

function pingEngine(
  target: Extract<DockerEngineEndpoint, { kind: 'unix' | 'tcp' }>,
  timeoutMs: number,
): Promise<DockerEngineProbe> {
  const location =
    target.kind === 'unix'
      ? { socketPath: target.socketPath }
      : { host: target.host, port: target.port }
  return new Promise(resolve => {
    const req = request(
      {
        ...location,
        path: '/_ping',
        method: 'GET',
        agent: false,
        timeout: timeoutMs,
        headers: { host: 'docker' },
      },
      res => {
        res.resume()
        const httpStatus = res.statusCode ?? 0
        resolve(
          httpStatus >= 200 && httpStatus <= 299
            ? { kind: 'reachable', endpoint: target.endpoint, httpStatus }
            : { kind: 'http_error', endpoint: target.endpoint, httpStatus },
        )
      },
    )
    req.on('timeout', () => req.destroy(new Error(`no answer within ${timeoutMs} ms`)))
    req.on('error', error => {
      const code = (error as NodeJS.ErrnoException).code
      resolve({ kind: 'unreachable', endpoint: target.endpoint, error: code ?? error.message })
    })
    req.end()
  })
}

function isDockerEngineDegraded(probe: DockerEngineProbe): boolean {
  return probe.kind === 'http_error' || probe.kind === 'unreachable'
}

/** `GET /health`: 200 `{status:'ok'}` or 503 `{status:'degraded'}` with the structured Docker engine probe. */
export async function sendServeHealth(
  res: ServerResponse,
  target: DockerEngineEndpoint,
): Promise<void> {
  const docker = await probeDockerEngine(target)
  const degraded = isDockerEngineDegraded(docker)
  sendJson(res, degraded ? 503 : 200, { status: degraded ? 'degraded' : 'ok', checks: { docker } })
}
