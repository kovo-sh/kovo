/**
 * c58 M2/M5 `LabExtTransport`: the frozen data-plane port over the c57 `LabExternalServicesHost`.
 *
 * - `openExtStream(service)` dials the service's `0600` AF_UNIX listener and hands back the raw duplex byte stream
 *   (HTTP for `oidc` / `http`, SMTP for `smtp`). It is the stream layer the lab bridge relays into target containers;
 *   host-side HTTP clients keep using `LabExtResolverMap.fetch` over the loopback listeners.
 * - `describeEndpoint(service)` reports the bound socket path, the optional loopback listener, and the
 *   `ext-host-state.json` path the endpoint's keys and captures persist to.
 * - `close()` destroys every stream it opened, then closes the host (which persists the final state). Idempotent.
 *
 * Every failure is a {@link LabExtTransportError} discriminated-union value (never a silent fallback); callers render
 * it through the exhaustive {@link describeLabExtTransportError}.
 */
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { assertNever } from '../../../shared/run-status.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'
import type {
  LabExternalEndpoint,
  LabExternalEndpoints,
  LabExternalHostRuntime,
  LabExternalHostSeed,
} from './lab-external-host.ts'

export type LabExtService = keyof LabExternalEndpoints

export type LabExtTransportError =
  | { kind: 'state_rejected'; statePath: string; message: string }
  | { kind: 'bind_failed'; statePath: string; message: string }
  | { kind: 'closed'; service: LabExtService }
  | {
      kind: 'dial_failed'
      service: LabExtService
      socketPath: string
      code: string
      message: string
    }

export interface LabExtEndpointDescription {
  service: LabExtService
  socketPath: string
  loopback: LabExternalEndpoint['loopback']
  statePath: string
}

export type LabExtStreamResult =
  | { ok: true; stream: Socket }
  | { ok: false; error: LabExtTransportError }

export type LabExtDescribeResult =
  | { ok: true; endpoint: LabExtEndpointDescription }
  | { ok: false; error: LabExtTransportError }

export interface LabExtTransport {
  openExtStream(service: LabExtService): Promise<LabExtStreamResult>
  describeEndpoint(service: LabExtService): LabExtDescribeResult
  close(): Promise<void>
}

/** `create` mints fresh services (refuses an existing state file); `load` rehydrates `ext-host-state.json`. */
export type LabExtTransportOpen =
  | { kind: 'create'; seed: LabExternalHostSeed; runtime: LabExternalHostRuntime }
  | { kind: 'load'; runtime: LabExternalHostRuntime }

export type LabExtTransportOpenResult =
  | { ok: true; transport: LabExtTransport; host: LabExternalServicesHost }
  | { ok: false; error: LabExtTransportError }

export function describeLabExtTransportError(error: LabExtTransportError): string {
  switch (error.kind) {
    case 'state_rejected':
      return `lab ext transport: state ${error.statePath} rejected: ${error.message}`
    case 'bind_failed':
      return `lab ext transport: listeners for ${error.statePath} failed to bind: ${error.message}`
    case 'closed':
      return `lab ext transport: ${error.service} requested after close()`
    case 'dial_failed':
      return `lab ext transport: ${error.service} dial ${error.socketPath} failed (${error.code}): ${error.message}`
    default:
      return assertNever(error, 'Unhandled lab ext transport error')
  }
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function codeOf(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | null)?.code
  return typeof code === 'string' ? code : 'UNKNOWN'
}

class HostLabExtTransport implements LabExtTransport {
  readonly #host: LabExternalServicesHost
  readonly #endpoints: LabExternalEndpoints
  readonly #statePath: string
  readonly #streams = new Set<Socket>()
  #closing: Promise<void> | null = null

  constructor(host: LabExternalServicesHost, endpoints: LabExternalEndpoints, statePath: string) {
    this.#host = host
    this.#endpoints = endpoints
    this.#statePath = statePath
  }

  describeEndpoint(service: LabExtService): LabExtDescribeResult {
    if (this.#closing !== null) return { ok: false, error: { kind: 'closed', service } }
    const endpoint = this.#endpoints[service]
    return {
      ok: true,
      endpoint: {
        service,
        socketPath: endpoint.socketPath,
        loopback: endpoint.loopback === null ? null : { ...endpoint.loopback },
        statePath: this.#statePath,
      },
    }
  }

  openExtStream(service: LabExtService): Promise<LabExtStreamResult> {
    if (this.#closing !== null)
      return Promise.resolve({ ok: false, error: { kind: 'closed', service } })
    const socketPath = this.#endpoints[service].socketPath
    return new Promise(resolve => {
      const stream = connect(socketPath)
      const onError = (err: unknown): void => {
        stream.destroy()
        resolve({
          ok: false,
          error: {
            kind: 'dial_failed',
            service,
            socketPath,
            code: codeOf(err),
            message: messageOf(err),
          },
        })
      }
      stream.once('error', onError)
      stream.once('connect', () => {
        stream.off('error', onError)
        if (this.#closing !== null) {
          stream.destroy()
          resolve({ ok: false, error: { kind: 'closed', service } })
          return
        }
        this.#streams.add(stream)
        stream.once('close', () => this.#streams.delete(stream))
        resolve({ ok: true, stream })
      })
    })
  }

  close(): Promise<void> {
    this.#closing ??= (async () => {
      for (const stream of this.#streams) stream.destroy()
      this.#streams.clear()
      await this.#host.close()
    })()
    return this.#closing
  }
}

/** Creates or loads the host from `ext-host-state.json`, binds its listeners, and wraps it in the transport port. */
export async function openLabExtTransport(
  open: LabExtTransportOpen,
): Promise<LabExtTransportOpenResult> {
  const statePath = open.runtime.statePath
  let host: LabExternalServicesHost
  try {
    switch (open.kind) {
      case 'create':
        host = await LabExternalServicesHost.create(open.seed, open.runtime)
        break
      case 'load':
        host = await LabExternalServicesHost.load(open.runtime)
        break
      default:
        return assertNever(open, 'Unhandled lab ext transport open mode')
    }
  } catch (err) {
    return { ok: false, error: { kind: 'state_rejected', statePath, message: messageOf(err) } }
  }
  let endpoints: LabExternalEndpoints
  try {
    endpoints = await host.start()
  } catch (err) {
    const bindError = messageOf(err)
    try {
      await host.close()
    } catch (closeErr) {
      return {
        ok: false,
        error: {
          kind: 'bind_failed',
          statePath,
          message: `${bindError}; close after bind failure also failed: ${messageOf(closeErr)}`,
        },
      }
    }
    return { ok: false, error: { kind: 'bind_failed', statePath, message: bindError } }
  }
  return { ok: true, transport: new HostLabExtTransport(host, endpoints, statePath), host }
}
