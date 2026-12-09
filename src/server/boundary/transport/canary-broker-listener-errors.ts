/**
 * Persistent post-listen `error` sink for the canary broker's bound listeners. `once(server, 'listening')`
 * only covers bind-time failures; afterwards an accept failure (EMFILE/ENFILE) on an HTTP/HTTPS/DNS-TCP
 * server or a recv failure on the DNS UDP socket is emitted as `error`, and with no listener attached
 * Node rethrows it as an uncaughtException that kills the whole process. The sink counts and logs each
 * one (structured, token-free) so a transient listener fault degrades instead of crashing.
 */
import type { EventEmitter } from 'node:events'

export type CanaryListenerKind = 'http' | 'imds' | 'https' | 'dns_udp' | 'dns_tcp'

export class CanaryListenerErrorSink {
  private readonly counts: Record<CanaryListenerKind, number> = {
    http: 0,
    imds: 0,
    https: 0,
    dns_udp: 0,
    dns_tcp: 0,
  }

  /** Attach the persistent sink; call right after the listener reports `listening`. */
  attach(listener: EventEmitter, kind: CanaryListenerKind): void {
    listener.on('error', (err: unknown) => this.record(kind, err))
  }

  private record(kind: CanaryListenerKind, err: unknown): void {
    this.counts[kind] += 1
    const error = err instanceof Error ? err : new Error(String(err))
    console.warn(
      JSON.stringify({
        event: 'canary_listener_error',
        listener: kind,
        code: (error as NodeJS.ErrnoException).code ?? null,
        message: error.message,
        count: this.counts[kind],
      }),
    )
  }
}
