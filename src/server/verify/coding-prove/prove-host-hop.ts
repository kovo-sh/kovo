/**
 * The host-only plane of one recorded round exchange (`layer: verify`): what the host knows about a hop beyond its wire
 * facts. It rides the exchange record itself under an ENUMERABLE own symbol, so every `{ ...ex }` copy of the hop (a
 * slot re-tag, a credential stamp, a handshake re-mask) keeps it, while `Object.keys`, `JSON.stringify`,
 * `structuredClone` and the script realm membrane never see it. The facts are `#private`: the symbol is reachable
 * through `Object.getOwnPropertySymbols`, the values behind it are not.
 */
import type { GraphqlWsEnd } from '../../boundary/transport/ws-broker.ts'
import type { CrossSiteHostSpan } from '../../core/ports/browser-witness.ts'
import type { HostDerivedJws } from '../../core/ports/host-derived-jws.ts'
import type { RuntimeJarSnapshotHandle } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ScriptCallCapture } from './unsat-callsite-table.ts'

const HOST_HOP: unique symbol = Symbol('kovo.hostHop')

/**
 * The hop's own host order ticks. Chromium's own hop (`cdp_observed`) is drained after the fact, so the host has no
 * tick for it: it says so, never a close-time tick.
 */
export type HostHopSpan =
  | { readonly kind: 'stamped'; readonly sentOrder: number; readonly doneOrder: number }
  | { readonly kind: 'unstamped'; readonly reason: 'cdp_observed' }

/**
 * Whether the target accepted what a persona hop carried. An HTTP hop is judged by its status; a WebSocket one by its
 * conversation, never by the upgrade alone: a refused upgrade, or a conversation that failed after its `101`, planted
 * nothing, so a retried create can still own the canary.
 */
export type WriteAcceptance =
  | { readonly kind: 'http'; readonly status: number }
  | { readonly kind: 'ws_refused'; readonly status: number }
  | {
      readonly kind: 'ws_unsettled'
      readonly end:
        | Exclude<GraphqlWsEnd, { readonly kind: 'server_complete' | 'client_stop' }>
        | { readonly kind: 'transport_error' }
        /** The conversation ended with planned client frames never sent (no `connection_ack`, or past the frame budget). */
        | { readonly kind: 'frames_unsent' }
        /** One client frame of a page's own socket, which is still open: the app may yet refuse it in-band. */
        | { readonly kind: 'page_socket_open' }
    }
  | { readonly kind: 'ws_conversation' }

/**
 * How the request text of a hop was kept: as written, with secrets at most as handles a send turns back (`can_be_sent`),
 * or with text masked for good: a sign-in's credentials, or the expected answer a page's request held. Masked text is
 * never sent again (`prove-sendable-request.ts`).
 */
export type KeptRequestText = 'can_be_sent' | 'credentials_masked' | 'answer_masked'

/**
 * One hop's host facts, each write-once: the commit stamps the acceptance of a hop a persona sent; the jar snapshot, the
 * derived JWT and the two `kovo.*` call facts land after it.
 */
export class HostHop {
  readonly #span: HostHopSpan
  readonly #keptText: KeptRequestText
  #acceptance: WriteAcceptance | null = null
  #callSpan: CrossSiteHostSpan | null = null
  #callsite: ScriptCallCapture | null = null
  #jarSnapshot: RuntimeJarSnapshotHandle | null = null
  #derivedJws: HostDerivedJws | null = null

  constructor(span: HostHopSpan, keptText: KeptRequestText) {
    this.#span = span
    this.#keptText = keptText
  }

  get span(): HostHopSpan {
    return this.#span
  }

  get keptText(): KeptRequestText {
    return this.#keptText
  }

  /** Whether the target accepted what the hop carried (`null`: no script persona sent it). */
  get acceptance(): WriteAcceptance | null {
    return this.#acceptance
  }

  stampAcceptance(acceptance: WriteAcceptance): void {
    this.#acceptance ??= Object.freeze(acceptance)
  }

  /** The host-clock span of the whole `kovo.http` call that sent the hop: never narrower than the hop itself. */
  get callSpan(): CrossSiteHostSpan | null {
    return this.#callSpan
  }

  stampCallSpan(span: CrossSiteHostSpan): void {
    this.#callSpan ??= Object.freeze({ sent: span.sent, done: span.done })
  }

  /** The script call site of the `kovo.*` entry that sent the hop (`null`: a host path sent it). */
  get callsite(): ScriptCallCapture | null {
    return this.#callsite
  }

  stampCallsite(capture: ScriptCallCapture): void {
    this.#callsite ??= capture
  }

  /** The broker's opaque snapshot of the jar a persona read presented (`null`: the broker took none of this hop). */
  get jarSnapshot(): RuntimeJarSnapshotHandle | null {
    return this.#jarSnapshot
  }

  stampJarSnapshot(snapshot: RuntimeJarSnapshotHandle): void {
    this.#jarSnapshot ??= snapshot
  }

  /** The JWT the broker sent in place of the persona's own one (`null`: `authMutation` changed none on this hop). */
  get derivedJws(): HostDerivedJws | null {
    return this.#derivedJws
  }

  stampDerivedJws(jws: HostDerivedJws): void {
    this.#derivedJws ??= jws
  }
}

/** A record that may carry a {@link HostHop}: every committed round exchange does, a synthetic view does not. */
export interface HostHopCarrier {
  readonly [HOST_HOP]?: HostHop
}

/** `record` as the exchange of `hop` (a plane `record` was copied with is replaced: a new hop has its own facts). */
export const withHostHop = <E extends object>(record: E, hop: HostHop): E & HostHopCarrier => ({
  ...record,
  [HOST_HOP]: hop,
})

/** The host plane of `record`, `null` when no round commit recorded it. */
export const hostHopOf = (record: HostHopCarrier): HostHop | null => record[HOST_HOP] ?? null

/** The host plane of a hop the host is about to stamp: a stamp on an uncommitted record would be lost, so it throws. */
export function committedHostHopOf(record: HostHopCarrier): HostHop {
  const hop = hostHopOf(record)
  if (hop === null) throw new Error('host hop stamp on an exchange no round commit recorded')
  return hop
}
