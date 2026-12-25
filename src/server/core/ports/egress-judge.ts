/**
 * The one judge every target-bound byte passes before it is dialed (`layer: core`, pure types: no runtime exports and
 * no imports, so `boundary/egress`, `boundary/transport` and `boundary/browser` share it without importing each other).
 *
 * The brands are unexported: a judge, an admission ticket or a WebSocket permit comes only from its mint.
 */
declare const EGRESS_JUDGE_BRAND: unique symbol
declare const ADMITTED_HOP_BRAND: unique symbol
declare const WS_PERMIT_BRAND: unique symbol

/** Which caller put the hop on the wire. */
export type EgressPlane =
  | 'script_http'
  | 'broker_redirect'
  | 'script_ws'
  | 'broker_ws_session'
  | 'page_http'
  | 'page_doc_redirect'
  | 'page_ws'
  | 'render_sweep'
  | 'cross_site_http'
  | 'cross_site_ws'
  | 'cross_site_tunnel'
  | 'auth_handshake'
  | 'retest_replay'
  | 'non_run_bootstrap'

/** Whose refusals a judge latches: one proof round, the run outside any round, or a flow with no run. */
export type EgressScope =
  | { readonly kind: 'round'; readonly runId: string; readonly roundId: string }
  | { readonly kind: 'run_level'; readonly runId: string }
  | {
      readonly kind: 'non_run'
      readonly owner: 'auth_bootstrap' | 'cli_seed' | 'retest_ephemeral_lab'
    }

/** Where the hop is really dialed, whatever its URL says. */
export type EgressDialTarget =
  | { readonly kind: 'fork'; readonly forkId: string }
  /** A fork's hop sent to another spelling of its target's loopback host: no forwarder serves that, the live target does. */
  | { readonly kind: 'fork_escape'; readonly forkId: string; readonly origin: string }
  | {
      readonly kind: 'pinned'
      readonly origin: string
      readonly address: string
      readonly port: number
    }
  /** Judged before the browser resolves an address: a document 307/308 or a routed page WebSocket. */
  | { readonly kind: 'logical_unpinned'; readonly origin: string; readonly port: number }

/** Lets one `CONNECT` to `authority` through for a WebSocket whose client frames are judged. */
export type WsConnectPermit = { readonly [WS_PERMIT_BRAND]: true; readonly authority: string }

export type EgressHop =
  | {
      readonly kind: 'http_request'
      readonly plane: EgressPlane
      readonly method: string
      readonly url: URL
      readonly dial: EgressDialTarget
    }
  | {
      readonly kind: 'ws_upgrade'
      readonly plane: 'script_ws' | 'page_ws' | 'render_sweep' | 'cross_site_ws'
      readonly url: URL
      readonly dial: EgressDialTarget
      readonly frameInterception:
        | 'tapped_c2s'
        | 'broker_probe'
        | 'plaintext_splice'
        | 'untapped_opaque'
    }
  | {
      readonly kind: 'ws_c2s_frame'
      readonly plane:
        | 'script_ws'
        | 'broker_ws_session'
        | 'page_ws'
        | 'render_sweep'
        | 'cross_site_ws'
      readonly upgradeUrl: URL
      /** The `Sec-WebSocket-Protocol` the server selected (`null`: none, or unknown). */
      readonly negotiatedSubprotocol: string | null
      readonly dial: EgressDialTarget
      readonly opcode: 'text' | 'binary'
      readonly payload: Buffer
    }
  | {
      readonly kind: 'opaque_tunnel'
      readonly plane: 'page_http' | 'render_sweep' | 'cross_site_tunnel' | 'non_run_bootstrap'
      readonly authority: string
      readonly dial: EgressDialTarget
      readonly wsPermit: WsConnectPermit | null
    }

export type EgressRefusalCode =
  | 'live_principal_write'
  | 'cross_site_principal_write'
  | 'ws_frame_shared_principal'
  | 'read_only_write_refused'
  | 'opaque_live_tunnel'
  | 'untapped_page_ws'
  | 'fork_escape'
  | 'forkability_unsettled'

/** Proof that a judge admitted `hop`; dialers take this, never a bare hop. */
export type AdmittedHop = { readonly [ADMITTED_HOP_BRAND]: true; readonly hop: EgressHop }

export type EgressVerdict =
  | { readonly kind: 'admit'; readonly ticket: AdmittedHop }
  | {
      readonly kind: 'refuse'
      readonly code: EgressRefusalCode
      readonly message: string
      readonly plane: EgressPlane
      readonly voidsRound: boolean
    }

/**
 * Holds the brand as a private member (type-only, never exported): a spread drops private members, so even
 * `{ ...realJudge, judge: admitAll }` is not a judge. A public brand property would survive that spread.
 */
declare abstract class EgressJudgeSeal {
  private readonly [EGRESS_JUDGE_BRAND]: true
}

export interface EgressForwardJudge extends EgressJudgeSeal {
  readonly scope: EgressScope
  readonly fence:
    | 'live_principal_seal'
    | 'read_only_sweep'
    | 'read_only_strict'
    | 'non_run_explicit_policy'
  judge(hop: EgressHop, signal: AbortSignal): Promise<EgressVerdict>
  /** The first refusal latched in this judge's {@link EgressScope}, or null when every hop was admitted. */
  firstRefusal(): Extract<EgressVerdict, { readonly kind: 'refuse' }> | null
}
