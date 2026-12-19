/**
 * PGI W1.5 ruling (b1.4): the typed citation adapter of the run-grant isolation verdict. Every veto the composer
 * returns (seal, authority edge, handle flow) cites the intervening exchange through ONE formatter, so every reason
 * ends with exactly one `: run-wide grant <id>` citation: the `prove-rejection-detail.ts` / parity
 * `assertTypedCitationParity` contract (`citations: { exchangeIds: [<id>], scope: 'run_wide', role: 'grant' }`).
 * A handle-flow reason names the presented value's plane and key, never the value.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { AuthorityEdgeRejectCode } from '../authority-edge.ts'
import type { HandleFlowVeto } from '../handle-flow.ts'

export type RunGrantIsolationRejectCode =
  | 'run_grant_unsealed'
  | 'run_grant_probe_unattributed'
  | `handle_flow_${HandleFlowVeto['kind']}`
  | AuthorityEdgeRejectCode

/** Which half of the composed verdict vetoed. */
export type RunGrantVetoEdge = 'seal' | 'handle_flow' | 'authority_edge'

export interface RunGrantVeto {
  readonly kind: 'vetoed'
  readonly edge: RunGrantVetoEdge
  readonly code: RunGrantIsolationRejectCode
  /** The intervening exchange the veto cites (the probe for a seal veto). */
  readonly exchangeId: string
  /** `<code>: ...: run-wide grant <exchangeId>` (exactly one trailing citation). */
  readonly reason: string
}

const CITATION = ': run-wide grant '

/** A cited run-grant veto: `reason` gains the `: run-wide grant <exchangeId>` tail unless it already ends with it. */
export function runGrantVeto(
  edge: RunGrantVetoEdge,
  code: RunGrantIsolationRejectCode,
  exchangeId: string,
  reason: string,
): RunGrantVeto {
  const tail = `${CITATION}${exchangeId}`
  return Object.freeze({
    kind: 'vetoed',
    edge,
    code,
    exchangeId,
    reason: reason.endsWith(tail) ? reason : `${reason}${tail}`,
  })
}

/** The handle-flow veto as a cited run-grant veto (plane and key named, the presented value never echoed). */
export function handleFlowRunGrantVeto(v: HandleFlowVeto, probeId: string): RunGrantVeto {
  const code: RunGrantIsolationRejectCode = `handle_flow_${v.kind}`
  switch (v.kind) {
    case 'unsealed':
      return runGrantVeto('handle_flow', code, probeId, `${code}: the custody seal refused the run`)
    case 'issued_handle':
    case 'blind_issuer':
      return runGrantVeto(
        'handle_flow',
        code,
        v.issuer,
        `${code}: hop ${v.hop} presents ${v.token.plane}:${v.token.key} that ${v.issuer} may have issued`,
      )
    case 'blind_hop':
      return runGrantVeto(
        'handle_flow',
        code,
        v.issuer,
        `${code}: hop ${v.hop} request is not whole and ${v.issuer} may have reached it`,
      )
    default: {
      const unhandled: never = v
      throw new Error(`tenancy-run-grant-adapter: unhandled veto ${JSON.stringify(unhandled)}`)
    }
  }
}
