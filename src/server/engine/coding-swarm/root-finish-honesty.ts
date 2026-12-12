/**
 * `finish_scan` label honesty (C56 M5a): `disposition=verified` with `confirmed=0` claims the run exhausted its
 * surface and found nothing. The Root's own host facts refute that claim while work the run owes is still pending:
 * proves whose latest verdict is a brokered-send transport failure (`transport_error_unresolved`, they never reached
 * the target), tier-0 coverage obligations still owed an attempt (`tier0_open`), or `kovo-board lead` hand-offs no
 * worker was spawned on (`board_leads_unclaimed`). Such a call is refused with ONE raw `[host facts]` line naming
 * every refuting fact; `disposition=inconclusive` (and every other disposition) is accepted as before, so this only
 * relabels a finish and never holds the scan open. A confirmation on the board makes `verified` honest as is.
 */
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import { ROOT_TERMINAL_DISPOSITIONS } from './coordinator-tool-surface.ts'

/** A `finish_scan` disposition argument the tool schema admits. */
export const isDisposition = (v: unknown): v is TerminalDisposition =>
  ROOT_TERMINAL_DISPOSITIONS.some(d => d === v)

/** A kernel tally split by the shared non-AuthZ oracle classifier (`isSwarmNonAuthzOracle`). */
export interface OracleClassSplit {
  readonly authz: number
  readonly nonAuthz: number
}

export const splitTotal = (s: OracleClassSplit): number => s.authz + s.nonAuthz

/** `N (authz=A non_authz=B)`: the raw footer rendering of one split tally. */
export const renderSplit = (s: OracleClassSplit): string =>
  `${splitTotal(s)} (authz=${s.authz} non_authz=${s.nonAuthz})`

/** ` transport_error_unresolved=<n>` when any prove key still ends in a transport failure (else empty). */
export const renderTransportFact = (unresolved: number): string =>
  unresolved === 0 ? '' : ` transport_error_unresolved=${unresolved}`

/** The Root host facts a `verified` label is weighed against (a structural subset of `RootOrchestrationHost`). */
export interface VerifiedLabelHost {
  confirmed(): OracleClassSplit
  unresolvedTransportErrorProves(): number
  openFrontier(): { readonly tier0Open: readonly unknown[] }
  counter(name: string): void
}

/**
 * The refusal line for a dishonest `verified` label (`null` = the disposition stands), read live at the call;
 * `unclaimedBoardLeads` is the board's unclaimed `kovo-board lead` count. Each refuting fact counts
 * `root.finish.verified_refused_<fact>`.
 */
export function verifiedLabelRefusal(
  disposition: TerminalDisposition,
  host: VerifiedLabelHost,
  unclaimedBoardLeads: number,
): string | null {
  if (disposition !== 'verified' || splitTotal(host.confirmed()) !== 0) return null
  const refuting = [
    {
      fact: 'transport_error_unresolved',
      counter: 'transport_error',
      n: host.unresolvedTransportErrorProves(),
    },
    { fact: 'tier0_open', counter: 'tier0_open', n: host.openFrontier().tier0Open.length },
    { fact: 'board_leads_unclaimed', counter: 'board_leads_unclaimed', n: unclaimedBoardLeads },
  ].filter(r => r.n > 0)
  if (refuting.length === 0) return null
  for (const r of refuting) host.counter(`root.finish.verified_refused_${r.counter}`)
  return (
    `[host facts] finish_scan disposition=verified refused: confirmed=0 ` +
    `${refuting.map(r => `${r.fact}=${r.n}`).join(' ')} (work the run owes is still unsettled); ` +
    'disposition=inconclusive is accepted.'
  )
}
