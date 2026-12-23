/**
 * Live principal-write seal (`layer: verify`). A proof round dials the live target while an explore round of a forkable
 * lab dials a disposable fork, so a proof write that elevates a shared persona on the live target cannot be reverted by
 * a later explore round: the revert dies with its fork and the persona stays elevated for the rest of the run.
 *
 * On a forkable target a state-changing hop that would dial the live target AND addresses a shared run persona's own
 * principal is therefore refused before the wire, in explore and proof rounds, on `kovo.http` hops (every host arm
 * included) and live page hops alike. The same script inside `kovo.fork` runs its setup, probe and revert in one
 * universe, which is discarded whole.
 *
 * Which principal a path addresses is the run broker's wire-attested self-principal ledger, never a name, route or field
 * list. The ledger learns ids as the run reads them, so a round whose live write to that path was already admitted keeps
 * the path: its own revert must reach the universe the write changed. Not covered: a write naming its subject only in
 * the body or through another record's id. A target that cannot fork keeps its live rounds, and so does an origin the
 * fork does not serve.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { KOVO_FORK_USAGE, targetIsForkable, type HopDial } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { addressesSharedRunPrincipal } from './prove-temporal-subject-custody.ts'

const LIVE_PRINCIPAL_WRITE =
  'fork_scope_unsupported — this write addresses the account of a persona every other round shares, and this round ' +
  'runs on the live target: the change would outlive the round, and a revert in an explore round reaches only a ' +
  'disposable fork. Wrap the whole script (setup, probe, revert) in kovo.fork and send it with user.fetch'

/** Whether the round already recorded a state-changing hop to `url`'s path on the live target. */
const wroteLive = ({ exchanges, fork }: Pick<RoundState, 'exchanges' | 'fork'>, url: URL) =>
  exchanges.some(
    e =>
      e.origin === url.origin &&
      e.path === url.pathname &&
      !isReplaySafeReadMethod(e.method) &&
      !fork.scopes.some(s => s.exchangeId === e.exchangeId),
  )

/** Refuse `hop` when it would change a shared persona's own principal on the live side of a forkable target. */
export async function assertNoLivePrincipalWrite(
  core: ProveHostCore,
  state: Pick<RoundState, 'signal' | 'clock' | 'exchanges' | 'fork'>,
  hop: { readonly dial: HopDial; readonly method: string; readonly url: URL },
): Promise<void> {
  if (hop.dial.kind === 'fork' || isReplaySafeReadMethod(hop.method)) return
  if (hop.url.origin !== new URL(core.targetOrigin).origin) return
  if (!addressesSharedRunPrincipal(core, hop.url.pathname)) return
  if (wroteLive(state, hop.url)) return
  if (!(await targetIsForkable(core, state))) return
  core.onCounter?.('coding_prove.fork.live_principal_write_refused')
  throw new ProveSandboxApiMisuseError(
    LIVE_PRINCIPAL_WRITE,
    KOVO_FORK_USAGE,
    'fork_scope_unsupported',
  )
}
