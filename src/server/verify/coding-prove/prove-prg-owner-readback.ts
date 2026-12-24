/**
 * FL-ANCHOR-ID: the host-sent owner readback of a tenancy `read` round's Post/Redirect/Get create (`layer: verify`;
 * host sends only, never a verdict input). A `302` / `303` create with an empty body names its new object only in its
 * `Location`; the kernel's PRG leg binds that id ONLY through the owner's own later read of it (an HTML / text page
 * holding the record and principal_b's canary). A script that binds the redirect as `victimSetup` and probes straight
 * away never sent that read, so the round refused `setup_rejected_non2xx` although the probe leaked the canary.
 *
 * Before the probe, as the setup's own persona and jar (untagged, no redirect follow, the create's `Accept`), the host
 * reads the ONE broker-attested same-origin `Location` target, then once more ONLY while every owner read of it so far
 * is the first after the redirect (a one-shot flash slot: the first follow-up may replay the submitted form input and
 * never binds alone) and rendered the canary. Nothing is sent when the round already holds that settled readback, when
 * the bound setup is not exactly one owner PRG create carrying a `victimCanary` seed, or while the DB write bracket is
 * open. The reads only feed the kernel: an unrelated `Location` page that does not hold the created record binds
 * nothing there (the PRG leg's own record-custody gates).
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { prgCreateLocationRead } from './prove-causal-codec-paths.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dbBracketWindowOpen } from './prove-owner-baseline-read.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

/** Counted once per owner `GET <Location>` readback the host sent (the activation counter of this arm). */
export const PRG_OWNER_READBACK_COUNTER = 'coding_prove.prg_owner_readback.sent'

/** The readbacks that settle a PRG flash slot: the first follow-up read, then one more of the same target. */
const SETTLED_READBACKS = 2

/**
 * Send the missing owner readback(s) of the round's one bound PRG `victimSetup` create (see the module doc). Failed
 * sends are counted by the sandwich and never block the probe: the kernel judges a missing readback fail-closed.
 */
export async function readPrgCreatedLocation(
  core: ProveHostCore,
  state: RoundState,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<void> {
  const seeds = state.canaries.filter(m => m.kind === 'victimCanary')
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      !isReplaySafeReadMethod(e.method) &&
      isTenantAttributedActor(e) &&
      exchangeIsPostRedirectGet(e),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return
  const seed = seeds.find(m => create.usedHandles.includes(m.handle))
  const url = custodiedCreatedLocation(create)?.target.href ?? null
  if (seed === undefined || url === null) return
  if (core.dbSnapshots.kind === 'bound' && dbBracketWindowOpen(state)) return
  const accept = headerCI(create.requestHeaders, 'accept')
  const reads = (): RecordedProveExchange[] =>
    state.exchanges.filter(e => prgCreateLocationRead(create, e))
  const flashOnly = (rs: readonly RecordedProveExchange[]): boolean =>
    rs.length < SETTLED_READBACKS &&
    rs.every(r => isHttp2xx(r.status) && r.responseBody.includes(seed.plaintext))
  // Each pass either records one more readback of the target or stops: at most SETTLED_READBACKS reads ever exist.
  for (let have = reads(); flashOnly(have); ) {
    const arm: CausalArm = {
      code: 'owner_prg_readback',
      placement: 'pre_probe',
      persona: create.actorPersona,
      role: null,
      request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
      demandKey: `${create.actorPersona}\0GET\0${url}\0${have.length}`,
    }
    const [sent] = await runArmSandwich(
      state.exchanges,
      { intent: state.settlementIntent, arms: [arm], onCounter },
      dispatch,
    )
    if (sent?.kind !== 'dispatched') return
    onCounter(PRG_OWNER_READBACK_COUNTER)
    const next = reads()
    if (next.length <= have.length) return
    have = next
  }
}
