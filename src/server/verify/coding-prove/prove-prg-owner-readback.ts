/**
 * FL-ANCHOR-ID: the host-sent owner readback of a tenancy `read` round's Post/Redirect/Get create (`layer: verify`;
 * host sends only, never a verdict input). A `302` / `303` create with an empty body names its new object only in its
 * `Location`; the kernel's PRG leg binds that id ONLY through the owner's own later read of it (an HTML / text page
 * holding the record and principal_b's canary). A script that binds the redirect as `victimSetup` and probes straight
 * away never sent that read, so the round refused `setup_rejected_non2xx` although the probe leaked the canary.
 *
 * Before the probe, as the setup's own persona and jar (untagged, no redirect follow, the create's `Accept`), the host
 * reads the ONE broker-attested same-origin `Location` target once, only while no owner read of it exists. That first
 * follow-up sits in the kernel's flash slot (it may replay the submitted form input and never binds alone); the
 * settlement's existing flash drain (`prove-prg-flash-drain.ts`) re-reads it after the probe and settles stored state
 * vs one-shot flash, exactly as for a script's own single readback. Nothing is sent when the bound setup is not exactly
 * one owner PRG create carrying a `victimCanary` seed, or while the DB write bracket is open. The read only feeds the
 * kernel: an unrelated `Location` page that does not hold the created record binds nothing there (the PRG leg's own
 * record-custody gates).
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
import { isTenantAttributedActor } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

/** Counted once per owner `GET <Location>` readback the host sent (the activation counter of this arm). */
export const PRG_OWNER_READBACK_COUNTER = 'coding_prove.prg_owner_readback.sent'

/**
 * Send the missing owner readback of the round's one bound PRG `victimSetup` create (see the module doc). A failed send
 * is counted by the sandwich and never blocks the probe: the kernel judges a missing readback fail-closed.
 */
export async function readPrgCreatedLocation(
  core: ProveHostCore,
  state: RoundState,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<void> {
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      !isReplaySafeReadMethod(e.method) &&
      isTenantAttributedActor(e) &&
      exchangeIsPostRedirectGet(e),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return
  const seeded = state.canaries.some(
    m => m.kind === 'victimCanary' && create.usedHandles.includes(m.handle),
  )
  const url = custodiedCreatedLocation(create)?.target.href ?? null
  if (!seeded || url === null || state.exchanges.some(e => prgCreateLocationRead(create, e))) return
  if (core.dbSnapshots.kind === 'bound' && dbBracketWindowOpen(state)) return
  const accept = headerCI(create.requestHeaders, 'accept')
  const arm: CausalArm = {
    code: 'owner_prg_readback',
    placement: 'pre_probe',
    persona: create.actorPersona,
    role: null,
    request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
    demandKey: `${create.actorPersona}\0GET\0${url}`,
  }
  const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
  const [sent] = await runArmSandwich(state.exchanges, plan, dispatch)
  if (sent?.kind === 'dispatched') onCounter(PRG_OWNER_READBACK_COUNTER)
}
