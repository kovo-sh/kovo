/**
 * The host-sent owner baseline read of a tenancy `write` / `delete` probe (`layer: verify`; host sends only, never a
 * verdict input). A round whose owner created the entity in-round but never read it holds no pre-probe state for the
 * kernel's readback window, and no read sent after the probe can stand in for it. The pre-probe broker
 * (`prove-pre-probe-arms.ts`) sends it ahead of every control; the CONTROL_FIRST broker adopts it through the sandwich.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreProbeHop } from './prove-pre-probe-arms.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import type { OwnerReadAnchor } from './support/prove-armer-helpers.ts'

/**
 * One owner `GET` of the probe's own URL, then (not served) of the ONE URL the create's broker-attested same-origin
 * `Location` names. The first `2xx` is the baseline; no other URL is ever derived, and none served keeps
 * `baseline_missing`. The reads are untagged, so a refused one is never the round's `beforeRead`. Nothing is sent when:
 *  - the round holds no single create of the owner that was served or names a created `Location`;
 *  - the DB write bracket is open on this hop: a served owner read inside its window vetoes the DB row diff, which
 *    carries its own controls.
 */
export async function readMissingBaseline(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  missing: Extract<OwnerReadAnchor, { readonly reason: 'baseline_missing' }>,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<OwnerReadAnchor> {
  const { owner } = missing
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' && e.actorPersona === owner && !isReplaySafeReadMethod(e.method),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return missing
  if (core.dbSnapshots.kind === 'bound' && dbBracketWindowOpen(state)) return missing
  const location = custodiedCreatedLocation(create)?.target.href ?? null
  if (!isHttp2xx(create.status) && location === null) return missing
  const accept = headerCI(create.requestHeaders, 'accept')
  const urls = new Set([hop.resolvedHref, ...(location === null ? [] : [location])])
  for (const url of urls) {
    const arm: CausalArm = {
      code: 'owner_baseline_read',
      placement: 'pre_probe',
      persona: owner,
      role: null,
      request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
      demandKey: `${owner}\0GET\0${url}`,
    }
    const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
    const [sent] = await runArmSandwich(state.exchanges, plan, dispatch)
    if (sent !== undefined && sent.kind !== 'failed' && isHttp2xx(sent.exchange.status)) {
      onCounter('coding_prove.control_first.baseline_read')
      return { kind: 'held', owner, baseline: sent.exchange }
    }
  }
  return missing
}

/** The round's DB write bracket sits between its `s0PreControl` and `s1PreProbe` reads (this hop's own pre-window). */
export const dbBracketWindowOpen = ({
  dbRowSnapshots: { scope, snapshots },
}: RoundState): boolean => scope !== null && !snapshots.some(s => s.phase === 's1PreProbe')
