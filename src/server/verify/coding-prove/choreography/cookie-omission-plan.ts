/**
 * What a cookie omission replay sends (`layer: verify`; pure apart from reading the round, never a verdict input).
 *
 * Two personas may hold one cookie value that is no credential (`lang=en`), or one that is (a tenant selector, half of a
 * split session). Nothing recorded so far tells them apart, and a cookie's name is never read. So the host asks the target:
 * it sends the round's masked bracket again without the shared values. Where the leak and its masks still stand, both
 * principals were told apart without that value, and the kernel judges the new bracket on its own sealed custody. Where an
 * answer changes, the target needed the value and the first reject stands.
 *
 * Nothing is sent when a shared value rides anything but a cookie, when a hop of the bracket is no bodiless safe read, or
 * when leaving the values out would leave a hop without a credential bound to its persona.
 */
import type { HostWireAuthCustody, WireBindingHmac } from '../../../core/ports/kernel-host-ports.ts'
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { roundMintedCanaries } from '../prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { oracleModeContractsOf, soleRoleArms } from '../prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import { isReplayableReadProbe } from '../support/prove-armer-helpers.ts'

/** Why no cookie omission replay was sent, or was undone (closed). */
export type CookieOmissionRefusal =
  /** The round has no one baseline and one probe of two personas, or no mask on one side of the probe. */
  | 'mask_bracket_unbound'
  | 'bracket_not_safe_reads'
  /** A hop of the bracket carries no credential the host bound to its persona. */
  | 'bracket_custody_unbound'
  | 'no_shared_cookie_value'
  | 'shared_value_not_cookie_only'
  | 'no_credential_left'
  /** Without the shared values the target answered otherwise. */
  | 'shared_cookie_needed'

/** What the plan reads of a round. */
export interface CookieOmissionFacts {
  readonly exchanges: readonly RecordedProveExchange[]
  /** The one exchange in each role the kernel judges (`null`: none, or several). */
  readonly baseline: RecordedProveExchange | null
  readonly probe: RecordedProveExchange | null
  /** The exchanges that planted an owner canary, and its value. */
  readonly canaries: readonly { readonly exchangeId: string; readonly value: string }[]
  readonly custodyOf: (ex: RecordedProveExchange) => HostWireAuthCustody | null
}

export function cookieOmissionFactsOf(
  core: ProveHostCore,
  state: RoundState,
  { oracle, mode }: Pick<ProofScriptInput, 'oracle' | 'mode'>,
): CookieOmissionFacts {
  const contracts = oracleModeContractsOf(oracle, mode)
  const read = soleRoleArms(state.exchanges, contracts, ['baseline', 'probe'])
  const arms = read.kind === 'sole' ? read.arms : null
  const log = evidenceFactLog(core.evidence)
  return {
    exchanges: state.exchanges,
    baseline: arms?.baseline ?? null,
    probe: arms?.probe ?? null,
    canaries: roundMintedCanaries(state).map(({ mintExchangeId: exchangeId, value }) => ({
      ...{ exchangeId, value },
    })),
    custodyOf: ex => log?.getExchange(ex.exchangeId)?.wireAuthCustody ?? null,
  }
}

export type CookieOmissionPlan =
  | {
      readonly kind: 'replay'
      /** The owner's baseline, the mask before the probe, the probe and the mask after it, in the order they are sent. */
      readonly bracket: readonly RecordedProveExchange[]
      /** Run HMACs of the cookie values every one of them leaves out. */
      readonly values: readonly WireBindingHmac[]
    }
  | { readonly kind: 'refused'; readonly reason: CookieOmissionRefusal }

const refused = (reason: CookieOmissionRefusal): CookieOmissionPlan => ({ kind: 'refused', reason })

/** The prober's latest replay of the baseline's target before the probe, and its first one after it. */
function maskBracketOf({
  exchanges,
  baseline,
  probe,
}: CookieOmissionFacts): readonly RecordedProveExchange[] | null {
  if (!baseline || !probe || baseline.actorPersona === probe.actorPersona) return null
  const masks = exchanges
    .filter(
      e =>
        e !== probe &&
        e.actorPersona === probe.actorPersona &&
        e.method === baseline.method &&
        e.origin === baseline.origin &&
        e.pathAndQuery === baseline.pathAndQuery,
    )
    .toSorted((a, b) => a.seq - b.seq)
  const before = masks.findLast(m => m.seq < probe.seq)
  const after = masks.find(m => m.seq > probe.seq)
  return before && after ? [baseline, before, probe, after] : null
}

/** Whether a credential the host bound to the hop's persona is left once `values` are gone. */
function keepsPersonaCredential(
  { hostPersonaBinding: bound, wireCredentialAtoms }: HostWireAuthCustody,
  values: ReadonlySet<WireBindingHmac>,
): boolean {
  if (bound.kind === 'unbound') return false
  const own = new Set(bound.atomHmacs)
  return wireCredentialAtoms.some(a => own.has(a.valueHmac) && !values.has(a.valueHmac))
}

/** The replay of the round's bracket, or why none may be sent. */
export function cookieOmissionPlanOf(facts: CookieOmissionFacts): CookieOmissionPlan {
  const bracket = maskBracketOf(facts)
  const [baseline, , probe] = bracket ?? []
  if (!bracket || !baseline || !probe) return refused('mask_bracket_unbound')
  if (!bracket.every(isReplayableReadProbe)) return refused('bracket_not_safe_reads')
  const custodies = bracket.flatMap(e => facts.custodyOf(e) ?? [])
  if (
    custodies.length < bracket.length ||
    custodies.some(c => c.hostPersonaBinding.kind === 'unbound')
  )
    return refused('bracket_custody_unbound')
  // The kernel compares each of the prober's hops with the owner's read and with the write that planted the canary.
  const planted = new Set(facts.canaries.map(c => c.exchangeId))
  const prober = facts.exchanges.filter(e => e.actorPersona === probe.actorPersona)
  const owner = facts.exchanges.filter(
    e => e === baseline || (planted.has(e.exchangeId) && e.actorPersona !== probe.actorPersona),
  )
  const atomsOf = (hops: readonly RecordedProveExchange[]) =>
    hops.flatMap(e => facts.custodyOf(e)?.wireCredentialAtoms ?? [])
  const [low, high] = [atomsOf(prober), atomsOf(owner)]
  const held = new Set(high.map(a => a.valueHmac))
  const values = new Set(low.map(a => a.valueHmac).filter(h => held.has(h)))
  if (values.size === 0) return refused('no_shared_cookie_value')
  if ([...low, ...high].some(a => values.has(a.valueHmac) && a.carrier !== 'cookie'))
    return refused('shared_value_not_cookie_only')
  if (!custodies.every(c => keepsPersonaCredential(c, values))) return refused('no_credential_left')
  return { kind: 'replay', bracket, values: [...values] }
}

/** Whether `again` answers as `first` did: the same status, and every owner canary `first` showed. */
export const isReproducedWithoutCookies = (
  { canaries }: Pick<CookieOmissionFacts, 'canaries'>,
  first: RecordedProveExchange,
  again: RecordedProveExchange,
): boolean =>
  again.status === first.status &&
  canaries.every(c => !first.responseBody.includes(c.value) || again.responseBody.includes(c.value))
