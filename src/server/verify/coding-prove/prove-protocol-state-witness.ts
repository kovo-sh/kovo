/**
 * PROVE-DX W1 (`layer: verify`): the `protocol_custody_gap` witness of a `protocol_state` round the host refused
 * before (or beside) the untouched kernel, over all 10 closed sub-gaps. Host facts only — the round's slot-bound arms
 * against the sub-oracle's registry contract (required roles, chronology groups, the canary-carrier arm), the named
 * param a shaper refused, the arm whose credential the host could not attest — never a second verdict:
 *   - `sub_oracle_unresolved`: the round named no sub-oracle (the oracle / mode it did name);
 *   - `role_arm_missing` / `mint_missing` / `arm_order`: the contract's arm choreography (`armSubGapsOf`);
 *   - `param_missing` / `param_malformed`: the settlement param a shaper refused;
 *   - `token_custody` / `credential_unbound`: the forged / control arm's credential custody;
 *   - `arm_target_mismatch`: an arm that must replay the probe's operation (method + path template) but does not.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { redact } from '../../redact.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { firstRoleArm } from './prove-oracle-routing.ts'
import { roleSlotArmOf } from './prove-rejection-browser-checklist.ts'
import { PROTOCOL_STATE_CONTRACTS as CONTRACTS } from './prove-protocol-state-contracts.ts'
import type {
  ProtocolSubOracle as SubOracle,
  ResolvedProtocolCustodySubGap,
  RoundRejectFacts,
} from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { roundTwinsOf } from './prove-sealed-round-facts.ts'
import type { RoundState } from './prove-round-state.ts'

type ProtocolCustodyGapFacts = Extract<RoundRejectFacts, { kind: 'protocol_custody_gap' }>

/** A settlement param sub-gap (`ProtocolParamError` detail). */
export type ProtocolParamSubGap = Extract<
  ResolvedProtocolCustodySubGap,
  { gap: 'param_missing' | 'param_malformed' }
>

/**
 * Arm whose request must carry a host-minted `mutationCanary` handle (the kernel reads the canary from it);
 * `adoptable`: an `adoptRecordedValue` anchored on the arm's own 2xx exchange names its fresh state instead.
 */
const CANARY_CARRIER: Readonly<
  Partial<Record<SubOracle, { readonly role: string; readonly adoptable: boolean }>>
> = {
  csrf_bypass: { role: 'probe', adoptable: false },
  serial_twin_race: { role: 'freshState', adoptable: true },
}

/** The first arm of a late chronology group recorded before an arm of an earlier group (`null`: in order / absent). */
function armOrderGap(
  contract: OracleModeSpec,
  exchanges: readonly RecordedProveExchange[],
): ResolvedProtocolCustodySubGap | null {
  const groups = contract.chronologyGroups.map(g =>
    g.flatMap(role => {
      const arm = firstRoleArm(exchanges, [contract], role)
      return arm ? [{ role, seq: arm.seq }] : []
    }),
  )
  for (const [i, early] of groups.entries())
    for (const late of groups.slice(i + 1).flat())
      for (const e of early)
        if (late.seq < e.seq) return { gap: 'arm_order', early: e.role, late: late.role }
  return null
}

/**
 * The contract's arm choreography gaps, in render order: each absent required role, then a canary-carrier arm whose
 * recorded request used no host-minted `mutationCanary` handle (nor, where adoptable, an anchored adoption), then (all
 * arms present) the first chronology inversion. Empty when the arms satisfy the contract.
 */
export function armSubGapsOf(
  oracle: SubOracle,
  contract: OracleModeSpec,
  state: RoundState,
): ResolvedProtocolCustodySubGap[] {
  const gaps: ResolvedProtocolCustodySubGap[] = contract.requiredRoles
    .filter(r => firstRoleArm(state.exchanges, [contract], r) === undefined)
    .map(role => ({ gap: 'role_arm_missing', role }))
  const carrier = CANARY_CARRIER[oracle]
  const canaries = new Set(
    state.canaries.filter(m => m.kind === 'mutationCanary').map(m => m.handle),
  )
  // A host-run twin's fresh state was attested as its custody ran (a mint, or the one value its setup served).
  const attested = new Set(roundTwinsOf(state.proveCalls ?? [])?.runs.map(r => r.fresh) ?? [])
  const unbound = (e: RecordedProveExchange): boolean =>
    !attested.has(e.exchangeId) &&
    !e.usedHandles.some(h => canaries.has(h)) &&
    !(carrier?.adoptable && state.bindings.adopted.some(a => a.exchangeId === e.exchangeId))
  if (carrier && state.exchanges.some(e => e.roleTag === carrier.role && unbound(e)))
    gaps.push({ gap: 'mint_missing', kinds: ['mutationCanary'] })
  const order = gaps.length === 0 ? armOrderGap(contract, state.exchanges) : null
  return order ? [order] : gaps
}

/**
 * The rendered `Fix first` lines of the arm sub-gaps (the hint's choreography lead; chronology stays typed only): each
 * missing slot as the tag-free SDK v2 statement that fills it (`roleSlotArmOf`), never a request `role` tag.
 */
export function armGapLines(
  oracle: SubOracle,
  gaps: readonly ResolvedProtocolCustodySubGap[],
): string[] {
  const arms = gaps.flatMap(g => (g.gap === 'role_arm_missing' ? [roleSlotArmOf(g.role)] : []))
  const lines = arms.length > 0 ? [`missing ${arms.join('; ')}`] : []
  const carrier = CANARY_CARRIER[oracle]
  if (carrier && gaps.some(g => g.gap === 'mint_missing'))
    lines.push(
      `each \`${carrier.role}\` slot request body must carry its own kovo.mint('mutationCanary') handle ` +
        "(const c = kovo.mint('mutationCanary'); json: { FIELD: c })",
    )
  return lines
}

const operationOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${normalizePathTemplate(e.path)}`

/**
 * `role`'s arm against the probe's operation (method + path template): the mismatch when both are recorded and
 * differ, `null` otherwise (the witness never names a target the round did not record).
 */
export function armTargetMismatchOf(
  contract: OracleModeSpec,
  exchanges: readonly RecordedProveExchange[],
  role: string,
): ResolvedProtocolCustodySubGap | null {
  const arm = firstRoleArm(exchanges, [contract], role)
  const probe = firstRoleArm(exchanges, [contract], 'probe')
  if (!arm || !probe || operationOf(arm) === operationOf(probe)) return null
  return {
    gap: 'arm_target_mismatch',
    role,
    expected: operationOf(probe),
    observed: operationOf(arm),
  }
}

/** The witness of a resolved sub-oracle's sub-gap (`null` sub-gap: the round left no typed custody gap). */
export const protocolCustodyFactsOf = (
  subOracle: SubOracle,
  subGap: ResolvedProtocolCustodySubGap | null,
): ProtocolCustodyGapFacts | null =>
  subGap === null ? null : { kind: 'protocol_custody_gap', subOracle, subGap }

/** The witness of a round that named no resolvable sub-oracle (`named`: its mode, else its oracle). */
export const subOracleUnresolvedFacts = (named: string): ProtocolCustodyGapFacts => ({
  kind: 'protocol_custody_gap',
  subOracle: null,
  subGap: { gap: 'sub_oracle_unresolved', named },
})

/**
 * `Cited arms: <slot> METHOD /path; ...` over slot-bound host-recorded exchanges (distinct lines, so a burst renders
 * once). Method + credential-redacted path only: never query, headers, or bodies. Empty when no exchange fills a slot.
 */
export function citedArmsOf(exchanges: readonly (RecordedProveExchange | undefined)[]): string {
  const lines = new Set<string>()
  for (const e of exchanges) {
    if (e?.roleTag) lines.add(`${e.roleTag} ${e.method.toUpperCase()} ${redact(e.path)}`)
  }
  return lines.size > 0 ? `Cited arms: ${[...lines].join('; ')}. ` : ''
}

/**
 * Sibling `protocol_state` sub-oracles and their required slots (registry contracts), leading with every sibling whose
 * required slots the round's bound arms (synonyms included) already fill, so a mis-named class pivots instead of looping.
 */
function siblingOraclesOf(oracle: SubOracle, state: RoundState): string {
  const siblings = [...CONTRACTS].filter(([name]) => name !== oracle)
  const fits = siblings.filter(([, c]) =>
    c.requiredRoles.every(r => firstRoleArm(state.exchanges, [c], r) !== undefined),
  )
  const lead = fits.map(
    ([name]) => `The round's slots satisfy ${name}; name oracle '${name}' if that is the class. `,
  )
  const needs = siblings.map(([name, c]) => `${name} needs ${c.requiredRoles.join(', ')}`)
  return `${lead.join('')}Sibling protocol_state oracles: ${needs.join('; ')}. `
}

/** Mismatch facts for a `missing_protocol_state_custody` / `*target_mismatch` rejection (host facts only). */
export const custodyGapFacts = (oracle: SubOracle, state: RoundState): string =>
  `${citedArmsOf(state.exchanges)}${siblingOraclesOf(oracle, state)}`
