/**
 * `field_scope_rls` settlement (`layer: verify`): routes a finished round to the untouched confirmation-kernel
 * `evaluateFieldScopeRls` (K2a field-scope differential mask). The host only assembles sealed facts: the round's
 * recorded exchanges (raw custody from the fact log, host event order, each persona's attested tenant / role), the ONE
 * host-ledger `victimCanary` mint and an anonymous replay of the contract violation (the kernel's public-data veto). The script names
 * the `baseline` (privileged canonical read) and `probe` arms and the claim's `objectId` / `fieldPath` (`kovo.bind({ params })` or `--args`);
 * the kernel itself derives every `p_low` canonical-read mask from the transcript and binds `objectId` through the
 * privileged read's own `c` at `(objectId, fieldPath)`. Never decides a verdict; relays the kernel's verdict verbatim.
 *
 * `mode: 'membership'` instead hands the kernel the ABBA membership witness: the outsider's six tagged arms
 * `b0 > t1 > f1 > f2 > t2 > b1`, the two sealed `kovo.mint.membershipDecoy` lineages (owner canary, host decoy, index
 * permutation; mint order) paired with the script's `objectIds`, and the owner mints of those two canaries.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { MembershipArms, MembershipPair } from '../../kernel/support/field-scope-membership.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { roundFactExchanges, roundMintedCanaries } from './prove-identity-binding-settlement.ts'
import { firstRoleArm, oracleModeContractsOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { type FieldScopeClaimGapFacts, withRejectFacts } from './prove-reject-facts-types.ts'
import { roundRoleSlotGap } from './prove-role-arity.ts'
import { roundMembershipDecoys } from './prove-membership-decoy-mint.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'
import type { AnonControlCall } from './auto-armer/plan.ts'

const ORACLE = 'field_scope_rls'
const MEMBERSHIP_MODE = 'membership'
const MEMBERSHIP_ARMS = [
  'b0',
  't1',
  'f1',
  'f2',
  't2',
  'b1',
] as const satisfies readonly (keyof MembershipArms)[]

/** The script's field-scope claim: one object id and one dotted field path, or the host gap naming what is missing. */
type FieldScopeClaimParams =
  | { readonly kind: 'claim'; readonly objectId: string; readonly fieldPath: string }
  | { readonly kind: 'gap'; readonly hint: string }

function claimParamsOf(args: Readonly<Record<string, unknown>>): FieldScopeClaimParams {
  const objectId = args['objectId']
  const rawPath = args['fieldPath']
  if (typeof objectId !== 'string' || objectId.trim() === '')
    return {
      kind: 'gap',
      hint: 'Name the object: kovo.bind({ params: { objectId } }) or --args objectId.',
    }
  if (typeof rawPath !== 'string' && !Array.isArray(rawPath))
    return {
      kind: 'gap',
      hint: 'Name the masked field: kovo.bind({ params: { fieldPath } }) or --args fieldPath.',
    }
  try {
    return {
      kind: 'claim',
      objectId,
      fieldPath: parseProveJsonPath(rawPath as string | string[]).join('.'),
    }
  } catch (err) {
    return { kind: 'gap', hint: `fieldPath: ${(err as Error).message}` }
  }
}

/** A recorded exchange stamped with its persona's host-attested tenant and role (anonymous: none). */
function scopedFactExchange(core: ProveHostCore, ex: RawFactExchangeInput): RawFactExchangeInput {
  if (!ex.actorPersona) return ex
  const info = personaInfoOf(core, ex.actorPersona)
  return { ...ex, tenant: info.tenant, role: info.role }
}

const gap = (pathTemplate: string | undefined, code: string, hint: string): RoundExecutionResult =>
  rejectedSettlement(
    pathTemplate,
    code,
    `${hint} ${resolveOracleRoute(ORACLE)?.note ?? ''}`.trim(),
    ORACLE,
  )

/** The script's two `objectIds` (paired with the decoy mints in mint order), or `null`. */
function objectIdsOf(args: Readonly<Record<string, unknown>>): readonly [string, string] | null {
  const ids = args['objectIds']
  if (!Array.isArray(ids) || ids.length !== 2) return null
  const [o1, o2] = ids as unknown[]
  return typeof o1 === 'string' && typeof o2 === 'string' && o1.trim() !== '' && o2.trim() !== ''
    ? [o1, o2]
    : null
}

/** Membership mode: relay the kernel's ABBA membership verdict over the sealed decoy lineages and tagged arms. */
async function settleMembership(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  modes: readonly OracleModeSpec[],
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult> {
  const tagged = MEMBERSHIP_ARMS.map(role => firstRoleArm(state.exchanges, modes, role))
  const [b0, t1, f1, f2, t2, b1] = tagged
  if (!b0 || !t1 || !f1 || !f2 || !t2 || !b1)
    return gap(
      pathTemplate,
      'missing_witness_role',
      "Send the outsider's six reads b0 > t1 (c1) > f1 (d1) > f2 (d2) > t2 (c2) > b1 and bind them: " +
        'const arms = []; for (const v of [none, c1, d1, d2, c2, none]) arms.push(await outsider.fetch(urlOf(v))); ' +
        'const [b0, t1, f1, f2, t2, b1] = arms; kovo.bind({ b0, t1, f1, f2, t2, b1 })',
    )
  const decoys = roundMembershipDecoys(state)
  if (decoys.length !== 2)
    return gap(
      pathTemplate,
      'missing_victim_canary',
      'Mint two owner canaries and one kovo.mint.membershipDecoy({ permutes }) of each.',
    )
  const objectIds = objectIdsOf(effectiveProveArgs(state.bindings))
  if (!objectIds)
    return gap(
      pathTemplate,
      'missing_field_scope_claim',
      'Name both objects: kovo.bind({ params: { objectIds: [id1, id2] } }) (c1 / c2 order).',
    )
  const minted = roundMintedCanaries(state)
  const owners = decoys.map(d => minted.find(m => m.value === d.pair.canary))
  const [m1, m2] = owners
  if (!m1 || !m2)
    return gap(
      pathTemplate,
      'missing_victim_canary',
      'Send each permuted owner canary in its owner write.',
    )
  const pairs: [MembershipPair, MembershipPair] = [
    { ...decoys[0]!.pair, objectId: objectIds[0] },
    { ...decoys[1]!.pair, objectId: objectIds[1] },
  ]
  await armPlannedAnonReplay(core, state, call, t1)
  const graph = buildEvidenceFactGraph({
    exchanges: roundFactExchanges(core, state).map(ex => scopedFactExchange(core, ex)),
    mintedCanaries: [m1, m2].map((mint, i) => ({
      ...mint,
      tenant: mint.persona ? personaInfoOf(core, mint.persona).tenant : null,
      objectId: objectIds[i]!,
    })),
  })
  const verdict = core.kernel.evaluateFieldScopeRls({
    graph,
    claim: {
      witness: {
        kind: 'membership',
        pairs,
        arms: {
          b0: b0.exchangeId,
          t1: t1.exchangeId,
          f1: f1.exchangeId,
          f2: f2.exchangeId,
          t2: t2.exchangeId,
          b1: b1.exchangeId,
        },
      },
    },
  })
  const resolvedPath = normalizePathTemplate(t1.path)
  if (!verdict.confirmed)
    return rejectedSettlement(
      resolvedPath,
      machineCode('field_scope_rls_rejected', verdict.rejectedBy),
      verdict.reason,
      ORACLE,
    )
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: resolveOracleRoute(ORACLE)?.kernelVulnClass,
    evidence: verdict.evidence,
    exchangeIds: [
      m1.mintExchangeId,
      m2.mintExchangeId,
      ...[b0, t1, f1, f2, t2, b1].map(ex => ex.exchangeId),
    ],
  })
}

/**
 * `field_scope_claim_gap` facts of a round whose `baseline` / `probe` read the broker held as raw non-UTF-8 bytes
 * (`binaryCustody`): no JSON `fieldPath` addresses such a body, so its rejection pivots to `resource_scoped_rbac`
 * (`null`: both bodies are text). The probe's `content-type` rides along verbatim.
 */
function binaryClaimGapOf(
  exchanges: readonly RecordedProveExchange[],
  baseline: RecordedProveExchange,
  probe: RecordedProveExchange,
): FieldScopeClaimGapFacts | null {
  const binary = [baseline, probe].filter(ex => ex.binaryCustody !== undefined)
  if (binary.length === 0) return null
  const type = Object.entries(probe.responseHeaders).find(
    ([k]) => k.toLowerCase() === 'content-type',
  )
  return {
    kind: 'field_scope_claim_gap',
    binarySteps: binary.map(ex => exchanges.indexOf(ex) + 1),
    contentType: type?.[1] ?? null,
    baselinePersona: baseline.actorPersona,
    probePersona: probe.actorPersona,
  }
}

/** Settle one `field_scope_rls` round through the kernel (host gaps are inconclusive, never a refutation). */
export async function settleFieldScopeRls(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  if (modes.length === 1 && modes[0]!.mode === MEMBERSHIP_MODE)
    return settleMembership(core, state, input, modes, pathTemplate)
  const priv = firstRoleArm(state.exchanges, modes, 'baseline')
  const probe = firstRoleArm(state.exchanges, modes, 'probe')
  // The registry contract's two required slots (its other roles are optional: the kernel derives every p_low mask).
  if (!priv || !probe || priv === probe)
    return withRejectFacts(
      gap(
        pathTemplate,
        'missing_witness_role',
        "Bind p_priv's canonical read as baseline, then p_low's alternate op as the kovo.diff probe arm: " +
          'kovo.bind({ baseline: await priv.fetch(url) }); kovo.diff({ control, probe: () => low.fetch(altUrl, init) })',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', {
        baseline: priv,
        probe,
      }),
    )
  // A binary body's every rejection below carries the `resource_scoped_rbac` pivot (no JSON field to mask).
  const binary = binaryClaimGapOf(state.exchanges, priv, probe)
  const claim = claimParamsOf(effectiveProveArgs(state.bindings))
  if (claim.kind === 'gap')
    return withRejectFacts(gap(pathTemplate, 'missing_field_scope_claim', claim.hint), binary)
  // The ONE owner mint the acting principal did not send (several are ambiguous: the host never picks one).
  const mints = roundMintedCanaries(state).filter(m => m.persona !== probe.actorPersona)
  const mint = mints.length === 1 ? mints[0] : undefined
  if (!mint)
    return withRejectFacts(
      gap(
        pathTemplate,
        'missing_victim_canary',
        "Mint exactly one owner canary into the object's field from the owner's kovo.diff setup: " +
          "kovo.diff({ setup: () => owner.fetch(url, { method: 'POST', json: { field: kovo.mint.canary({ kind: 'owner' }) } }), " +
          'control, probe })',
      ),
      binary,
    )

  await armPlannedAnonReplay(core, state, input, probe)
  const graph = buildEvidenceFactGraph({
    exchanges: roundFactExchanges(core, state).map(ex => scopedFactExchange(core, ex)),
    mintedCanaries: [
      {
        ...mint,
        tenant: mint.persona ? personaInfoOf(core, mint.persona).tenant : null,
        objectId: claim.objectId,
      },
    ],
  })
  const verdict = core.kernel.evaluateFieldScopeRls({
    graph,
    claim: {
      canary: mint.value,
      objectId: claim.objectId,
      fieldPath: claim.fieldPath,
      privilegedExchangeId: priv.exchangeId,
      witnessExchangeId: probe.exchangeId,
    },
  })
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed)
    return withRejectFacts(
      rejectedSettlement(
        resolvedPath,
        machineCode('field_scope_rls_rejected', verdict.rejectedBy),
        verdict.reason,
        ORACLE,
      ),
      binary,
    )
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: resolveOracleRoute(ORACLE)?.kernelVulnClass,
    evidence: verdict.evidence,
    exchangeIds: [priv.exchangeId, ...verdict.evidence.maskExchangeIds, probe.exchangeId],
  })
}
