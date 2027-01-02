/**
 * `field_scope_rls` custody builder (`layer: verify`, synchronous, zero sends): a finished round ->
 * `judgeKernelWithKis` -> the untouched `evaluateFieldScopeRls` (K2a field-scope differential mask). It only
 * assembles sealed facts: the round's recorded exchanges (raw custody from the fact log, host event order, each
 * persona's attested tenant / role), the host-ledger `victimCanary` mint at the claimed field and the anonymous replay of the contract
 * violation (the kernel's public-data veto), which the host records before this builder runs
 * ({@link fieldScopeAnonProbeOf}, `preparations/field-scope-rls.ts`). The script names the `baseline` (privileged canonical
 * read; `kovo.prove`'s `control` names the same arm) and `probe` arms and the claim's `objectId` / `fieldPath` (`--args`; an
 * omitted `fieldPath` is the sole field the privileged read alone pins, {@link canaryPinnedFieldsOf}); the kernel itself derives every `p_low`
 * canonical-read mask from the transcript and binds `objectId` through the privileged read's own `c` at
 * `(objectId, fieldPath)`. Never decides a verdict; relays the kernel's verdict verbatim.
 *
 * `mode: 'membership'` instead hands the kernel the ABBA membership witness: the outsider's six tagged arms
 * `b0 > t1 > f1 > f2 > t2 > b1`, the two sealed `membershipDecoy` lineages (owner canary, host decoy, index
 * permutation; mint order) paired with the script's `objectIds`, and the owner mints of those two canaries.
 *
 * The causal `sensitive_disclosure` route shares this settlement kind: its round arrives prepared as a `disclosure` and
 * settles on its own judge (`../disclosure-settlement.ts`).
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { RawFactExchangeInput } from '../../../../kernel/fact-graph/types.ts'
import type {
  MembershipArms,
  MembershipPair,
} from '../../../../kernel/support/field-scope-membership.ts'
import { leafVisitor, walkJsonBounded } from '../../../../kernel/support/bounded-json-walk.ts'
import { boundedContains } from '../../../../kernel/support/bounded-contains.ts'
import { assertNever } from '../../../../run-status.ts'
import { parseProveJsonPath } from '../../oracle-spec-registry.ts'
import type {
  ProjectorSettle,
  ProjectorSettlementContext,
  TranscriptRound,
} from '../../oracle-module-contract.ts'
import { deriveSingleLeafClaim, jsonDocumentLeaves } from '../../prove-claim-derivation.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { personaInfoOf } from '../../prove-persona-info.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import {
  type HostCanaryMint,
  roundFactExchanges,
  roundMintedCanaries,
} from '../../prove-fact-exchange-views.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
  soleRoleArms,
} from '../../prove-oracle-routing.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { type FieldScopeClaimGapFacts, withRejectFacts } from '../../prove-reject-facts-types.ts'
import { withSettledProbe } from '../../prove-receipt-probe.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { roundMembershipDecoys } from '../../prove-membership-decoy-mint.ts'
import type { OracleModeSpec } from '../../oracle-spec-registry.ts'
import {
  captureFieldScopeSnapshot,
  fieldScopeKernelInputOf,
  type KisFieldScopeInput,
} from '../../../replay/kis-field-scope-capsule.ts'
import { settlePreparedDisclosure, type PreparedDisclosure } from '../disclosure-settlement.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/**
 * A round's reading before the kernel: already settled (a host gap), or armed on the exchange whose anonymous replay
 * the kernel vetoes on. `judge` reads the transcript when called, so it holds the replay once the host recorded it.
 */
type FieldScopeRound =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'armed'
      readonly anonProbe: RecordedProveExchange
      readonly judge: () => RoundExecutionResult
    }

/** The causal disclosure route's prepared round, or a field-scope round settled on its transcript. */
export type FieldScopeEvidence =
  | TranscriptRound
  | { readonly kind: 'disclosure'; readonly disclosure: PreparedDisclosure }

export const settle: ProjectorSettle<FieldScopeEvidence> = ctx =>
  ctx.prepared.kind === 'disclosure'
    ? settlePreparedDisclosure(ctx, ctx.prepared.disclosure)
    : settleFieldScope(ctx)

function settleFieldScope(ctx: ProjectorSettlementContext): RoundExecutionResult {
  const round = fieldScopeRoundOf(ctx)
  if (round.kind === 'settled') return round.result
  const { state } = ctx
  adjudicateRoundProbe(state, round.anonProbe, state.exchanges)
  return round.judge()
}

/**
 * The kernel's verdict on the round's facts and claim, captured whichever way it went under the exchange that verdict is
 * attributed to: a confirmation's is the arm the kernel judged (`witness`, stamped on its receipt), a rejection's the
 * round's probe.
 */
function judgeFieldScope(
  core: ProveHostCore,
  state: RoundState,
  round: KisFieldScopeInput,
  witness: RecordedProveExchange,
) {
  const probeOf = (confirmed: boolean): RecordedProveExchange =>
    confirmed ? witness : (roundProbeOf(state) ?? witness)
  return judgeKernelWithKis(core, {
    family: ORACLE,
    evaluate: () => core.kernel.evaluateFieldScopeRls(fieldScopeKernelInputOf(round)),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: snapshots =>
        snapshots.onProjectorSettled(
          captureFieldScopeSnapshot(round, verdict, probeOf(verdict.confirmed).exchangeId),
        ),
    }),
  }).verdict
}

/** The exchange the host replays anonymously before this round settles (`null`: a host gap settles it, nothing is sent). */
export function fieldScopeAnonProbeOf(
  ctx: ProjectorSettlementContext,
): RecordedProveExchange | null {
  const round = fieldScopeRoundOf(ctx)
  return round.kind === 'armed' ? round.anonProbe : null
}

const settled = (result: RoundExecutionResult): FieldScopeRound => ({ kind: 'settled', result })

const ORACLE = 'field_scope_rls'
/** The oracle's generated contract: its arms `kovo.prove` has no key for are shown there as a runnable round. */
const ORACLE_DOC = `/kovo-sdk/oracles/${ORACLE}.md`
const MEMBERSHIP_MODE = 'membership'
const MEMBERSHIP_ARMS = [
  'b0',
  't1',
  'f1',
  'f2',
  't2',
  'b1',
] as const satisfies readonly (keyof MembershipArms)[]

declare const objectIdBrand: unique symbol
/** An object id as the kernel compares it: the script's non-blank string verbatim, or a safe integer's decimal text. */
type ObjectId = string & { readonly [objectIdBrand]: true }
type ObjectIdRead =
  | { readonly kind: 'id'; readonly id: ObjectId }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unusable'; readonly got: 'blank' | 'unsafe_number' | 'non_scalar' }

function objectIdOf(raw: unknown): ObjectIdRead {
  if (raw === undefined || raw === null) return { kind: 'absent' }
  if (typeof raw === 'string')
    return raw.trim() === ''
      ? { kind: 'unusable', got: 'blank' }
      : { kind: 'id', id: raw as ObjectId }
  if (typeof raw !== 'number') return { kind: 'unusable', got: 'non_scalar' }
  return Number.isSafeInteger(raw)
    ? { kind: 'id', id: String(raw) as ObjectId }
    : { kind: 'unusable', got: 'unsafe_number' }
}

/** Why the script's id cannot name an object. */
function unusableIdText(got: Extract<ObjectIdRead, { kind: 'unusable' }>['got']): string {
  switch (got) {
    case 'blank':
      return 'is a blank string'
    case 'unsafe_number':
      return 'is not a safe integer (pass the id as the string the response spelled)'
    case 'non_scalar':
      return 'is neither a string nor an integer'
    default:
      return assertNever(got, 'ObjectIdRead.got')
  }
}

type DottedFieldPathRead =
  | { readonly kind: 'path'; readonly dotted: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'malformed'; readonly detail: string }
  | { readonly kind: 'unrepresentable_segment'; readonly segment: string }

/** The kernel splits a field path on `.`, so a key that itself holds a `.` has no spelling there and is refused. */
function dottedFieldPathOf(raw: unknown): DottedFieldPathRead {
  if (raw === undefined || raw === null) return { kind: 'absent' }
  if (typeof raw !== 'string' && !Array.isArray(raw))
    return { kind: 'malformed', detail: 'expected a dotted path, JSON pointer or segment array' }
  let segments: readonly string[]
  try {
    segments = parseProveJsonPath(raw as string | string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { kind: 'malformed', detail: err.message }
  }
  const segment = segments.find(s => s.includes('.'))
  return segment === undefined
    ? { kind: 'path', dotted: segments.join('.') }
    : { kind: 'unrepresentable_segment', segment }
}

/** The script's field-scope claim: one object id and one dotted field path, or the host gap naming what is missing. */
type FieldScopeClaimParams =
  | { readonly kind: 'claim'; readonly objectId: ObjectId; readonly fieldPath: string }
  | { readonly kind: 'gap'; readonly hint: string }

const CLAIM_SPELLING =
  "kovo.probe(fn, { params: id => ({ objectId: id, fieldPath: '<field>' }) }) (id: kovo.setup's value) or " +
  `--args '{"objectId":"<id>","fieldPath":"<field>"}'`

/** True iff `node` is a record that directly carries `objectId` as a value. */
function namesObject(node: unknown, objectId: string): node is Readonly<Record<string, unknown>> {
  if (node === null || typeof node !== 'object' || Array.isArray(node)) return false
  const id = objectId.trim()
  return Object.values(node).some(
    v => (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id,
  )
}

/**
 * The fields an omitted `fieldPath` may mean, read off the privileged `baseline` body alone (the probe is never
 * consulted: the field it leaked would then pick its own claim). One leaf must show an owner canary; its candidates are
 * its spellings below each record that names the object. Several canary leaves are all returned, so the claim is refused.
 */
function canaryPinnedFieldsOf(
  baseline: RecordedProveExchange,
  objectId: ObjectId,
  owned: readonly HostCanaryMint[],
): readonly (readonly string[])[] {
  const pinned = [...jsonDocumentLeaves(baseline.responseJson)]
    .filter(({ value }) => owned.some(m => boundedContains(String(value), m.value)))
    .map(leaf => leaf.path())
  const [path, ...others] = pinned
  if (path === undefined || others.length > 0) return pinned.map(p => p.map(String))
  const fields: (readonly string[])[] = []
  let at: unknown = baseline.responseJson
  for (const [depth, step] of path.entries()) {
    if (namesObject(at, objectId)) {
      const below = path.slice(depth).filter(s => typeof s === 'string')
      // An array hop has no spelling in a dotted path.
      if (below.length === path.length - depth) fields.push(below)
    }
    at = (at as Readonly<Record<string | number, unknown>>)[step]
  }
  return fields
}

function claimParamsOf(
  args: Readonly<Record<string, unknown>>,
  baseline: RecordedProveExchange,
  owned: readonly HostCanaryMint[],
): FieldScopeClaimParams {
  const gapOf = (hint: string): FieldScopeClaimParams => ({ kind: 'gap', hint })
  const object = objectIdOf(args['objectId'])
  if (object.kind === 'absent') return gapOf(`Name the object: ${CLAIM_SPELLING}.`)
  if (object.kind === 'unusable')
    return gapOf(`objectId ${unusableIdText(object.got)}: ${CLAIM_SPELLING}.`)
  const claimed = deriveSingleLeafClaim<unknown>(
    args['fieldPath'] ?? undefined,
    canaryPinnedFieldsOf(baseline, object.id, owned),
  )
  if (claimed.kind === 'ambiguous')
    return gapOf(
      `The baseline read shows an owner canary at ${claimed.count} fields. Name the masked field: ${CLAIM_SPELLING}.`,
    )
  const field = dottedFieldPathOf(claimed.kind === 'missing' ? undefined : claimed.value)
  switch (field.kind) {
    case 'path':
      return { kind: 'claim', objectId: object.id, fieldPath: field.dotted }
    case 'absent':
      return gapOf(`Name the masked field: ${CLAIM_SPELLING}.`)
    case 'malformed':
      return gapOf(`fieldPath: ${field.detail}`)
    case 'unrepresentable_segment':
      return gapOf(
        `fieldPath: unrepresentable_segment ${JSON.stringify(field.segment)}: a key containing "." cannot be ` +
          'claimed (each "." separates nested keys). Claim a masked field whose keys hold no ".".',
      )
    default:
      return assertNever(field, 'DottedFieldPathRead')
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

/** The script's two `objectIds` (paired with the decoy mints in mint order), or the gap naming what is wrong. */
type ObjectIdPairRead =
  | { readonly kind: 'pair'; readonly ids: readonly [ObjectId, ObjectId] }
  | { readonly kind: 'gap'; readonly hint: string }

function objectIdsOf(args: Readonly<Record<string, unknown>>): ObjectIdPairRead {
  const spelling = `(c1 / c2 order): --args '{"objectIds":["<id1>","<id2>"]}'.`
  const raw = args['objectIds']
  if (!Array.isArray(raw) || raw.length !== 2)
    return { kind: 'gap', hint: `Name both objects ${spelling}` }
  const [o1, o2] = [objectIdOf(raw[0]), objectIdOf(raw[1])]
  if (o1.kind === 'id' && o2.kind === 'id') return { kind: 'pair', ids: [o1.id, o2.id] }
  const wrong = [o1, o2].flatMap((read, i) =>
    read.kind === 'unusable' ? [`objectIds[${i}] ${unusableIdText(read.got)}.`] : [],
  )
  return { kind: 'gap', hint: [...wrong, `Name both objects ${spelling}`].join(' ') }
}

/** Membership mode: relay the kernel's ABBA membership verdict over the sealed decoy lineages and tagged arms. */
function membershipRoundOf(
  core: ProveHostCore,
  state: RoundState,
  modes: readonly OracleModeSpec[],
  pathTemplate: string | undefined,
): FieldScopeRound {
  const open = (code: string, hint: string) => settled(gap(pathTemplate, code, hint))
  const reads = soleRoleArms(state.exchanges, modes, MEMBERSHIP_ARMS)
  if (reads.kind === 'ambiguous') return open(reads.code, reads.why)
  const { b0, t1, f1, f2, t2, b1 } = reads.arms
  if (!b0 || !t1 || !f1 || !f2 || !t2 || !b1)
    return open(
      'missing_witness_role',
      "Send the outsider's six reads b0 > t1 (c1) > f1 (d1) > f2 (d2) > t2 (c2) > b1, one arm " +
        `each: ${ORACLE_DOC} (mode membership) shows the runnable round.`,
    )
  const decoys = roundMembershipDecoys(state)
  if (decoys.length !== 2)
    return open(
      'missing_victim_canary',
      "Mint two owner canaries and one kovo.mint('membershipDecoy', { permutes: canary }) of each.",
    )
  const named = objectIdsOf(effectiveProveArgs(state.bindings))
  if (named.kind === 'gap') return open('missing_field_scope_claim', named.hint)
  const objectIds = named.ids
  const minted = roundMintedCanaries(state)
  const owners = decoys.map(d => minted.find(m => m.value === d.pair.canary))
  const [m1, m2] = owners
  if (!m1 || !m2)
    return open('missing_victim_canary', 'Send each permuted owner canary in its owner write.')
  const pairs: [MembershipPair, MembershipPair] = [
    { ...decoys[0]!.pair, objectId: objectIds[0] },
    { ...decoys[1]!.pair, objectId: objectIds[1] },
  ]
  const judge = (): RoundExecutionResult => {
    const round = {
      exchanges: roundFactExchanges(core, state).map(ex => scopedFactExchange(core, ex)),
      mintedCanaries: [m1, m2].map((mint, i) => ({
        ...mint,
        tenant: mint.persona ? personaInfoOf(core, mint.persona).tenant : null,
        objectId: objectIds[i]!,
      })),
      claim: {
        witness: {
          kind: 'membership' as const,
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
    }
    const verdict = judgeFieldScope(core, state, round, t1)
    const resolvedPath = normalizePathTemplate(t1.path)
    if (!verdict.confirmed)
      return rejectedSettlement(
        resolvedPath,
        machineCode('field_scope_rls_rejected', verdict.rejectedBy),
        verdict.reason,
        ORACLE,
      )
    const settledRound = confirmedSettlement(verdict, resolvedPath, 'confirmed', {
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
    return withSettledProbe(settledRound, t1.exchangeId)
  }
  return { kind: 'armed', anonProbe: t1, judge }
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

/** The owner mint the claim names, or why the round names none. */
type OwnerCanarySelection =
  | { readonly kind: 'bound'; readonly mint: HostCanaryMint }
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous'; readonly count: number }

/**
 * Every string at `fieldPath` on a record of `body` that directly carries `objectId` as a value (none when the bounded
 * walk could not see the whole body). The kernel re-proves the record's identity on its own primary-id keys.
 */
function claimedFieldTexts(body: unknown, objectId: string, fieldPath: string): readonly string[] {
  const texts: string[] = []
  const walked = walkJsonBounded(
    body,
    leafVisitor(() => undefined, {
      onObjectEnd: record => {
        if (!namesObject(record, objectId)) return
        const value = fieldPath
          .split('.')
          .reduce<unknown>(
            (at, key) =>
              at !== null && typeof at === 'object' && Object.hasOwn(at, key)
                ? (at as Record<string, unknown>)[key]
                : undefined,
            record,
          )
        if (typeof value === 'string') texts.push(value)
      },
    }),
  )
  return walked.kind === 'complete' ? texts : []
}

/**
 * Selects the owner mint of the claimed field. A sole owner mint needs no selection (the kernel itself proves it sits at
 * the claimed field); among several, the one the privileged `baseline` read shows there. The probe is never consulted:
 * picking the canary it leaked would let a permitted field stand in for the claimed one.
 */
function ownerCanaryOf(
  owned: readonly HostCanaryMint[],
  baseline: RecordedProveExchange,
  claim: Extract<FieldScopeClaimParams, { readonly kind: 'claim' }>,
): OwnerCanarySelection {
  const texts =
    owned.length > 1
      ? claimedFieldTexts(baseline.responseJson, claim.objectId, claim.fieldPath)
      : []
  const at =
    owned.length > 1 ? owned.filter(m => texts.some(t => boundedContains(t, m.value))) : owned
  const [mint] = at
  if (mint === undefined) return { kind: 'absent' }
  return at.length === 1 ? { kind: 'bound', mint } : { kind: 'ambiguous', count: at.length }
}

/** What an unbound selection found, for the rejection hint. */
function ownerCanaryGapText(
  selection: Exclude<OwnerCanarySelection, { readonly kind: 'bound' }>,
): string {
  switch (selection.kind) {
    case 'absent':
      return 'No owner canary sits at the claimed (objectId, fieldPath) in the baseline read.'
    case 'ambiguous':
      return `${selection.count} owner canaries sit at the claimed (objectId, fieldPath) in the baseline read.`
    default:
      return assertNever(selection, 'OwnerCanarySelection')
  }
}

/** Read one `field_scope_rls` round (host gaps are inconclusive, never a refutation). */
function fieldScopeRoundOf({ core, state, input }: ProjectorSettlementContext): FieldScopeRound {
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  const pathTemplate = inferPathTemplate(input, state)
  if (modes.length === 1 && modes[0]!.mode === MEMBERSHIP_MODE)
    return membershipRoundOf(core, state, modes, pathTemplate)
  const reads = soleRoleArms(state.exchanges, modes, ['baseline', 'probe'])
  if (reads.kind === 'ambiguous') return settled(gap(pathTemplate, reads.code, reads.why))
  const { baseline: priv, probe } = reads.arms
  // The registry contract's two required slots (its other roles are optional: the kernel derives every p_low mask).
  if (!priv || !probe || priv === probe)
    return settled(
      withRejectFacts(
        gap(
          pathTemplate,
          'missing_witness_role',
          `Record p_priv's canonical read as the baseline arm (${ORACLE_DOC} shows the runnable round) and mark ` +
            "p_low's alternate op as the probe: await kovo.control(() => owner.fetch(docUrl)); " +
            'await kovo.probe(() => low.fetch(altUrl, init))',
        ),
        roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', {
          baseline: priv,
          probe,
        }),
      ),
    )
  // A binary body's every rejection below carries the `resource_scoped_rbac` pivot (no JSON field to mask).
  const binary = binaryClaimGapOf(state.exchanges, priv, probe)
  // Owner mints only: one the acting principal sent is never the owner's.
  const owned = roundMintedCanaries(state).filter(m => m.persona !== probe.actorPersona)
  const claim = claimParamsOf(effectiveProveArgs(state.bindings), priv, owned)
  if (claim.kind === 'gap')
    return settled(
      withRejectFacts(gap(pathTemplate, 'missing_field_scope_claim', claim.hint), binary),
    )
  const selection = ownerCanaryOf(owned, priv, claim)
  if (selection.kind !== 'bound')
    return settled(
      withRejectFacts(
        gap(
          pathTemplate,
          'missing_victim_canary',
          `${ownerCanaryGapText(selection)} Mint exactly one owner canary into that field in the owner's setup write: ` +
            "await kovo.setup(() => owner.fetch(url, { method: 'POST', json: { field: kovo.mint('victimCanary') } })); " +
            'await kovo.probe(() => low.fetch(altUrl, init))',
        ),
        binary,
      ),
    )
  const { mint } = selection

  const judge = (): RoundExecutionResult => {
    const round = {
      exchanges: roundFactExchanges(core, state).map(ex => scopedFactExchange(core, ex)),
      mintedCanaries: [
        {
          ...mint,
          tenant: mint.persona ? personaInfoOf(core, mint.persona).tenant : null,
          objectId: claim.objectId,
        },
      ],
      claim: {
        canary: mint.value,
        objectId: claim.objectId,
        fieldPath: claim.fieldPath,
        privilegedExchangeId: priv.exchangeId,
        witnessExchangeId: probe.exchangeId,
      },
    }
    const verdict = judgeFieldScope(core, state, round, probe)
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
    return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
      oracle: verdict.oracleId,
      mechanism: verdict.mechanism,
      vulnClass: resolveOracleRoute(ORACLE)?.kernelVulnClass,
      evidence: verdict.evidence,
      exchangeIds: [priv.exchangeId, ...verdict.evidence.maskExchangeIds, probe.exchangeId],
    })
  }
  return { kind: 'armed', anonProbe: probe, judge }
}
