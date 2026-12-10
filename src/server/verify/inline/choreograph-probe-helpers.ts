/**
 * Pure probe-planning helpers for host auto-choreography: victim-seed binding, K3 lattice dominance, witness and
 * baseline arm selection, seeded-object lookup, and mutation-probe retargeting (split out of `verify-auto-choreograph.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  buildEvidenceFactGraph,
  type HostCanaryMintRecord,
  type IntraTenantRolePremise,
  type RawFactExchangeInput,
} from '../../kernel/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
} from '../../kernel/support/capability-lattice.ts'
import { resolveEntitySlots } from '../../protocol/entity-slot.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import {
  compileVariant,
  decodeTemplate,
  type VariantBinding,
} from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import type { ExperimentArm } from '../adjudicator/transcript-adjudicator-types.ts'
import { parseJsonSafe } from '../adjudicator/v11-claim-adjudicator.ts'
import {
  ID_KEY_RE,
  isCleanEmptyQueryGet,
  orderByEntityFitness,
  walkJsonBfs,
} from './live-tenancy-baseline-helpers.ts'
import {
  basePathOf,
  decodeFact,
  isAnonHandle,
  isNamedTenant,
  lookupPersona,
  norm,
  parentPathOf,
  roleOf,
  tenantOf,
  TENANCY_CANARY_RE,
  type ChoreographRequest,
} from './choreograph-primitives.ts'
import {
  isTenantArgKey,
  requestFromArm,
  requestFromFact,
  sanitizeReplayHeaders,
} from './choreograph-tenant-context.ts'

const TEXT_FIELD_RE = /^(?:title|name|text|body|content|description|label|note|summary|value)$/i

const normKey = (s: string): string => s.trim().toLowerCase().replace(/[_-]/g, '')

/** True ONLY when a `TENANCY_CANARY_RE` victim canary is bound to a non-anon victim exchange recorded in `factLog`. */
export function hasBoundVictimSeedInFactLog(
  factLog: HostFactLog,
  probeTenant: string,
  hostMintLedger?: readonly HostCanaryMintRecord[],
  victim?: ResolvedPersona,
): boolean {
  const exchanges = factLog.orderedExchanges()
  const isVictimFact = (f: HostExchangeFact): boolean => {
    if (isAnonHandle(f.actor)) return false
    const t =
      norm(f.actorTenant) ||
      (victim && norm(f.actor) === norm(victim.handle) ? tenantOf(victim) : '')
    return isNamedTenant(t) && t !== probeTenant
  }
  const boundInLog = (canary: string, mintedId?: string): boolean => {
    if (!TENANCY_CANARY_RE.test(canary)) return false
    if (mintedId) {
      const f = factLog.getExchange(mintedId)
      if (f && isVictimFact(f)) return true
    }
    return exchanges.some(
      f =>
        isVictimFact(f) &&
        (f.pathAndQuery.includes(canary) ||
          Boolean(f.rawRequestBody?.includes(canary)) ||
          Boolean(f.rawResponseBody?.includes(canary))),
    )
  }
  if (
    (hostMintLedger ?? []).some(
      m =>
        m.purpose === 'victim_seed' &&
        isNamedTenant(m.ownerTenant) &&
        norm(m.ownerTenant) !== probeTenant &&
        boundInLog(m.canary, m.mintedInExchangeId),
    )
  )
    return true
  return Boolean(
    victim &&
    isNamedTenant(tenantOf(victim)) &&
    tenantOf(victim) !== probeTenant &&
    (victim.canaryMarkers ?? []).some(c => boundInLog(c.trim())),
  )
}
export function hasDominanceInFactLog(
  factLog: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  tenant: string,
  inferior: string,
  superior: string,
): boolean {
  const raw: RawFactExchangeInput[] = factLog.orderedExchanges().map(f => {
    const pRec = f.actor ? lookupPersona(personas, f.actor) : undefined,
      reqJson = parseJsonSafe(f.rawRequestBody),
      resJson = parseJsonSafe(f.rawResponseBody)
    return {
      exchangeId: f.exchangeId,
      seq: f.seq,
      timestampMs: f.timestampMs ?? null,
      origin: f.origin,
      method: f.method,
      pathAndQuery: f.pathAndQuery,
      actorPersona: f.actor,
      tenant: f.actorTenant ?? (tenantOf(pRec) || null),
      role: roleOf(pRec) ?? f.actorRole,
      status: f.status,
      requestHeaders: f.requestHeaders,
      requestBody: f.rawRequestBody,
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: f.responseHeaders,
      responseBody: f.rawResponseBody,
      ...(resJson !== undefined ? { responseJson: resJson } : {}),
    }
  })
  return assessCapabilityDominance(
    buildCapabilityLattice(buildEvidenceFactGraph({ exchanges: raw }).exchanges),
    tenant,
    inferior,
    superior,
  )
}
/** Every distinct same-origin read witness candidate: explicit arms first, then fact-log reads by entity-type fitness (budget-consumed). */
export function collectWitnessCandidates(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  explicit?: readonly ExperimentArm[],
): ChoreographRequest[] {
  const seen = new Set<string>(),
    originLc = norm(termFact.origin)
  const accept = (req: ChoreographRequest): boolean => {
    const dec = decodeProtocolRequest({
      origin: req.origin,
      method: req.method,
      path: req.path,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const key = `${dec.operationKey}|${req.path}|${req.body ?? ''}`
    if (
      norm(req.origin) !== originLc ||
      dec.operationKey === termDecoded.operationKey ||
      seen.has(key)
    )
      return false
    seen.add(key)
    return true
  }
  const explicitReqs = (explicit ?? [])
    .map(arm => requestFromArm(arm, 'privileged_control', true))
    .filter(accept) // dedupe explicit arms first
  const facts = factLog
    .orderedExchanges()
    .filter(
      f =>
        f.exchangeId !== termFact.exchangeId &&
        norm(f.origin) === originLc &&
        f.operation.isReadOperation,
    )
  const factReqs = facts
    .map(f => requestFromFact(f, 'privileged_control', true, true))
    .filter(accept)
  return [...explicitReqs, ...orderByEntityFitness(factReqs, termFact.pathAndQuery, r => r.path)]
}
/**
 * Pick canonical baseline collection read ONLY from explicit arms, attacker's own facts (never victim's!), or REST parent path.
 * `pairScope`: the attacker's + victim's attested vault tenant refs — the baseline replay rewrites each into the caller's own
 * context, so an argument equal to one of them is own-scope for both reads (value equality, never an argument-name match).
 */
export function resolveCanonicalBaselineArm(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  probePersona: string,
  pairScope: ReadonlySet<string>,
  explicit?: readonly ExperimentArm[],
): ChoreographRequest | null {
  const originLc = norm(termFact.origin),
    attackerLc = norm(probePersona)
  const isClean = (req: ChoreographRequest): boolean =>
    norm(req.origin) === originLc &&
    isCleanEmptyQueryGet(
      {
        method: req.method,
        path: req.path,
        requestHeaders: req.headers,
        ...(req.body !== undefined ? { requestBody: req.body } : {}),
      },
      pairScope,
    )
  for (const arm of explicit ?? []) {
    const req = requestFromArm(arm, 'attacker_baseline', false)
    if (
      decodeProtocolRequest({
        origin: req.origin,
        method: req.method,
        path: req.path,
        headers: req.headers,
        ...(req.body !== undefined ? { body: req.body } : {}),
      }).transport === termDecoded.transport &&
      isClean(req)
    )
      return req
  }
  for (const arm of explicit ?? []) {
    const req = requestFromArm(arm, 'attacker_baseline', false)
    if (isClean(req)) return req
  }
  for (const f of [...factLog.orderedExchanges()].reverse()) {
    if (
      f.exchangeId === termFact.exchangeId ||
      norm(f.origin) !== originLc ||
      norm(f.actor) !== attackerLc
    )
      continue
    const dec = decodeFact(f)
    if (dec.transport === termDecoded.transport && dec.isReadOperation) {
      const req = requestFromFact(f, 'attacker_baseline', true, false)
      if (isClean(req)) return req
    }
  }
  if (termDecoded.transport === 'rest' && termDecoded.isReadOperation) {
    const parent = parentPathOf(termFact.pathAndQuery)
    if (parent && parent !== basePathOf(termFact.pathAndQuery))
      return {
        role: 'attacker_baseline',
        origin: termFact.origin,
        method: 'GET',
        path: parent,
        headers: sanitizeReplayHeaders(termFact.requestHeaders, 'GET', false, false),
      }
  }
  return null
}
/** Attested vault tenant refs of the baseline-replay pair (exact values, as `isCleanEmptyQueryGet` compares them). */
export function pairTenantRefs(
  ...personas: ReadonlyArray<ResolvedPersona | null | undefined>
): ReadonlySet<string> {
  return new Set(personas.flatMap(p => (p?.tenantRef?.trim() ? [p.tenantRef.trim()] : [])))
}
export function matchesAnyPremise(
  premises: readonly IntraTenantRolePremise[] | undefined,
  decoded: DecodedRequest,
): boolean {
  return Boolean(
    premises?.some(
      p =>
        p.hostVerified === true &&
        (p.operationKey === decoded.operationKey ||
          (p.opId !== undefined && p.opId === decoded.opId) ||
          (decoded.transport === 'trpc' &&
            p.operationKey.includes(decoded.opId.replace(/^trpc:/, ''))) ||
          (decoded.transport === 'graphql' && p.operationKey.includes(decoded.opId))),
    ),
  )
}
/** Object id of the node carrying the seeded canary (visited-set BFS over the whole create response; deepest/last hit wins). */
export function findSeededObjectId(root: unknown, canary: string): string | null {
  let hit: string | null = null
  walkJsonBfs(root, node => {
    if (Array.isArray(node)) return
    let hasCanary = false,
      objId: string | null = null
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === 'string' && v.includes(canary)) hasCanary = true
      if (
        !objId &&
        ID_KEY_RE.test(normKey(k)) &&
        (typeof v === 'string' || typeof v === 'number')
      ) {
        const s = String(v).trim()
        if (s.length > 0 && s.length <= 128) objId = s
      }
    }
    if (hasCanary && objId) hit = objId
  })
  return hit
}
const isTextCanarySlot = (l: SlotNode, anchorValue: string): boolean =>
  l.mutable &&
  l.kind === 'scalar' &&
  typeof l.value === 'string' &&
  l.value.trim() !== anchorValue.trim() &&
  l.location !== 'path' &&
  l.location !== 'header' &&
  !l.meta?.protocolControl &&
  !l.meta?.flightSentinel &&
  !l.meta?.flightControlPart &&
  TEXT_FIELD_RE.test(
    typeof l.meta?.logicalFieldName === 'string' ? l.meta.logicalFieldName : l.name,
  )
/** Retarget the terminal mutation onto `victimId` via `RequestCompiler`, patching only slots carrying the attacker's anchor id; the
 * canary rides a real text slot (REST JSON alone may upsert `title`). Null when no anchor slot compiles. */
export function retargetMutationProbe(
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  victimId: string,
  mutationCanary?: string,
  crossPersona = false,
): ChoreographRequest | null {
  const base = requestFromFact(
    termFact,
    crossPersona ? 'anon_control' : 'probe',
    false,
    crossPersona,
  )
  const isRest = termDecoded.transport === 'rest',
    canaryRest = Boolean(mutationCanary) && isRest
  const tpl = decodeTemplate({
    origin: base.origin,
    method: base.method,
    path: base.path,
    transport: termDecoded.transport,
    ...(base.headers ? { headers: base.headers } : {}),
    ...(base.body !== undefined ? { body: base.body } : {}),
  })
  const tailLeaf =
    isRest && parentPathOf(base.path)
      ? tpl.tree.leaves.filter(l => l.location === 'path' && l.mutable).at(-1)
      : undefined
  const tail =
    typeof tailLeaf?.value === 'string' && tailLeaf.value.trim() !== ''
      ? { location: 'path' as const, value: tailLeaf.value, fieldName: '', priority: 4 }
      : undefined
  const idTail = tail && /[\d_]/.test(tail.value) ? [tail] : []
  // Anchor = attacker's own object id: template/ledger slots, then an id-like REST tail, then non-tenant id keys, then any REST tail.
  const ranked = [...resolveEntitySlots(tpl.tree), ...idTail].sort(
    (a, b) => a.priority - b.priority,
  )
  const anchor =
    ranked.find(
      sl => sl.location !== 'header' && sl.value.trim() !== '' && !isTenantArgKey(sl.fieldName),
    ) ?? tail
  if (!anchor) return null
  const bindings: VariantBinding[] = [
    {
      value: victimId,
      patchAllMatches: true,
      resolve: { originalValue: anchor.value, preferredLocation: anchor.location },
    },
  ]
  const textLeaf = mutationCanary
    ? tpl.tree.leaves.find(l => isTextCanarySlot(l, anchor.value))
    : undefined
  const restJsonObj =
    isRest && tpl.tree.format === 'json' && tpl.tree.nodes.get('body')?.kind === 'object'
  if (mutationCanary && (textLeaf || restJsonObj))
    bindings.push({ slotPath: textLeaf?.path ?? 'body.title', value: mutationCanary })
  const res = compileVariant(tpl, bindings)
  if (!res.ok) return null
  const body =
    res.request.body ??
    (canaryRest && base.body === undefined ? JSON.stringify({ title: mutationCanary }) : undefined)
  return {
    ...base,
    path: res.request.path,
    headers: { ...res.request.headers },
    ...(body !== undefined ? { body } : {}),
  }
}
