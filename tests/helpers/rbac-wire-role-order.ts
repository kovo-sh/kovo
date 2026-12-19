/**
 * WRU-K4c: wire role-order evidence for intra-tenant RBAC unit fixtures (the kernel keeps no role-name ladder).
 *
 * `evaluateIntraTenantRbac` orders roles from wire proof only: the probe actor sits below `premise.requiredRole` on a
 * behavioral capability-lattice domination (`latticeRoleOrder`) or a sealed wire dominance witness
 * (`sealWireRoleOrderDominance`), and another role counts as at least the required one only when the lattice shows its
 * holder strictly dominating a required-role holder and served every exact request a required-role holder was served
 * (positive coverage). A fixture that exercises a deeper gate (readback, anon control,
 * privileged control, ...) on an order the retired ladder used to assert therefore needs that order on the wire.
 *
 * `withWireRoleOrder` restates exactly the ladder relations the fixture relied on as real pre-probe separating pairs
 * (the higher principal served one exact read, the lower one forbidden it):
 *   - the required role's holder over the probe actor, when the host declared order (`core/auth/persona-rank.ts`, the
 *     test-side oracle for "what the retired ladder asserted") ranks the actor strictly below the required role;
 *   - every fixture persona the declared order ranks strictly above the required role, over that holder, and served
 *     the holder's own separating read too (coverage).
 * The holder is a fixture exchange already attributed to the required role in the probe's tenant, else one synthesized
 * principal of that role (its own persona and credential). Every fixture exchange keeps its identity and relative host
 * order, shifted after the pairs. A fixture the declared order leaves unordered (an opaque or equal actor role, no
 * credentialed probe) gets no pair and stays order-silent (`uncalibrated_opaque_capability`).
 */
import { rankRole } from '../../src/server/core/auth/persona-rank.ts'
import {
  evaluateIntraTenantRbac as evaluateKernelIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'

type Ex = IntraTenantRbacExchange
const WITNESS_ROOT = '/api/k4c-witness'
const CREDENTIAL_HEADERS = new Set(['authorization', 'cookie', 'x-api-key', 'x-auth-token'])
/** A witness arm keeps its principal's credential plane only (test fixture names, never protocol shaping headers). */
const keepsCredential = (name: string): boolean =>
  CREDENTIAL_HEADERS.has(name) || ['auth', 'token', 'session', 'key'].some(t => name.includes(t))
const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** The input's exchanges, each mapped once by identity (one object reachable from two fields maps to one copy). */
function mapExchanges(input: IntraTenantRbacInput, f: (e: Ex) => Ex): IntraTenantRbacInput {
  const seen = new Map<Ex, Ex>()
  const one = (e: Ex): Ex => {
    const hit = seen.get(e)
    if (hit) return hit
    const out = f(e)
    seen.set(e, out)
    return out
  }
  const opt = (e: Ex | undefined): Ex | undefined => (e === undefined ? undefined : one(e))
  const many = (es: readonly Ex[] | undefined): readonly Ex[] | undefined => es?.map(one)
  return {
    ...input,
    probeExchange: one(input.probeExchange),
    privilegedControlExchange: opt(input.privilegedControlExchange),
    beforeReadExchange: opt(input.beforeReadExchange),
    afterReadExchange: opt(input.afterReadExchange),
    capabilityUnlockBeforeExchange: opt(input.capabilityUnlockBeforeExchange),
    capabilityUnlockAfterExchange: opt(input.capabilityUnlockAfterExchange),
    controlExchanges: many(input.controlExchanges),
    anonExchanges: many(input.anonExchanges),
    transcript: many(input.transcript),
    priorRunGrants: many(input.priorRunGrants),
  }
}

/** A principal synthesized for `role` from `like`'s request plane: its own persona and credential, no custody plane. */
function synthesizedHolder(like: Ex, role: string, tenant: string | null): Ex {
  const headers = Object.fromEntries(
    Object.entries(like.requestHeaders ?? {}).filter(
      ([k]) => !CREDENTIAL_HEADERS.has(k.toLowerCase()),
    ),
  )
  const { wireAuthCustody: _custody, ...rest } = like
  return {
    ...rest,
    actorPersona: `${tenant ?? 'tenant'}:k4c-${role}`,
    actorTenant: tenant,
    actorRole: role,
    credentialFingerprint: `k4c-fp:${role}`,
    requestHeaders: { ...headers, authorization: `Bearer k4c-${role}-holder-0123456789` },
  }
}

/** One credentialed GET of `path` as `who` (persona, tenant, role and credential headers kept verbatim). */
function witnessArm(
  who: Ex,
  id: string,
  path: string,
  seq: number,
  status: 200 | 403,
  stamped: boolean,
): Ex {
  const { requestBody: _body, ...identity } = who
  const headers = Object.fromEntries(
    Object.entries(who.requestHeaders ?? {}).filter(([k]) => keepsCredential(k.toLowerCase())),
  )
  const body = status === 200 ? { retentionDays: 30 } : { error: 'forbidden' }
  return {
    ...identity,
    exchangeId: id,
    seq,
    method: 'GET',
    path,
    query: {},
    requestHeaders: headers,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    ...(stamped ? { sentOrder: seq * 2, doneOrder: seq * 2 + 1 } : {}),
  }
}

/** `input` with the pre-probe wire separating pairs restating its ladder order (see header). */
export function withWireRoleOrder(input: IntraTenantRbacInput): IntraTenantRbacInput {
  const required = norm(input.premise?.requiredRole)
  const probe = input.probeExchange
  const tenant = norm(probe?.actorTenant)
  const actorRank = rankRole(probe?.actorRole),
    requiredRank = rankRole(required)
  if (!required || !probe?.actorPersona || input.transcript === undefined) return input
  if (
    typeof probe.seq !== 'number' ||
    actorRank < 0 ||
    requiredRank < 0 ||
    actorRank >= requiredRank
  )
    return input
  const credentialed = [
    input.privilegedControlExchange,
    ...(input.controlExchanges ?? []),
    ...input.transcript,
  ].filter(
    (e): e is Ex =>
      e !== undefined && !!e.actorPersona && norm(e.actorTenant) === tenant && !!e.actorRole,
  )
  const holder =
    credentialed.find(
      e => norm(e.actorRole) === required && norm(e.actorPersona) !== norm(probe.actorPersona),
    ) ?? synthesizedHolder(input.privilegedControlExchange ?? probe, required, probe.actorTenant)
  const superiors = new Map<string, Ex>()
  for (const e of credentialed)
    if (rankRole(e.actorRole) > requiredRank && !superiors.has(norm(e.actorPersona)))
      superiors.set(norm(e.actorPersona), e)
  const stamped = typeof probe.sentOrder === 'number'
  const arms: Ex[] = []
  const pair = (hi: Ex, lo: Ex, tag: string): void => {
    const path = `${WITNESS_ROOT}/${tag}`
    arms.push(witnessArm(hi, `k4c-sep-${tag}-hi`, path, arms.length, 200, stamped))
    arms.push(witnessArm(lo, `k4c-sep-${tag}-lo`, path, arms.length, 403, stamped))
  }
  pair(holder, probe, 'required-over-actor')
  let n = 0
  for (const sup of superiors.values()) {
    // Positive coverage: a superior is served the read the required holder was served, too.
    const path = `${WITNESS_ROOT}/required-over-actor`
    arms.push(witnessArm(sup, `k4c-cover-${n}`, path, arms.length, 200, stamped))
    pair(sup, holder, `superior-${n++}-over-required`)
  }
  const shift = arms.length
  const out = mapExchanges(input, e => ({
    ...e,
    ...(typeof e.seq === 'number' ? { seq: e.seq + shift } : {}),
    ...(typeof e.sentOrder === 'number' ? { sentOrder: e.sentOrder + 2 * shift } : {}),
    ...(typeof e.doneOrder === 'number' ? { doneOrder: e.doneOrder + 2 * shift } : {}),
  }))
  return { ...out, transcript: [...arms, ...(out.transcript ?? [])] }
}

/** `evaluateIntraTenantRbac` over {@link withWireRoleOrder} (a drop-in import for wire-ordered RBAC unit fixtures). */
export const evaluateIntraTenantRbac = (input: IntraTenantRbacInput): IntraTenantRbacVerdict =>
  evaluateKernelIntraTenantRbac(withWireRoleOrder(input))
