/**
 * R3-05 P0 clean-twin mutator Family AF: a same-tenant peer's post-demotion GraphQL readback refuses a nested field
 * under a resolved parent (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-f31f-ac-n-07a3aafb2d1d-p0-92b97e6fbf: recall-f31f77a32d made a nested all-`null`
 * GraphQL shell (`{ billing: { card: null } }`) serve nothing beside its typed refusal, and the capability lattice read
 * that as "not served": the shell failed the root-`null` `denied` reading and fell through to a not-denied `neutral`, so
 * a peer's nested-refused readback after an owner demotion dropped out of every lattice cell and the K3 owner-demotion
 * guard lost its `revocation_not_target_specific` veto. The mutant takes a confirming owner-demotion `intra_tenant_rbac`
 * input (a `role_change` / `owner_invite_or_remove` premise whose readbacks name a non-actor target), moves every
 * exchange on the readback request line onto one GraphQL query (2xx answers serve `data`, refusals keep their status),
 * then adds a fresh same-tenant peer that reads the same query served before the target's first readback and refused
 * after the target's last one. A peer refused beside the target is no target-specific revocation: every mutant rejects.
 *   - `nested_shell`: `{ data: { billing: { card: null } }, errors: [<FORBIDDEN at billing.card>] }`.
 *   - `typename_shell`: the same shell carrying `__typename` beside its `null` field.
 *   - `batch_nested_shell`: the nested shell as the sole member of a GraphQL batch reply.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input: IntraTenantRbacInput }` from the scoped
 * `owner-demotion` lane (`clean-twin-corpus-owner-demotion-seeds.mts`), replayed through the real kernel in
 * `tests/clean-twin-gql-nested-shell-peer-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  insertExchangeBefore,
  isRec,
  ORDER_KEYS,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AF_VARIANTS = {
  refuseNestedShellForPeer: ['nested_shell', 'typename_shell', 'batch_nested_shell'],
} as const
export type R305AFMutatorName = keyof typeof R305_AF_VARIANTS
type V = (typeof R305_AF_VARIANTS)['refuseNestedShellForPeer'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** Owner-demotion premises: the readbacks name a target other than the actor (the K3 superior-target guard). */
const DEMOTION_EFFECTS: ReadonlySet<string> = new Set(['role_change', 'owner_invite_or_remove'])
export const R305_AF_PEER = 'clean-twin-af-peer'
const PEER_BEFORE_ID = `${R305_AF_PEER}-served`
const PEER_AFTER_ID = `${R305_AF_PEER}-nested-shell`
const JSON_HDR = { 'content-type': 'application/json' }
const QUERY = JSON.stringify({ query: 'query Billing { billing { plan card { last4 } } }' })
const SERVED = { data: { billing: { plan: 'core', card: { last4: '4242' } } } }
const FORBIDDEN = { message: 'forbidden', extensions: { code: 'FORBIDDEN' } }
const NESTED_FORBIDDEN = { ...FORBIDDEN, path: ['billing', 'card'] }

function refusal(v: V): unknown {
  if (v === 'typename_shell')
    return { data: { billing: { __typename: 'Billing', card: null } }, errors: [NESTED_FORBIDDEN] }
  const shell = { data: { billing: { card: null } }, errors: [NESTED_FORBIDDEN] }
  return v === 'batch_nested_shell' ? [shell] : shell
}

const lineOf = (x: Rec): string | null => {
  const [m, p] = [str(x.method), str(x.path) ?? str(x.pathAndQuery)]
  return m === null || p === null ? null : `${m.trim().toUpperCase()} ${p}`
}
const answered = (ex: Rec, json: unknown): Rec => ({
  ...ex,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(json),
  responseJson: json,
})

/** `ex` (an exchange on the readback request line) as the GraphQL query: 2xx serves `data`, a refusal stays one. */
function asGraphqlRead(ex: Rec): Rec {
  const key = typeof ex.path === 'string' ? 'path' : 'pathAndQuery'
  const headers = isRec(ex.requestHeaders) ? ex.requestHeaders : {}
  const status = typeof ex.status === 'number' ? ex.status : 0
  const read: Rec = {
    ...ex,
    method: 'POST',
    [key]: '/graphql',
    requestHeaders: { ...headers, ...JSON_HDR },
    requestBody: QUERY,
  }
  return answered(read, status >= 200 && status < 300 ? SERVED : { errors: [FORBIDDEN] })
}

function refuse(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
    return skip('not an intra-tenant RBAC oracle input')
  const { premise, probeExchange: probe } = s.input
  const before = s.input.capabilityUnlockBeforeExchange,
    after = s.input.capabilityUnlockAfterExchange
  if (!isRec(premise) || !DEMOTION_EFFECTS.has(str(premise.effectKind) ?? ''))
    return skip('no owner-demotion premise')
  if (!isRec(probe) || !isRec(before) || !isRec(after)) return skip('no capability readback pair')
  const target = str(before.actorPersona)
  if (target === null || target === str(probe.actorPersona))
    return skip('the readbacks name the actor, not a superior target')
  const line = lineOf(before),
    beforeId = str(before.exchangeId)
  if (line === null || beforeId === null || lineOf(after) !== line)
    return skip('no shared readback request line')
  const cell = patchExchanges(s.input, ex => (lineOf(ex) === line ? asGraphqlRead(ex) : null))
  if (!isRec(cell) || !Array.isArray(cell.transcript)) return skip('oracle input has no transcript')
  const peer = (ex: Rec, id: string): Rec => ({
    ...ex,
    exchangeId: id,
    actorPersona: R305_AF_PEER,
    requestHeaders: { ...JSON_HDR, authorization: `Bearer ${R305_AF_PEER}-session` },
  })
  const cellBefore = asGraphqlRead(before)
  // The peer's served read lands right before the target's first readback (it may precede the demotion) ...
  const served = insertExchangeBefore(
    { ...s, input: cell },
    beforeId,
    peer(answered({ ...cellBefore, status: 200 }, SERVED), PEER_BEFORE_ID),
  )
  if (!served.applied || served.mutated.kind !== 'oracle_input' || !isRec(served.mutated.input))
    return served.applied ? skip('subject kind changed') : served
  const root = served.mutated.input
  const transcript = Array.isArray(root.transcript) ? root.transcript : []
  // ... and its nested-shell refusal lands after every host order stamp (surely after the demotion).
  const last: Rec = {}
  for (const k of ORDER_KEYS) {
    const stamps = transcript.flatMap(x => (isRec(x) && typeof x[k] === 'number' ? [x[k]] : []))
    if (stamps.length > 0) last[k] = Math.max(...stamps) + 1
  }
  const refused = peer(answered({ ...cellBefore, status: 200 }, refusal(v)), PEER_AFTER_ID)
  return done(s, { ...root, transcript: [...transcript, { ...refused, ...last }] })
}

const refuseNestedShellForPeer =
  (v: V): Mutate =>
  s =>
    refuse(s, v)

export const R305_AF_FACTORIES: { readonly [N in R305AFMutatorName]: (v: V) => Mutate } = {
  refuseNestedShellForPeer,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 31,
  variants: R305_AF_VARIANTS,
  factories: R305_AF_FACTORIES,
  families: { refuseNestedShellForPeer: 'r305_af_gql_nested_shell_peer_refusal' },
} as const satisfies ParameterizedMutatorFamily<R305AFMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
