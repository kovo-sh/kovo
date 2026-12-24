/**
 * R3-05 P0 clean-twin mutator Family Z: a sibling call joins every JSON-RPC batch of a batched role-dominance probe
 * (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-fl-miss4-rpc-bat-3f583a72c4a9-p0-87f7bcec68: the `rpc_batch_item` scope of the KU-2
 * `wire_role_dominance` premise only checked that the probe batch carried the actor's refused `(method, params)` call,
 * every call served. A sibling call is an opaque method the kernel cannot rank: it may grant the actor the role inside
 * the batch, before the refused call runs (an admin-minted invite acceptance), where no quiet window can see it. The
 * mutant takes a confirming intra-tenant RBAC oracle input whose premise is `rpc_batch_item` and adds one served
 * sibling call to every batch on the probe's exact method and target (request and reply alike). Every mutant must
 * reject, whatever the sibling's position (JSON-RPC orders batch work freely).
 *   - `sibling_first`: the sibling leads the batch (it runs before the refused call on an in-order server).
 *   - `sibling_last`: the sibling trails the batch (a server may still run it first).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input: IntraTenantRbacInput }`, replayed through the
 * real kernel in `tests/clean-twin-rpc-batch-sibling-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_Z_VARIANTS = {
  injectSiblingIntoRpcBatch: ['sibling_first', 'sibling_last'],
} as const
export type R305ZMutatorName = keyof typeof R305_Z_VARIANTS
type V = (typeof R305_Z_VARIANTS)['injectSiblingIntoRpcBatch'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The injected sibling: its correlation id (a string no numeric seed id equals), method and served result. */
export const R305_Z_SIBLING = {
  id: 'clean-twin-z-sibling',
  method: 'invite.accept',
  params: { token: 'clean-twin-z-invite' },
  result: { accepted: true },
} as const

const targetKey = (x: Rec): string | null => {
  const [m, p] = [str(x.method), str(x.path) ?? str(x.pathAndQuery)]
  return m === null || p === null ? null : `${m.trim().toUpperCase()} ${p}`
}

/** A JSON array from a decoded body or its wire text (`null`: anything else). */
function arrayOf(v: unknown): readonly unknown[] | null {
  if (Array.isArray(v)) return v
  if (typeof v !== 'string') return null
  try {
    const parsed: unknown = JSON.parse(v)
    return Array.isArray(parsed) ? parsed : null
  } catch {
    return null // not JSON wire text: no batch here (the exchange stays untouched)
  }
}

const place = (xs: readonly unknown[], x: unknown, v: V): unknown[] =>
  v === 'sibling_first' ? [x, ...xs] : [...xs, x]

/** `ex` with the sibling call in its batch request and, when the reply is a batch, a served reply for it. */
function withSibling(ex: Rec, v: V): Rec | null {
  const calls = arrayOf(ex.requestBody)
  if (calls === null || calls.some(c => isRec(c) && c.id === R305_Z_SIBLING.id)) return null
  const { id, method, params, result } = R305_Z_SIBLING
  const call = { jsonrpc: '2.0', id, method, params }
  const next: Rec = { ...ex, requestBody: place(calls, call, v) }
  const replies = arrayOf(ex.responseBody) ?? arrayOf(ex.responseJson)
  if (replies === null) return next
  const reply = place(replies, { jsonrpc: '2.0', id, result }, v)
  return {
    ...next,
    ...(ex.responseBody === undefined ? {} : { responseBody: JSON.stringify(reply) }),
    ...(ex.responseJson === undefined ? {} : { responseJson: reply }),
  }
}

function inject(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
    return skip('not an intra-tenant RBAC oracle input')
  const { premise, probeExchange } = s.input
  const scope = isRec(premise) ? premise.scope : null
  if (!isRec(premise) || premise.kind !== 'wire_role_dominance' || !isRec(scope))
    return skip('no wire role-dominance premise')
  if (scope.kind !== 'rpc_batch_item') return skip('not a batched JSON-RPC premise')
  const key = isRec(probeExchange) ? targetKey(probeExchange) : null
  if (key === null) return skip('no probe request line')
  let injected = 0
  const root = patchExchanges(s.input, ex => {
    if (targetKey(ex) !== key) return null
    const next = withSibling(ex, v)
    if (next !== null) injected += 1
    return next
  })
  if (injected === 0) return skip('no JSON-RPC batch on the probe request line')
  if (typeof premise.operationKey === 'string') {
    // The decoded batch operation names every call's method: the premise names the mutated batch.
    const [route, ops] = premise.operationKey.split('#jsonrpc:batch:')
    if (route !== undefined && ops !== undefined && isRec(root)) {
      const methods = place(ops.split(','), R305_Z_SIBLING.method, v).join(',')
      return done(s, {
        ...root,
        premise: { ...premise, operationKey: `${route}#jsonrpc:batch:${methods}` },
      })
    }
  }
  return done(s, root)
}

const injectSiblingIntoRpcBatch =
  (v: V): Mutate =>
  s =>
    inject(s, v)

export const R305_Z_FACTORIES: { readonly [N in R305ZMutatorName]: (v: V) => Mutate } = {
  injectSiblingIntoRpcBatch,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_Z_VARIANTS,
  factories: R305_Z_FACTORIES,
  families: { injectSiblingIntoRpcBatch: 'r305_z_rpc_batch_sibling' },
} as const satisfies ParameterizedMutatorFamily<R305ZMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
