// @kernel
/**
 * P0 kernel-r305-fn6-k1-protocol-6a46fedfffe0-p0-8d621c6af1: a decoded RPC read proves a live session only when every
 * root it selected holds data. A bystander query selecting an optional-auth viewer root beside a public root still
 * answered `200` with data after a global expiry, which confirmed as an actor-caused logout.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  R305_BL_FACTORIES,
  R305_BL_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bl-partial-null-viewer.mts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { readArmServes } from '../src/server/kernel/support/protocol-state-arms-view.ts'

const FSI = 'forced_session_invalidation'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: Record<string, unknown>
}
const PINS = [
  'r305-fsi-partial-null-viewer-root-7ac5730ac93d-fp',
  'r305-fsi-typename-default-viewer-root-review-fp',
].flatMap(
  id =>
    (
      JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
        partialViewerPins: readonly Pin[]
      }
    ).partialViewerPins,
)
const judge = (input: unknown) => {
  const v = evaluateProtocolStateOracle({ oracle: FSI, input } as never)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy ?? null }
}

test('the case pins both sides of the boundary', () => {
  assert.deepEqual([...new Set(PINS.map(p => p.side))].sort(), ['fp', 'tp'])
})
test('TP twin: a live bystander viewer beside type names, null fields and a public root confirms', () => {
  const tps = PINS.filter(p => p.side === 'tp')
  assert.ok(tps.length >= 3)
  for (const p of tps) assert.equal(judge(p.input).confirmed, true, p.id)
})
for (const p of PINS)
  test(`corpus pin (${p.side}): ${p.id}`, () => {
    const expected = { confirmed: p.side === 'tp', rejectedBy: p.expectedRejectedBy }
    assert.deepEqual(judge(p.input), expected)
  })

/** Mutants whose expired bystander read still serves data: only the served anonymous replay shows that it is public. */
const STILL_SERVED: ReadonlySet<string> = new Set([
  'nested_public_root',
  'aliased_typename_root',
  'public_data_root',
])
for (const variant of R305_BL_VARIANTS.expireBystanderBesidePublicRoot)
  test(`FP: Family BL expireBystanderBesidePublicRoot(${variant}) never confirms`, () => {
    const tp = PINS.find(p => p.id === 'viewer-only-bystander-survives')
    assert.ok(tp)
    const subject = { kind: 'oracle_input', oracle: FSI, input: tp.input } as const
    const twin = R305_BL_FACTORIES.expireBystanderBesidePublicRoot(variant)(subject)
    assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
    const code = STILL_SERVED.has(variant) ? 'bystander_read_unproven' : 'control_session_ended'
    assert.equal(judge(twin.mutated.input).rejectedBy, `${FSI}_${code}`)
  })

test('an RPC read serves only when every selected root holds data', () => {
  const serves = (data: unknown) => readArmServes({ kind: 'rpc_read', transport: 'graphql', data })
  const posts = [{ id: 'p1' }]
  for (const data of [
    { me: { id: 'carol' } },
    { me: { id: 'carol', avatar: null, orders: [] }, posts },
    {
      __typename: 'Query',
      me: { __typename: 'User', id: 'carol', muted: false, unread: 0 },
      posts,
    },
  ])
    assert.equal(serves(data), true, JSON.stringify(data))
  for (const data of [
    undefined,
    null,
    {},
    { me: null },
    { me: null, posts },
    { posts, me: null },
    { viewer: { user: null }, posts },
    { viewer: { session: { user: null } }, posts },
    { myOrders: [], posts },
    { __typename: 'Query' },
    { viewer: { __typename: 'Viewer', user: null }, posts },
    { viewer: { __typename: 'Viewer', orders: [] }, posts },
    { session: { active: false, user: null }, posts },
    { unread: 0, posts },
  ])
    assert.equal(serves(data), false, JSON.stringify(data))
})
