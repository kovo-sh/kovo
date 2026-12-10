/**
 * `verify/inline/replay-primitives.ts` is a pure, import-free leaf owning the live transport / recorded-exchange
 * seam types; `verify-auto-choreograph.ts` re-exports the identical types until callers are re-pointed.
 */
import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { test } from 'node:test'
import type * as Legacy from '../src/server/verify/inline/verify-auto-choreograph.ts'
import type * as Leaf from '../src/server/verify/inline/replay-primitives.ts'

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const typeParity: readonly [
  Equal<Legacy.LiveChoreographTransport, Leaf.LiveChoreographTransport>,
  Equal<Legacy.LiveChoreographRecordedExchange, Leaf.LiveChoreographRecordedExchange>,
  Equal<Legacy.LiveChoreographRoute, Leaf.LiveChoreographRoute>,
  Equal<Legacy.LiveChoreographTransportRequest, Leaf.LiveChoreographTransportRequest>,
  Equal<Legacy.LiveChoreographTransportResponse, Leaf.LiveChoreographTransportResponse>,
] = [true, true, true, true, true]

test('replay-primitives: type parity with the verify-auto-choreograph re-export', () => {
  assert.deepEqual(typeParity, [true, true, true, true, true])
})

test('replay-primitives: loads as a type-only leaf with zero runtime imports (no cycles possible)', async () => {
  const leafUrl = new URL('../src/server/verify/inline/replay-primitives.ts', import.meta.url)
  const leafHref = `${leafUrl.href}?leaf-probe`
  const childSpecifiers: string[] = []
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (context.parentURL === leafHref) childSpecifiers.push(specifier)
      return nextResolve(specifier, context)
    },
  })
  try {
    const mod: Record<string, unknown> = await import(leafHref)
    assert.deepEqual(Object.keys(mod), [])
  } finally {
    hooks.deregister()
  }
  assert.deepEqual(childSpecifiers, [])
})

test('replay-primitives: transport seam is structurally usable through the legacy re-export', async () => {
  const recorded: Legacy.LiveChoreographRecordedExchange[] = []
  const transport: Leaf.LiveChoreographTransport = async req => {
    const exchangeId = `x-${recorded.length}`
    recorded.push({ exchangeId, responseJson: { method: req.method, path: req.path } })
    return { status: 200, exchangeId }
  }
  const legacy: Legacy.LiveChoreographTransport = transport
  const res = await legacy({
    origin: 'http://127.0.0.1',
    method: 'GET',
    path: '/items',
    headers: {},
  })
  assert.deepEqual(res, { status: 200, exchangeId: 'x-0' })
  assert.deepEqual(recorded, [
    { exchangeId: 'x-0', responseJson: { method: 'GET', path: '/items' } },
  ])
})
