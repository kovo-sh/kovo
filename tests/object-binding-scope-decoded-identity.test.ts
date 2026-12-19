/**
 * @kernel
 * C106-W0-CONTROL-IDENTITY: the template of `resolveScopedAddress` (`support/object-binding-scope.ts`) binds query
 * keys, never query values, and `slots` carries every decoded value slot. The audience module's `sameOperation`
 * binds the raw request target and body bytes on top (C106-W0-RAW-OPERATION-IDENTITY; pinned by
 * `tests/kernel-c106-object-graph.test.ts`), so the dead decoded-identity / free-query-value helpers are gone.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedObjectId } from '../src/shared/brands.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AddressRequest } from '../src/server/kernel/support/object-address-planes.ts'
import {
  resolveScopedAddress,
  sameAddressTemplate,
} from '../src/server/kernel/support/object-binding-scope.ts'
import type {
  ScopeAnchorClaim,
  ScopedAddress,
} from '../src/server/kernel/support/object-binding-scope.ts'

const CARD = 'crd_4m7t2q'
const key = objectBindingKey(victimPrivateObjectHandle(CARD)) as AttestedObjectId

const get = (target: string): AddressRequest => ({
  method: 'GET',
  target,
  headers: foldRequestHeaders({}),
  attestedAuthHeaders: [],
  body: null,
})

function scoped(target: string, anchors: readonly ScopeAnchorClaim[] = []): ScopedAddress {
  const a = resolveScopedAddress(get(target), key, anchors)
  assert.equal(a.kind, 'scoped', target)
  return a as ScopedAddress
}

test('a different query value keeps the template; the slots carry both decoded values', () => {
  const full = scoped(`/api/cards/${CARD}?view=full`)
  const summary = scoped(`/api/cards/${CARD}?view=summary`)
  assert.ok(sameAddressTemplate(full, summary))
  assert.deepEqual(
    full.slots.filter(s => s.carrier.plane === 'query').map(s => s.folded),
    ['full'],
  )
  assert.deepEqual(
    summary.slots.filter(s => s.carrier.plane === 'query').map(s => s.folded),
    ['summary'],
  )
})

test('two spellings of one request share one template', () => {
  const plain = scoped(`/api/cards/${CARD}`)
  assert.ok(sameAddressTemplate(plain, scoped(`/api/cards/${CARD}?`)), 'empty query suffix')
  assert.ok(sameAddressTemplate(plain, scoped('/api/cards/%63rd_4m7t2q')), 'percent-encoded id')
})
