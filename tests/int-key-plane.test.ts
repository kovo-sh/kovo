/**
 * @kernel
 * The response plane of a small decimal-integer object key (`support/int-key-plane.ts`), read through
 * `responseShowsKey` / `perTenantCollision` (`object-binding-scope.ts`) and `firstSight` (`first-sight.ts`). Decimal
 * syntax never shows the integer `3`; every markup spelling of it still does, whatever the attribute name or element
 * (`class` tokens, `style` / `<style>` CSS `url()` addresses and generated text included), and request planes keep the
 * raw token scan.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { firstSight } from '../src/server/kernel/support/first-sight.ts'
import { carriesIntKey } from '../src/server/kernel/support/int-key-plane.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'

const ORIGIN = 'http://127.0.0.1:4600'
const HTML = 'text/html; charset=utf-8'
const JSON_CT = 'application/json'

interface Arm {
  readonly who: string | null
  readonly tenant: string
  readonly target: string
  readonly text: string
  /** Recorded `Content-Type` lines of the response (none = unrecorded). */
  readonly contentType: readonly string[]
}

const page = (text: string): string =>
  `<!doctype html><html><head><title>t</title></head><body>${text}</body></html>`

test('rule 1: a decimal numeral never carries the integer; an integral decimal, `3.json` and `3.` still do', () => {
  for (const t of ['0.3', '2.3', '3.5', '3.05', 'v=2.3;', 'opacity:0.3', '10.0.0.3'])
    assert.equal(carriesIntKey(t, '3', 1), false, t)
  for (const t of [
    '3',
    '/items/3',
    '/items/3.json',
    'item 3.',
    '3.0',
    '3.00',
    'row-3',
    '[3,',
    '{"id":3}',
  ])
    assert.equal(carriesIntKey(t, '3', 1), true, t)
  // The `carriesToken` boundary is unchanged: `h3`, `#333`, `2023`, `0x3` never carry `3`.
  for (const t of ['h3', '#333', '2023', '0x3']) assert.equal(carriesIntKey(t, '3', 1), false, t)
  assert.equal(carriesIntKey('3 and 3.5', '3', 2), false)
  assert.equal(carriesIntKey('3 and 3.0', '3', 2), true)
})
