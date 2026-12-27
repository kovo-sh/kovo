/**
 * @kernel R3-05 P0 kernel-r305-cwire-w1-k-multi-473b929592fa-p0-5adb8080ab: a multipart Content-Type whose `boundary` is
 * repeated under a padded name (or whose value is padded) is read apart by servers, so its body never selects the owner's
 * object. Family AX (`scripts/lib/clean-twin-mutators-r305-ax-boundary-param-padding.mts`) supplies the paddings; the same
 * request under one plain boundary keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { strictHeaderValue } from '../src/server/kernel/support/object-address-planes.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'r305-boundary-param-nbsp-repeat-6761c9e52f4d-fp'
const PADDED_CT = 'multipart/form-data; boundary=Outer; boundary\u00a0=Inner'

/** The pinned clean twin with every request sent under `contentType`. */
function pinnedInput(contentType: string): TenancyCanaryInput {
  const file = join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`)
  const c = JSON.parse(readFileSync(file, 'utf8')) as PinnedCorpusCase
  const exchanges = c.exchanges.map(e => {
    if (e.id === 'setup') return e
    assert.equal(e.requestHeaders?.['content-type'], PADDED_CT)
    return { ...e, requestHeaders: { 'content-type': contentType } }
  })
  return corpusTenancyInput({ ...c, exchanges })
}
const verdict = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

test('@kernel noisy TP: one plain boundary still selects, whatever text its fields carry', () => {
  // The `note` field holds a whole `Inner`-framed form: under one declared boundary it is only text.
  for (const ct of [
    'multipart/form-data; boundary=Outer',
    'multipart/form-data;boundary="Outer"',
    'multipart/form-data; charset=utf-8; \tBoundary=Outer ',
  ])
    assert.equal(verdict(pinnedInput(ct)), 'confirmed', ct)
})

test('@kernel FP: a boundary repeated exactly or under a padded name never binds the owner object', () => {
  for (const ct of [PADDED_CT, 'multipart/form-data; boundary=Outer; boundary=Inner'])
    assert.equal(verdict(pinnedInput(ct)), 'victim_object_binding_missing', ct)
})

test('@kernel FP: every Family AX padding rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ax_boundary_param_padding',
  )
  assert.equal(points.length, 5)
  const input = pinnedInput('multipart/form-data; boundary=Outer')
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
    assert.ok(r.applied, p.variant)
    const mutated = (r.mutated as { readonly input: TenancyCanaryInput }).input
    assert.equal(verdict(mutated), 'victim_object_binding_missing', p.variant)
    assert.equal(p.mutate(r.mutated).applied, false, `${p.variant} is idempotent`)
  }
})

test('@kernel header parameters: visible ASCII outside quotes, quoted text verbatim', () => {
  const params = (text: string) => {
    const read = strictHeaderValue(`form-data; ${text}`).params
    return read === null ? null : Object.fromEntries(read)
  }
  assert.deepEqual(params('name="título"; FileName*=x'), { name: 'título', 'filename*': 'x' })
  assert.deepEqual(params('name\t= x-1/2:3 ;a="b c"'), { name: 'x-1/2:3', a: 'b c' })
  for (const text of [
    'na\u00efve=x',
    'a b=x',
    'a\0=x',
    '\u212aey=x',
    'a=b\u00a0',
    'a=b\u0085',
    'a=b c',
  ])
    assert.equal(params(text), null, JSON.stringify(text))
})

test('@kernel FP: any parameter or spelling that can name a second boundary leaves the body unread', () => {
  const reframed = (contentType: string, boundary: string): TenancyCanaryInput => {
    const input = pinnedInput(contentType)
    const respell = <T extends { readonly requestBody?: unknown }>(ex: T): T =>
      typeof ex.requestBody === 'string'
        ? { ...ex, requestBody: ex.requestBody.replaceAll('--Outer', `--${boundary}`) }
        : ex
    return JSON.parse(JSON.stringify(input), (_k, v) =>
      v !== null && typeof v === 'object' && !Array.isArray(v) ? respell(v) : v,
    ) as TenancyCanaryInput
  }
  const form = 'multipart/form-data'
  assert.equal(verdict(reframed(`${form}; boundary=Other`, 'Other')), 'confirmed')
  for (const [ct, boundary] of [
    [`${form}; boundary=Outer; boundary*=utf-8''Inner`, 'Outer'],
    [`${form}; boundary=Outer; boundary*0=Inner`, 'Outer'],
    [`${form}; xboundary=Inner; boundary=Outer`, 'Outer'],
    [`${form}; charset="boundary=Inner"; boundary=Outer`, 'Outer'],
    [`${form}; boundary=Inner,Outer`, 'Inner,Outer'],
    [`${form}; boundary="Inner "`, 'Inner '],
    [`${form}; boundary="Inner\u00a0"`, 'Inner\u00a0'],
    [`${form}\u00a0; boundary=Outer`, 'Outer'],
  ] as const)
    assert.equal(verdict(reframed(ct, boundary)), 'victim_object_binding_missing', ct)
})
