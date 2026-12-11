/**
 * BL-UNIFY-NEXT-ACTION-ID-RE guard. Egress sites (the synthetic `#next-action:` wire-target splitter and the engine
 * `isHexActionId` gate) admit exactly the canonical `NEXT_ACTION_ID_RE`; every canonical id decodes at the codec
 * (header + no-JS `$ACTION_ID_` field) to the same lowercased key the wire-target splits. The codec's *recognition*
 * grammar is deliberately broader: a non-canonical claimed id keeps its own `next-action:<id>` key, so two distinct
 * claimed actions on one URL never collapse into one REST operation (R3-05 fail-closed: no control/variant aliasing).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { NEXT_ACTION_ID_RE } from '../src/server/core/http/next-flight.ts'
import { isHexActionId } from '../src/server/engine/probing-helpers.ts'
import { decodeNextActionRequest } from '../src/server/protocol/codecs/next-action.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { stripSyntheticOperationFragment } from '../src/server/protocol/wire-target.ts'

const hex = (n: number): string => '0123456789abcdef'.repeat(4).slice(0, n)
const ROWS: ReadonlyArray<readonly [id: string, canonical: boolean]> = [
  [hex(40), true],
  [hex(41), false],
  [hex(42), true],
  [hex(43), false],
  [hex(42).toUpperCase(), true],
  [hex(8), false],
  ['abc_def', false],
]

const view = (headers: Record<string, string>, bodyText?: string) => ({
  origin: 'http://127.0.0.1:1',
  method: 'POST',
  pathTemplate: '/settings',
  query: {},
  headers,
  ...(bodyText !== undefined ? { bodyText } : {}),
})

function noJsFormPost(id: string) {
  const b = 'kovoGrammarB1'
  const body = `--${b}\r\nContent-Disposition: form-data; name="$ACTION_ID_${id}"\r\n\r\n\r\n--${b}--\r\n`
  return view({ 'content-type': `multipart/form-data; boundary=${b}` }, body)
}

function wireTargetAdmits(id: string): boolean {
  const split = stripSyntheticOperationFragment(`/settings#next-action:${id}`)
  if (!split.ok) {
    assert.equal(split.errorCode, 'SYNTHETIC_OPKEY_MALFORMED')
    return false
  }
  assert.equal(
    split.suffix?.opId,
    id.toLowerCase(),
    'a recognized suffix is never silently dropped',
  )
  return true
}

test('egress sites agree on the canonical Next-Action id grammar (40/42-hex only)', () => {
  for (const [id, canonical] of ROWS) {
    const verdicts = {
      canonical: NEXT_ACTION_ID_RE.test(id),
      wireTarget: wireTargetAdmits(id),
      engine: isHexActionId(id),
    }
    for (const [site, ok] of Object.entries(verdicts))
      assert.equal(ok, canonical, `${site} on ${id}`)
  }
})

test('every canonical id decodes at the codec to the key the wire-target splits (egress ⊆ codec)', () => {
  for (const [id, canonical] of ROWS) {
    if (!canonical) continue
    const split = stripSyntheticOperationFragment(`/settings#next-action:${id}`)
    assert.ok(split.ok && split.suffix)
    const key = `next-action:${split.suffix.opId}`
    assert.equal(decodeNextActionRequest(view({ 'Next-Action': id }, '[]'))?.opId, key, id)
    assert.equal(decodeNextActionRequest(noJsFormPost(id))?.opId, key, id)
  }
})

test('distinct non-canonical claimed action ids on one URL never alias into one operation', () => {
  const key = (id: string): string =>
    decodeProtocolRequest({
      method: 'POST',
      path: '/settings',
      headers: { 'Next-Action': id, 'content-type': 'application/json' },
      body: '[]',
    }).operationKey
  for (const [a, b] of [
    ['7f3a9c01public', '7f3a9c02private'],
    [hex(41), `${hex(40)}f`],
    ['abc_def', 'abc_ghi'],
  ] as const)
    assert.notEqual(key(a), key(b), `${a} vs ${b}`)
})

test('a second $ACTION_ID_ field keeps a no-JS form ambiguous (never attributed to the canonical id)', () => {
  const b = 'kovoGrammarB2'
  const part = (name: string): string =>
    `--${b}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n\r\n`
  const ct = { 'content-type': `multipart/form-data; boundary=${b}` }
  for (const other of [hex(8), hex(41), 'abc_def', 'zz']) {
    for (const body of [
      part(`$ACTION_ID_${hex(40)}`) + part(`$ACTION_ID_${other}`) + `--${b}--\r\n`,
      part(`$ACTION_ID_${other}`) + part(`$ACTION_ID_${hex(40)}`) + `--${b}--\r\n`,
    ])
      assert.equal(decodeNextActionRequest(view(ct, body)), null, `ambiguous with ${other}`)
  }
})
