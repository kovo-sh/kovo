/**
 * BL-UNIFY-NEXT-ACTION-ID-RE guard: the Next-Action codec (header + no-JS `$ACTION_ID_` field), the synthetic
 * `#next-action:` wire-target splitter, and the engine `isHexActionId` gate admit exactly one id grammar, so a
 * codec-minted operation key can never be rejected as malformed at egress (and vice versa).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { NEXT_ACTION_ID_RE } from '../src/server/core/http/next-flight.ts'
import { isHexActionId } from '../src/server/engine/probing-helpers.ts'
import { decodeNextActionRequest } from '../src/server/protocol/codecs/next-action.ts'
import { stripSyntheticOperationFragment } from '../src/server/protocol/wire-target.ts'

const hex = (n: number): string => '0123456789abcdef'.repeat(4).slice(0, n)
const ROWS: ReadonlyArray<readonly [id: string, admitted: boolean]> = [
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

test('every Next-Action id site agrees on one grammar (40/42-hex only)', () => {
  for (const [id, admitted] of ROWS) {
    const verdicts = {
      canonical: NEXT_ACTION_ID_RE.test(id),
      header: decodeNextActionRequest(view({ 'Next-Action': id }, '[]')) !== null,
      noJsField: decodeNextActionRequest(noJsFormPost(id)) !== null,
      wireTarget: wireTargetAdmits(id),
      engine: isHexActionId(id),
    }
    for (const [site, ok] of Object.entries(verdicts))
      assert.equal(ok, admitted, `${site} on ${id}`)
  }
})

test('admitted ids mint the same lowercased operation key at codec and wire-target', () => {
  const id = hex(42).toUpperCase()
  const split = stripSyntheticOperationFragment(`/settings#next-action:${id}`)
  assert.ok(split.ok && split.suffix)
  assert.equal(
    decodeNextActionRequest(view({ 'Next-Action': id }, '[]'))?.opId,
    `next-action:${split.suffix.opId}`,
  )
  assert.equal(decodeNextActionRequest(noJsFormPost(id))?.opId, `next-action:${id.toLowerCase()}`)
})
