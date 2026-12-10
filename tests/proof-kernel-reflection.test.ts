/**
 * Proof-kernel reflection: request-echo stripping must fail closed past tokenization bounds.
 *
 * BL-AUDIT-FINAL-A P0-1 clean-twin pins: a clean echo endpoint that reflects a request token
 * located past the `flattenJson` array/depth bounds, behind a flattened-path collision, or past
 * the 32 KiB body tokenization slice must never count as server-side disclosure.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  matchStrippedInjectionFingerprint,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  buildRequestReflectionIndex,
  extractRequestEchoTokens,
  flattenJson,
  hasMalformedRequestCarrier,
  isMatchEchoedFromRequest,
} from '../src/server/proof-kernel/reflection.ts'

const SIGNATURE = 'SQLITE_ERROR'
const ECHOED = `tag ${SIGNATURE} marker`

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}

function echoStep(overrides: Omit<Partial<ImpactStep>, 'actor'>): ImpactStep {
  return {
    id: 'clean-echo',
    arm: 'probe',
    method: 'POST',
    route: '/api/tags',
    status: 400,
    actor: member,
    body: `Unknown tag: ${ECHOED}`,
    ...overrides,
  }
}

const padded = (n: number, at: number): string[] =>
  Array.from({ length: n }, (_, i) => (i === at ? ECHOED : `pad-${i}`))

function nest(depth: number, leaf: unknown): unknown {
  let v = leaf
  for (let i = 0; i < depth; i += 1) v = { n: v }
  return v
}

function assertFailsClosed(step: ImpactStep, label: string): void {
  assert.equal(extractRequestEchoTokens(step).truncated, true, `${label}: truncation flagged`)
  assert.equal(hasMalformedRequestCarrier(step), true, `${label}: carrier fails closed`)
  const index = buildRequestReflectionIndex(step)
  assert.equal(index.malformedEscape, true, `${label}: index fails closed`)
  assert.equal(isMatchEchoedFromRequest(index, SIGNATURE), true, `${label}: match treated as echo`)
  assert.equal(matchStrippedInjectionFingerprint(step, 'sqli'), null, `${label}: no confirmation`)
}

describe('proof-kernel reflection: echo stripping fails closed past tokenization bounds', () => {
  test('clean twin: echoed token past array item 16 is rejected', () => {
    assertFailsClosed(echoStep({ requestJson: { tags: padded(20, 18) } }), 'array>16')
  })

  test('clean twin: echoed token past depth 6 is rejected', () => {
    assertFailsClosed(echoStep({ requestJson: nest(8, ECHOED) }), 'depth>6')
  })

  test('clean twin: echoed token past 256 leaves is rejected', () => {
    const wide: Record<string, string> = {}
    for (let i = 0; i < 300; i += 1) wide[`k${i}`] = i === 299 ? ECHOED : `pad-${i}`
    assertFailsClosed(echoStep({ requestJson: wide }), 'leaves>256')
  })

  test('clean twin: echoed token shadowed by a flattened-path collision is rejected', () => {
    assertFailsClosed(
      echoStep({ requestJson: { 'a.b': ECHOED, a: { b: 'pad-shadow' } } }),
      'path collision',
    )
  })

  test('clean twin: echoed token past the 32 KiB body slice is rejected', () => {
    const body = `note=${'x'.repeat(33 * 1024)}&tag=${encodeURIComponent(ECHOED)}`
    assertFailsClosed(echoStep({ requestBody: body }), 'requestBody>32KiB')
    assertFailsClosed(echoStep({ requestJson: body }), 'string requestJson>32KiB')
  })

  test('raw JSON request text is an echo token so whole-document echoes are stripped', () => {
    const requestJson = { tags: padded(4, 2) }
    const { tokens, truncated } = extractRequestEchoTokens({ requestJson })
    assert.equal(truncated, false)
    assert.ok(tokens.includes(JSON.stringify(requestJson)))
    const step = echoStep({ requestJson, body: `Saved ${JSON.stringify(requestJson)}` })
    assert.equal(matchStrippedInjectionFingerprint(step, 'sqli'), null)
  })

  test('in-bounds carriers stay precise: echoes stripped, genuine disclosure still matches', () => {
    const inBounds = echoStep({ requestJson: { tags: padded(16, 15) } })
    assert.equal(hasMalformedRequestCarrier(inBounds), false)
    assert.equal(buildRequestReflectionIndex(inBounds).malformedEscape, false)
    assert.equal(matchStrippedInjectionFingerprint(inBounds, 'sqli'), null)

    const genuine = echoStep({
      requestJson: { tags: padded(16, -1) },
      body: `internal failure: ${SIGNATURE}: no such column`,
    })
    assert.equal(hasMalformedRequestCarrier(genuine), false)
    assert.notEqual(matchStrippedInjectionFingerprint(genuine, 'sqli'), null)
  })

  test('flattenJson keeps its bounded output and only reports truncation via onTruncate', () => {
    let hits = 0
    const flat = flattenJson({ tags: padded(20, 0) }, '', 0, new Map(), () => {
      hits += 1
    })
    assert.equal(flat.size, 16)
    assert.equal(hits, 1)
    assert.equal(flattenJson({ tags: padded(20, 0) }).size, 16)
  })
})
