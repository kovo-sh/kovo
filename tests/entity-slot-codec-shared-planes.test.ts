/**
 * @kernel
 * pmr-88c7a2a423e1 / pmr-01cc217f03e6: the C108 entity slot codec (`src/server/kernel/causal/entity-slot-codec.ts`)
 * reads request address planes only through the kernel's one object-addressing grammar
 * (`support/object-address.ts` `extractRequestAddressSurface`) and GraphQL documents only through the one spec parser
 * (`core/graphql/lexer.ts`). Every case below bound the item path segment (`ok: true`) under the codec's former local
 * decoder and lexer, which JSON-parsed any body regardless of media type, walked JSON with no ceiling, kept inexact
 * numerals, read a fragment target, compared values case-sensitively and skipped the block-string dedent.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { EntityHandle } from '../src/server/kernel/causal/entity-binding.ts'
import {
  bindsServerMintedHandleAtSlot,
  type SlotBinding,
} from '../src/server/kernel/causal/entity-slot-codec.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const HANDLE: EntityHandle = { kind: 'string', value: 'n-7f3a' }
const ITEM = `/api/notes/${HANDLE.value}`
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const req = (
  method: string,
  pathAndQuery: string,
  body?: string,
  contentType = 'application/json',
): Raw => ({
  method,
  pathAndQuery,
  requestHeaders: { accept: 'application/json', 'content-type': contentType, cookie: 'sid=a' },
  ...(body === undefined ? {} : { requestBody: body }),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: HANDLE.value }),
})
const CREATE: Raw = { ...req('POST', '/api/notes', '{"code":"0"}'), status: 201 }

function slotOf(addressed: Raw): SlotBinding {
  const exchanges = [CREATE, addressed].map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i}`,
    seq: i,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [c, a] = facts.map(f => p.arm(f))
  assert.ok(c && a)
  return bindsServerMintedHandleAtSlot(p, c, a, HANDLE)
}

describe('entity slot codec: one shared address grammar', () => {
  test('clean twin: the unique item path segment still binds', () => {
    assert.deepEqual(slotOf(req('PATCH', ITEM, '{"code":"x"}')), {
      ok: true,
      slot: { kind: 'path_segment', index: 2 },
    })
  })

  test('REJECT: a body under an unmodeled media type never decodes (no JSON parse by shape)', () => {
    assert.deepEqual(slotOf(req('PATCH', ITEM, '{"code":"x"}', 'text/plain')), {
      ok: false,
      reason: 'slot_request_undecoded',
    })
  })

  test('REJECT: a JSON numeral a double cannot carry leaves the body plane unreadable', () => {
    assert.deepEqual(slotOf(req('PATCH', ITEM, '{"code":9007199254740993}')), {
      ok: false,
      reason: 'slot_request_undecoded',
    })
  })

  test('REJECT: a JSON body past the registered walk ceiling is never read as proven absent', () => {
    const deep = `${'{"a":'.repeat(40)}"x"${'}'.repeat(40)}`
    assert.deepEqual(slotOf(req('PATCH', ITEM, deep)), {
      ok: false,
      reason: 'slot_request_undecoded',
    })
  })

  test('REJECT: a request target with a fragment is an unmodeled envelope', () => {
    assert.deepEqual(slotOf(req('GET', `${ITEM}#frag`)), {
      ok: false,
      reason: 'slot_request_undecoded',
    })
  })

  test('REJECT: a case-folded second reading of the handle collides', () => {
    const upper = HANDLE.value.toUpperCase()
    assert.deepEqual(slotOf(req('GET', `${ITEM}?parent=${upper}`)), {
      ok: false,
      reason: 'slot_ambiguous_or_duplicate_key',
    })
  })
})

describe('entity slot codec: one spec GraphQL parser', () => {
  test('REJECT: a dedented block-string argument equal to the handle collides with the item segment', () => {
    const query = `mutation { updateNote(target: """\n    ${HANDLE.value}\n  """) { id } }`
    assert.deepEqual(slotOf(req('POST', ITEM, JSON.stringify({ query }))), {
      ok: false,
      reason: 'slot_ambiguous_or_duplicate_key',
    })
  })

  test('clean twin: a GraphQL request whose document never names the handle binds its item segment', () => {
    const query = 'mutation { updateNote(code: "x") { id } }'
    assert.deepEqual(slotOf(req('POST', ITEM, JSON.stringify({ query }))), {
      ok: true,
      slot: { kind: 'path_segment', index: 2 },
    })
  })
})

/**
 * R3-05 independent-review pin (`r305-c108-shared-planes-dot-segment-88c7a2a423e1-fp`): the item segment followed by a
 * dot / dot-dot / matrix / encoded-backslash segment is the shared grammar's `unmodeled_envelope` (a server that
 * normalizes before routing reads another entity). The former codec-local path splitter bound the literal item segment.
 */
describe('entity slot codec: path segments the shared grammar does not model never bind', () => {
  const other = 'n-9c1d'
  for (const [name, target] of [
    ['dot-dot segment after the item segment', `${ITEM}/../${other}`],
    ['percent-encoded dot-dot segment', `${ITEM}/%2e%2e/${other}`],
    ['single-dot segment', `${ITEM}/./x`],
    ['matrix segment', `${ITEM}/x;y`],
    ['encoded backslash traversal', `${ITEM}/a%5C..%5C${other}`],
  ] as const) {
    test(`REJECT: ${name} is an unmodeled envelope (fail closed)`, () => {
      assert.deepEqual(slotOf(req('PATCH', target, '{"title":"t"}')), {
        ok: false,
        reason: 'slot_request_undecoded',
      })
    })
  }
})
