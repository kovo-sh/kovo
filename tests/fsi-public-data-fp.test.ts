// @kernel
/**
 * P0 kernel-r305-fn6-k1-protocol-6a46fedfffe0-p0-8d621c6af1 (with pmr-a2150b5e30d7, pmr-ea4eb991bd35): data a target
 * serves to anyone never shows that a bystander session survived. `forced_session_invalidation` credits the bystander
 * only when its exact read, sent without credentials, is denied `401` / `403`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { evaluateForcedSessionInvalidation } from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const FSI = 'forced_session_invalidation'
interface Arm {
  readonly exchangeId: string
  readonly principalId: string | null
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: Record<string, unknown> & { readonly transcript: readonly Arm[] }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/p0-fsi-public-data-bystander-read-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly publicDataPins: readonly Pin[] }

const pinOf = (id: string): Pin => {
  const pin = corpus.publicDataPins.find(p => p.id === id)
  assert.ok(pin, id)
  return pin
}
const judge = (input: Pin['input']) => {
  const v = evaluateProtocolStateOracle({ oracle: FSI, input } as never)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy ?? null }
}
const withoutAnonymousRead = ({ input }: Pin): Pin['input'] => ({
  ...input,
  transcript: input.transcript.filter(x => x.principalId !== null),
})

const TWINS: readonly (readonly [string, string])[] = [
  ['signed-in bystander over POST, anonymous read denied 401', 'signed-in-bystander-post'],
  ['signed-in bystander over GET, anonymous read denied 401', 'signed-in-bystander-get'],
  ['signed-in bystander, anonymous read denied 403', 'signed-in-bystander-anonymous-403'],
  [
    'signed-in bystander beside changed public data',
    'noisy-signed-in-bystander-beside-public-posts',
  ],
]
test('TP twin: a signed-in bystander whose anonymous read is denied confirms', () => {
  for (const [name, id] of TWINS) {
    const { input } = pinOf(id)
    assert.deepEqual(judge(input), { confirmed: true, rejectedBy: null }, name)
    assert.equal(evaluateForcedSessionInvalidation(input as never).confirmed, true, name)
  }
})
test('the same signed-in rounds without the anonymous read prove nothing', () => {
  for (const [name, id] of TWINS)
    assert.deepEqual(
      judge(withoutAnonymousRead(pinOf(id))),
      { confirmed: false, rejectedBy: `${FSI}_bystander_read_unproven` },
      name,
    )
})

const CLEAN: readonly (readonly [string, string, string])[] = [
  ['case 1: a type name beside a null user', 'expired-viewer-type-name', 'control_session_ended'],
  [
    'case 2: an empty connection with a zero count',
    'expired-empty-connection-zero-count',
    'control_session_ended',
  ],
  [
    'case 3: public posts nested beside a null user',
    'expired-viewer-beside-nested-public-posts',
    'bystander_read_unproven',
  ],
  ['case 4: a public-only root', 'public-only-root', 'bystander_read_unproven'],
  [
    'pmr-a2150b5e30d7: a GraphQL read by GET',
    'get-expired-viewer-beside-public-posts',
    'bystander_read_unproven',
  ],
  [
    'pmr-ea4eb991bd35: an aliased type name beside a null user',
    'expired-viewer-aliased-type-name',
    'bystander_read_unproven',
  ],
  [
    'an anonymous read denied once and served once',
    'anonymous-read-denied-once-and-served-once',
    'bystander_read_unproven',
  ],
  [
    'an anonymous denial of another operation',
    'anonymous-denial-of-another-operation',
    'bystander_read_unproven',
  ],
]
for (const [name, id, code] of CLEAN)
  test(`clean twin: ${name} never confirms`, () => {
    const rejected = { confirmed: false, rejectedBy: `${FSI}_${code}` }
    assert.deepEqual(judge(pinOf(id).input), rejected)
    assert.deepEqual(judge(withoutAnonymousRead(pinOf(id))), rejected)
  })

test('every corpus pin settles to its own verdict', () => {
  assert.equal(corpus.side, 'fp')
  for (const p of corpus.publicDataPins)
    assert.deepEqual(
      judge(p.input),
      { confirmed: p.side === 'tp', rejectedBy: p.expectedRejectedBy },
      p.id,
    )
})
