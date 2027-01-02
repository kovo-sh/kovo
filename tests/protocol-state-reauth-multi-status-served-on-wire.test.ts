/**
 * c60-ebbb1d7765 (@kernel): `servedOnWire` (`protocol-state-reauth.ts`), the credit-side "this session was served" reading
 * behind `forced_session_invalidation`'s bystander-alive-before / victim-alive-before / bystander-alive-after arms, never
 * credits a response that does not attest the whole request was served: a per-item `207 Multi-Status`, a whole-`200`
 * mixed batch (a failure envelope beside succeeded items), or a tRPC / JSON-RPC batch array holding an error item
 * (`isStructuredFailure` read every JSON array as no failure before).
 *
 * Positive controls: the confirming c104a input, plus whole-`200` success bodies and success-only tRPC / JSON-RPC batch
 * arrays on every served arm, still confirm. The rejecting FP pins replay
 * `tests/parity/corpus/r305-c60-ebbb1d7765-mixed-batch-fp.json` `servedOnWirePins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

type ServedArm = 'controlAliveBefore' | 'victimAliveBefore' | 'controlAfter'
interface ServedPin {
  readonly id: string
  readonly side: 'fp'
  readonly arm: ServedArm
  readonly input: ForcedSessionInvalidationInput
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
const load = <T>(id: string): T =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as T

const corpus = load<{
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly servedOnWirePins: readonly ServedPin[]
}>('r305-c60-ebbb1d7765-mixed-batch-fp')
const confirming = load<{
  readonly sessionLifecyclePins: {
    readonly forced_session_invalidation: { readonly confirming: Record<string, unknown> }
  }
}>('r305-c104a-session-lifecycle-fp').sessionLifecyclePins.forced_session_invalidation.confirming

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

/** The confirming input with `arms` answering `status` / `body` (cited and transcript copies alike). */
function withServed(arms: readonly ServedArm[], status: number, body: string) {
  const input: Record<string, unknown> = structuredClone(confirming)
  for (const arm of arms)
    input[arm] = { ...(input[arm] as ProtocolReadArm), status, responseBody: body }
  input.transcript = Object.values(input)
    .filter(isArm)
    .sort((a, b) => a.seq - b.seq)
  return evaluateForcedSessionInvalidation(input as unknown as ForcedSessionInvalidationInput)
}

const ARMS: readonly (readonly [ServedArm, string])[] = [
  ['controlAliveBefore', 'forced_session_invalidation_control_not_alive_before'],
  ['victimAliveBefore', 'forced_session_invalidation_victim_not_alive_before'],
  ['controlAfter', 'forced_session_invalidation_control_session_ended'],
]
/** A live bystander is served the same body on both of its reads (`wireResponseContinued`). */
const servedWith = (arm: ServedArm): readonly ServedArm[] =>
  arm === 'victimAliveBefore' ? [arm] : ['controlAliveBefore', 'controlAfter']
const NOT_SERVED: readonly (readonly [number, string])[] = [
  [207, '{"results":[{"status":200,"name":"carol"}]}'],
  [200, '{"ok":false,"results":[{"status":200,"name":"carol"}]}'],
  [200, '{"errors":[{"index":1}],"results":[{"index":0,"name":"carol"}]}'],
  [200, '[{"result":{"data":{"name":"carol"}}},{"error":{"message":"UNAUTHORIZED"}}]'],
  [
    200,
    '[{"jsonrpc":"2.0","id":1,"result":{"name":"carol"}},{"jsonrpc":"2.0","id":2,"error":{"code":-32001}}]',
  ],
]
const SERVED: readonly string[] = [
  '{"name":"carol"}',
  '{"results":[{"status":200,"name":"carol"}]}',
  '[{"result":{"data":{"name":"carol"}}},{"result":{"data":{"id":"31"}}}]',
  '[{"jsonrpc":"2.0","id":1,"result":{"name":"carol"}},{"jsonrpc":"2.0","id":2,"result":{"id":"31"}}]',
]

describe('forced_session_invalidation: servedOnWire never credits a 207 / mixed 200 batch (@kernel)', () => {
  it('positive control: the confirming c104a input confirms', () => {
    const v = withServed([], 200, '')
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  for (const [arm] of ARMS)
    for (const body of SERVED)
      it(`positive control: ${arm} answering a whole 200 ${body} still serves`, () => {
        const v = withServed(servedWith(arm), 200, body)
        assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
      })

  for (const [arm, code] of ARMS)
    for (const [status, body] of NOT_SERVED)
      it(`${arm} answering ${status} ${body} rejects ${code}`, () => {
        const v = withServed([arm], status, body)
        assert.equal(v.confirmed, false, `${status} ${body} credited as served`)
        assert.equal(v.rejectedBy, code, v.reason)
      })

  it('the corpus case is a rejecting FP pin covering every served arm and envelope', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(corpus.servedOnWirePins.length, ARMS.length * NOT_SERVED.length)
    assert.ok(corpus.servedOnWirePins.every(p => p.side === 'fp'))
    assert.deepEqual(
      new Set(corpus.servedOnWirePins.map(p => p.arm)),
      new Set(ARMS.map(([a]) => a)),
    )
  })

  for (const p of corpus.servedOnWirePins)
    it(`corpus ${p.id}: rejects ${p.expected.rejectedBy}`, () => {
      const v = evaluateForcedSessionInvalidation(p.input)
      assert.equal(v.confirmed, false, JSON.stringify(v))
      assert.equal(v.rejectedBy, p.expected.rejectedBy, v.reason)
    })
})
