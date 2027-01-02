// @kernel
/**
 * R3-05 independent review of P0 92b97e6fbf: nested-shell GraphQL refusals the new lattice reading must keep vetoing.
 * Each peer readback below confirmed the owner demotion on main (it classified `neutral` and dropped out of every
 * lattice cell): a decoded `not_found` (the `decodesRefusal` arm, no FORBIDDEN code), an UNAUTHENTICATED nested refusal,
 * an untyped refusal message (no typed denial error), and a batch whose root-null member sits beside a nested-shell
 * member. Facts come from the real `buildEvidenceFactGraph` builder over raw wire text. Parity pin:
 * `tests/parity/corpus/r305-review-gql-nested-shell-notfound-peer-92b97e6fbf-fp.json`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  classifyCapabilityOutcome,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const GQL_REQ = JSON.stringify({ query: 'query Settings { orgSettings { record { id plan } } }' })
const FORBIDDEN_ROOT = { message: 'no', extensions: { code: 'FORBIDDEN' } }
const NESTED = ['orgSettings', 'record']
const shell = (error: Record<string, unknown>) =>
  JSON.stringify({ data: { orgSettings: { record: null } }, errors: [{ ...error, path: NESTED }] })

/** Peer readbacks that confirmed the demotion on main (`neutral`); each must classify `unstable` and veto. */
const MAIN_BYPASSES: Readonly<Record<string, string>> = {
  decoded_not_found: shell({ message: 'not found', extensions: { code: 'NOT_FOUND' } }),
  unauthenticated: shell({ message: 'login', extensions: { code: 'UNAUTHENTICATED' } }),
  untyped_message: shell({ message: 'Forbidden' }),
  mixed_batch: JSON.stringify([
    { data: { orgSettings: null }, errors: [FORBIDDEN_ROOT] },
    { data: { orgSettings: { record: null } }, errors: [{ ...FORBIDDEN_ROOT, path: NESTED }] },
  ]),
}

let seq = 0
function ex(actor: string, method: string, path: string, body: string, req: string) {
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status: 200,
    responseBody: body,
    requestBody: req,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
  } satisfies RawFactExchangeInput
}
const gql = (actor: string, body: string) => ex(actor, 'POST', '/graphql', body, GQL_REQ)

const ACTOR = 'r_7f3a',
  TARGET = 'r_9b2c',
  PEER = 'r_c3d4'

test('nested-shell refusals main read as neutral classify unstable', () => {
  for (const [name, body] of Object.entries(MAIN_BYPASSES)) {
    seq = 0
    const [f] = buildEvidenceFactGraph({ exchanges: [gql(PEER, body)] }).exchanges
    assert.equal(classifyCapabilityOutcome(f as SealedCapabilityFact), 'unstable', name)
  }
})
