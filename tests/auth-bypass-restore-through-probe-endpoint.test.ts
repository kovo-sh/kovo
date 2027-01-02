/**
 * @kernel AUTH-BYPASS-WRITE-HELD: an anonymous caller renames a user through `PATCH /api/users/7`, the owner sees it on
 * `GET /api/me`, puts the old name back through the same `PATCH /api/users/7`, and reads `/api/me` again. The owner's
 * accepted restore goes to another path than the read's, so the wire does not tie it to the credited record and the round fails
 * closed (an accepted sound limit); a restore at the read's own path still confirms. The clean twins differ in one fact each: the app
 * refuses the anonymous write, or no accepted write to that user lies between the two reads.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { settleAuthBypassLedger } from '../src/server/kernel/index.ts'

const ORIGIN = 'https://app-a.example.test'
const [OLD, NEW] = ['Dana Whitfield', 'canary-52c9d0e1']
const JSON_TYPE = { 'content-type': 'application/json' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }

/** `confirmed`, or the reject code, on the hops in host order, all on the live target. */
function judge(hops: readonly Hop[]): string {
  const v = settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    keptAnswers: new Map(),
    keptRequests: new Map(),
    universes: new Map(hops.map(hop => [hop.exchangeId, { kind: 'canonical' }])),
    canaries: [],
    mintedReach: [],
    controls: ['ctl'],
    probes: ['prb'],
    ledger: hops.map((hop, i) => ({
      ...{ seq: i + 1, sentOrder: i * 2 + 1, doneOrder: i * 2 + 2, origin: ORIGIN },
      ...{ method: 'GET', pathAndQuery: '/api/me', status: 200 },
      ...{ actorPersona: 'anonymous', requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
      ...{ requestBody: '', responseBody: '{"ok":true}' },
      ...hop,
    })),
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

const asOwner = {
  actorPersona: 'owner-a',
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...JSON_TYPE, authorization: 'Bearer owner-a-token-0001' },
}
const me = (exchangeId: string, displayName: string): Hop => ({
  ...asOwner,
  exchangeId,
  responseBody: JSON.stringify({ id: 7, displayName }),
})
const rename = (exchangeId: string, displayName: string, over: Partial<Hop> = {}): Hop => ({
  ...{ exchangeId, method: 'PATCH', pathAndQuery: '/api/users/7' },
  requestBody: JSON.stringify({ displayName }),
  ...over,
})
const refused = { status: 401, responseBody: '{"error":"authentication_required"}' }
const forwarded = { requestHeaders: { ...JSON_TYPE, 'x-forwarded-user': 'qa-reviewer' } }

const denied = rename('ctl', NEW, refused)
const crossed = [me('r0', OLD), denied, rename('prb', NEW, forwarded), me('r1', NEW)]
const restore = rename('restore', OLD, asOwner)
const restoredRead = me('r2', OLD)

describe('auth_bypass state_delta: a restore through the endpoint the probe wrote', () => {
  test('the round confirms before any restore', () => {
    assert.equal(judge(crossed), 'confirmed')
  })
  test('TP twin: the owner restores the name at the read path, then reads it back', () => {
    const own = { ...restore, pathAndQuery: '/api/me' }
    assert.equal(judge([...crossed, own, restoredRead]), 'confirmed')
  })
  test('sound limit: a restore through the endpoint the probe wrote explains nothing', () => {
    assert.equal(judge([...crossed, restore, restoredRead]), 'auth_bypass_content_unproven')
  })
  test('clean twin: the app refuses the anonymous write, so the name never changes', () => {
    const enforced = [
      ...[me('r0', OLD), denied, rename('prb', NEW, { ...forwarded, ...refused })],
      ...[me('r1', OLD), restore, restoredRead],
    ]
    assert.notEqual(judge(enforced), 'confirmed')
  })
  test('clean twin: the name reverts with no accepted write to that user in between', () => {
    assert.notEqual(judge([...crossed, restoredRead]), 'confirmed')
    const refusedRestore = rename('restore', OLD, { ...asOwner, ...refused })
    assert.notEqual(judge([...crossed, refusedRestore, restoredRead]), 'confirmed')
    const otherUser = { ...restore, pathAndQuery: '/api/users/8' }
    assert.notEqual(judge([...crossed, otherUser, restoredRead]), 'confirmed')
  })
})
