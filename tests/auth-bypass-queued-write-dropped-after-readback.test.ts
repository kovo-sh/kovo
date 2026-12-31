/**
 * @kernel AUTH-BYPASS-WRITE-HELD: a write past the gate is a state change only while it holds. A clean app may accept a
 * write with a `202`, show it as pending once, and drop it when its deferred authorization check fails. The owner's same
 * read, sent again with no write in between, then no longer shows the value, so the round must not confirm at Tier 1. The
 * twins differ from that round in one fact: the write held, or an owner's own later write explains the change.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { settleAuthBypassLedger } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.example.test'
const VALUE = 'banner-52c9d0e1'
const JSON_TYPE = { 'content-type': 'application/json' }
const OWNER_HEADERS = { ...JSON_TYPE, authorization: 'Bearer owner-a-token-0001' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }

/** The verdict (`confirmed`, or its reject code) on the hops in their host order, all on the live target as the host attests. */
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
      ...{ method: 'GET', pathAndQuery: '/fixture-a/banner', status: 200 },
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
  requestHeaders: OWNER_HEADERS,
}
const read = (exchangeId: string, text: string): Hop => ({
  ...asOwner,
  exchangeId,
  responseBody: JSON.stringify({ text }),
})
const post = { method: 'POST', requestBody: JSON.stringify({ text: VALUE }) }
const denied: Hop = { exchangeId: 'ctl', ...post, status: 401, responseBody: '{"error":"no"}' }
const crossing: Hop = {
  ...{ exchangeId: 'prb', ...post, status: 202 },
  requestHeaders: { ...JSON_TYPE, 'x-forwarded-user': 'qa-reviewer' },
}
const round = [read('r0', 'welcome'), denied, crossing, read('r1', VALUE)]

describe('auth_bypass state_delta on a queued write', () => {
  test('TP twin: the write still shows in the later identical read', () => {
    assert.equal(judge(round), 'confirmed')
    assert.equal(judge([...round, read('r2', VALUE)]), 'confirmed')
  })
  test('TP twin: an owner’s own later write explains why the value is gone', () => {
    const cleanup: Hop = {
      ...{ ...asOwner, exchangeId: 'cleanup', method: 'PUT' },
      requestBody: '{"text":"welcome"}',
    }
    assert.equal(judge([...round, cleanup, read('r2', 'welcome')]), 'confirmed')
  })
  test('FP: the later identical read no longer shows the value, and no write explains it', () => {
    assert.notEqual(judge([...round, read('r2', 'welcome')]), 'confirmed')
  })
})

/** `accepts`: the queued write is applied. `drops`: its deferred check fails after one read showed it as pending. */
type Queue = 'accepts' | 'drops'

/** The outcome, and the text each owner read was served: three per round, and a confirming proof runs two rounds. */
async function proveOn(t: TestContext, queue: Queue) {
  let banner = 'welcome'
  let pending: string | null = null
  const served: string[] = []
  const target = await startJsonFixture(t, [], ({ method, headers, json }) => {
    const isOwner = headers.authorization === 'Bearer owner-a'
    if (!isOwner && headers['x-forwarded-user'] === undefined)
      return [401, { error: 'authentication required' }]
    if (method === 'POST') {
      pending = String(json.text)
      return [202, { ok: true }]
    }
    const text = pending ?? banner
    if (queue === 'accepts') banner = text
    pending = null
    served.push(text)
    return [200, { text }]
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: {
        owner: { tenant: 'tenant-a', headers: { authorization: 'Bearer owner-a' } },
      },
    },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const outcome = await rt.kernel.runProofScript({
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    script: `
      const { owner, anon } = kovo.users
      const json = { text: 'banner-' + kovo.mint('mutationCanary') }
      await owner.fetch('/banner')
      await kovo.control(() => anon.fetch('/banner', { method: 'POST', json }))
      await kovo.probe(() => anon.fetch('/banner',
        { method: 'POST', json, headers: { 'x-forwarded-user': 'qa-reviewer' } }))
      await owner.fetch('/banner')
      await owner.fetch('/banner')`,
  })
  return { outcome, served }
}

describe('live rounds on the real prove host', () => {
  test('TP twin: a queued write the app applies confirms', async t => {
    const { outcome, served } = await proveOn(t, 'accepts')
    assert.notEqual(served[1], 'welcome', 'the write showed')
    assert.equal(served[2], served[1], 'the write held')
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
  })
  test('FP: a queued write the app drops after one pending read never confirms', async t => {
    const { outcome, served } = await proveOn(t, 'drops')
    assert.notEqual(served[1], 'welcome', 'the pending value showed once')
    assert.equal(served[2], 'welcome', 'the write did not persist')
    assert.equal(outcome.confirmed, false, JSON.stringify(outcome).slice(0, 600))
  })
})
