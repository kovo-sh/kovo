/**
 * systemic-0b30ab6e38: two different mutations forged cross-site on one GraphQL URL are two `browser_csrf` findings.
 * Chromium's own request is no fact-log exchange, so its operation is decoded from the sealed CDP record. Real path: the
 * wire exchange -> `buildCrossSiteDiffRecord` -> `hostReceiptTargetOf` -> the real `FindingSink` over a real `Store`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type {
  CrossSiteRecordedBody,
  CrossSiteWireExchange,
} from '../src/server/core/ports/browser-witness.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { attestedOperationOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  navigatedTargetIn,
  outcomeTargetRouteOf,
  withAttestedProbe,
} from '../src/server/engine/coding-swarm/seam-verdict-target-route.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import { buildCrossSiteDiffRecord } from '../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire } from './helpers/cross-site-session-fake.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app-a.localhost'
const CANARY = 'https://canary.example'
const READBACK = 'readback'

interface Sent {
  readonly method?: string
  readonly target?: string
  readonly mediaType?: string
  readonly body?: string
  readonly entity?: CrossSiteRecordedBody
}

const UPDATE_EMAIL = 'mutation UpdateEmail($v: String!) { updateEmail(email: $v) { id } }'
const DELETE_TOKEN = 'mutation DeleteToken($v: String!) { deleteToken(id: $v) { id } }'
const FORM = 'application/x-www-form-urlencoded'
const form = (query: string, v: string): Sent => ({
  body: new URLSearchParams({ query, variables: JSON.stringify({ v }) }).toString(),
})
/** The preflight-free JSON carrier: a `text/plain` simple request. */
const plain = (query: string, v: string): Sent => ({
  mediaType: 'text/plain',
  body: JSON.stringify({ query, variables: { v } }),
})
const viaUrl = (query: string, v: string): Sent => ({
  method: 'GET',
  target: `/graphql?${new URLSearchParams({ query, variables: JSON.stringify({ v }) })}`,
  body: '',
})

/** The `navigatedTarget` the host stamps for the one request the victim's page sent. */
function stampOf(sent: Sent) {
  const { method = 'POST', target = '/graphql', mediaType = FORM, body = '' } = sent
  const exchange: CrossSiteWireExchange = {
    ...{ sealed: true, loadFailed: false, browserContextId: 'ctx-victim', frameId: null },
    ...{ initiatorOrigin: CANARY, resourceType: 'document', method, url: `${ORIGIN}${target}` },
    requestHeaders: {
      kind: 'lossless',
      lines: body === '' ? [] : [{ name: 'Content-Type', value: mediaType }],
    },
    requestEntity: sent.entity ?? { kind: 'lossless', mediaType, text: body },
    attachedCookies: { kind: 'lossless', cookies: [] },
    status: 200,
    responseHeaders: { kind: 'lossless', lines: [] },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: 1, done: 2 },
  }
  const session = {
    persona: 'principal_a',
    wireLog: losslessWire([{ exchange, redirectFollowUp: false }]),
  } as unknown as CrossSiteOriginPageSession
  const ownerPage = {
    ...{ origin: CANARY, targetOrigin: ORIGIN, session, actions: () => [] },
  } as unknown as Parameters<typeof buildCrossSiteDiffRecord>[0]['ownerPages'][number]
  // No control page: the record stops at its first gap, which already names the victim's request.
  const { record } = buildCrossSiteDiffRecord(
    {
      ...{ twinBefore: null, twinPages: [], twinAfter: null, victimBefore: null },
      ...{ preClickStabilityReadback: null, ownerPages: [ownerPage], victimAfter: null },
    },
    {} as RoundState,
  )
  assert.ok(record.navigatedTarget)
  return record.navigatedTarget
}

async function persistence(t: TestContext) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-gql-csrf-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'csrf', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const factLog = new HostFactLog({ runId: run.id })
  factLog.recordExchange({
    ...{ exchangeId: READBACK, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/profile' },
    ...{ status: 200, actor: 'principal_a' },
  })
  const persist = bindHostReceiptPersistence({ sink: recorded.sink, factLog, secrets: [] })
  /** Persist one confirmed `browser_csrf` receipt; its finding id. */
  const confirm = (sent: Sent): string => {
    const round = { exchangeIds: [READBACK], navigatedTarget: stampOf(sent) }
    const ref = persist({
      ...{ oracle: 'browser_csrf', vulnClass: 'csrf', confirmed: true },
      ...{ reasonCode: 'kernel_confirmed', exchangeIds: [READBACK], oobEventIds: [] },
      ...{ target: hostReceiptTargetOf(round, null), settlement: 'two_round' },
    })
    assert.ok(ref)
    return ref.findingId
  }
  return { confirm, recorded }
}

for (const [carrier, of] of [
  ['form', form],
  ['text/plain JSON', plain],
  ['GET query', viaUrl],
] as const)
  test(`two mutations on one GraphQL URL stay two findings; one mutation stays one (${carrier})`, async t => {
    const { confirm, recorded } = await persistence(t)
    const email = confirm(of(UPDATE_EMAIL, 'a@example.test'))
    assert.notEqual(confirm(of(DELETE_TOKEN, 'tok-1')), email)
    assert.equal(confirm(of(UPDATE_EMAIL, 'b@example.test')), email)
    assert.deepEqual(
      recorded.confirmedOperations.map(o => o.opId),
      ['gql:mutation:updateEmail', 'gql:mutation:deleteToken', 'gql:mutation:updateEmail'],
    )
    assert.ok(recorded.outcomes.every(o => o.path === '/graphql'))
  })

test('a REST write keeps its plain route identity, whatever its field values', async t => {
  const { confirm, recorded } = await persistence(t)
  const rest = (body: string): Sent => ({ target: '/api/settings/email?from=mail', body })
  assert.equal(confirm(rest('email=a%40example.test')), confirm(rest('email=b%40example.test')))
  assert.deepEqual(
    recorded.outcomes.map(o => [o.method, o.path, o.opId]),
    Array.from({ length: 2 }, () => ['POST', '/api/settings/email', undefined]),
  )
})

test('a cut request body names no operation, and a malformed stamp names no target', () => {
  const cut = stampOf({ entity: { kind: 'truncated' } })
  assert.equal(cut.protocolOp, null)
  assert.deepEqual(navigatedTargetIn(cut), cut)
  for (const protocolOp of [undefined, '', 7, 'POST /graphql', 'gql:mutation:a#b'])
    assert.equal(navigatedTargetIn({ ...cut, protocolOp }), null)
})

test('the board subject of a confirmed proof names the mutation', () => {
  const subjectOf = (sent: Sent) => {
    const navigatedTarget = stampOf(sent)
    const round = { exchangeIds: [READBACK], navigatedTarget }
    const outcome: ProofScriptOutcome = {
      ...{ confirmed: true, oracle: 'browser_csrf', round: 2 },
      ...{ pathTemplate: navigatedTarget.path },
      receipt: { round1: round, round2: round },
    }
    const factLog = new HostFactLog({ runId: 'gql-csrf-board' })
    const route = outcomeTargetRouteOf(factLog, outcome, null)
    return attestedOperationOf(withAttestedProbe(outcome, route, factLog))
  }
  assert.equal(subjectOf(form(UPDATE_EMAIL, 'a')), 'POST /graphql#gql:mutation:updateEmail')
  assert.equal(subjectOf(form(DELETE_TOKEN, 'a')), 'POST /graphql#gql:mutation:deleteToken')
  assert.equal(subjectOf({ target: '/api/email', body: 'a=b' }), 'POST /api/email')
})
