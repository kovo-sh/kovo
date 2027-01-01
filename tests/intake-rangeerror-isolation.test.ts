/**
 * Rung 1 (hermetic, `$0`): a wide or deep recorded exchange never ends a Tier 2 review with a `RangeError`, and a lead whose
 * own step does throw costs no sibling its review.
 *   1. the readers of `policy-corroboration` over more entries than a call takes arguments, and deeper than the call stack;
 *   2. a real session over a capsule whose request nests that deep: both leads are argued;
 *   3. a lead that throws while it is settled or prepared, in the scan and in the close. The fault is injected at
 *      `JSON.stringify`, which throws this very error on a string the engine cannot hold.
 */
import assert from 'node:assert/strict'
import { basename } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { drained } from '../src/server/core/async/sliced-steps.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { reportReviewFault } from '../src/server/orchestration/tier2-lead-faults.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { presentedValuesOf } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { anonBatchWithholdsProbedCalls } from '../src/server/verify/policy-corroboration/jsonrpc-batch-anon-withheld.ts'
import {
  jsonScalarsIn,
  mapJsonScalars,
} from '../src/server/verify/policy-corroboration/json-scalars.ts'
import { prepareInSteps } from '../src/server/verify/policy-corroboration/prepared-pass.ts'
import {
  argumentLeavesOf,
  protocolArgumentsOf,
} from '../src/server/verify/policy-corroboration/protocol-call.ts'
import { quotableTextsOf } from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import { maskMinted } from '../src/server/verify/policy-corroboration/wire-request.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { backendOf, scripted } from './helpers/post-loop-close.ts'

const WIDE = 200_000
const DEEP = 30_000
const nested = (leaf: string): string => `${'{"a":'.repeat(DEEP)}${leaf}${'}'.repeat(DEEP)}`
const JSON_TYPE = { 'content-type': 'application/json' }

const factOf = (patch: Partial<KisFact>): KisFact => ({
  ...{ exchangeId: 'prb', seq: 0, origin: 'http://127.0.0.1:4410', method: 'POST', path: '/rpc' },
  ...{ status: 200, actorPersona: 'member_a', actorTenant: 'tenant-a', actorRole: 'member' },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  ...patch,
})

describe('1. readers of wide and deep facts', () => {
  test('jsonrpc-batch-anon-withheld: a wide argument of a served call', () => {
    const ids = JSON.stringify(Array.from({ length: WIDE }, () => 'rec-1'))
    const requestBody =
      `[{"jsonrpc":"2.0","id":1,"method":"record.get","params":{"ids":${ids}}},` +
      '{"jsonrpc":"2.0","id":2,"method":"notice.list","params":{}}]'
    const reply = (first: object): string =>
      JSON.stringify([
        { jsonrpc: '2.0', id: 1, ...first },
        { jsonrpc: '2.0', id: 2, result: [{ id: 'n-1' }] },
      ])
    const probe = factOf({ requestBody, responseBody: reply({ result: { id: 'rec-1' } }) })
    const anon = { ...probe, exchangeId: 'anon', seq: 1, actorPersona: null, isAnonymous: true }
    assert.equal(anonBatchWithholdsProbedCalls(anon, probe, []), false, 'a serve keeps the veto')
  })

  test('fork-universe-scope: a wide form field and a wide header', () => {
    // One-digit items: the multipart reader takes no longer body than its registered bound.
    const list = JSON.stringify([...Array.from({ length: 130_000 }, () => 1), 'last-id'])
    const form = factOf({
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=b' },
      requestBody: `--b\r\nContent-Disposition: form-data; name="ids"\r\n\r\n${list}\r\n--b--\r\n`,
    })
    assert.ok(presentedValuesOf(form)?.values.has('last-id'))
    const words = Array.from({ length: WIDE }, (_, i) => `w${i}`).join(' ')
    const header = factOf({ requestHeaders: { 'x-scopes': words }, method: 'GET' })
    assert.ok(presentedValuesOf(header)?.values.has(`w${WIDE - 1}`))
  })

  test('authority-flips: more facts than a call takes arguments', () => {
    const facts = Array.from({ length: WIDE }, (_, i) => factOf({ exchangeId: `x${i}` }))
    assert.deepEqual(authorityFlipReader([])(facts), { kind: 'none' })
  })

  test('protocol-call: wide and deep arguments, in document order', () => {
    const args = Object.fromEntries(Array.from({ length: WIDE }, (_, i) => [`k${i}Id`, `v${i}`]))
    const named = protocolArgumentsOf({ opId: 'trpc:record.link', args })
    assert.equal(named.length, WIDE)
    assert.deepEqual([named[0]!.id, named.at(-1)!.id], ['v0', `v${WIDE - 1}`])
    const [leaf, ...others] = argumentLeavesOf(JSON.parse(nested('7')))
    assert.deepEqual([leaf?.[1], leaf?.[0].length, others.length], ['7', 2 * DEEP - 1, 0])
    assert.deepEqual(argumentLeavesOf({ a: ['x', { b: 1 }, ''], c: { d: 'y' }, e: null }), [
      ...[
        ['a', 'x'],
        ['a.b', '1'],
        ['c.d', 'y'],
      ],
    ])
  })

  test('span-claim-quotes: many excerpts and a deep body, in document order', () => {
    const citedExcerpts = Array.from({ length: WIDE }, (_, i) => ({
      offset: 10 + i * 3,
      text: 'q',
    }))
    const texts = quotableTextsOf([], JSON.stringify({ body: { text: 'shown', citedExcerpts } }))
    assert.equal(texts.filter(t => t === 'q').length, 2 * WIDE)
    assert.ok(quotableTextsOf([], nested('"kept"')).includes('kept'))
    assert.deepEqual(quotableTextsOf([], '{"a":["x","y"],"b":"z"}').slice(1), ['x', 'y', 'z'])
  })

  test('prepared-pass: many leads', () => {
    const draw = (): number => 0
    const pass = {
      ...{ repo: { intakeHeadSha: 'a'.repeat(40) } as never, leads: [], settledChoices: new Map() },
      ...{ snapshotOf: () => null, observedDenialsOf: () => [], secrets: [] },
      source: { boardLeads: [], routes: [], acquitted: new Set(), convicted: new Map() } as never,
      ...{ effects: {} as never, authority: {} as never },
    }
    const lead = { id: 'l', method: 'GET', pathTemplate: '/r' } as never
    const settled = { choice: { kind: 'decided', intake: { kind: 'snapshot_unresolved', lead } } }
    const choices = new Map([[lead, { ...settled, claims: [], witnessesRead: 1 }]]) as never
    const leads = Array.from({ length: WIDE }, () => lead)
    const prepared = drained(prepareInSteps({ ...pass, leads, settledChoices: choices }, draw))
    assert.deepEqual([prepared.intake.length, prepared.decided.length], [WIDE, WIDE])
  })

  test('json-scalars: a mapped copy keeps order, lists and an own `__proto__`', () => {
    const source = '{"b":[1,{"__proto__":{"x":"m-1"}}],"a":null,"c":[],"d":{}}'
    const copy = mapJsonScalars(
      JSON.parse(source),
      null,
      () => null,
      v => v,
    )
    assert.equal(JSON.stringify(copy), source)
    assert.equal(
      JSON.stringify(maskMinted(JSON.parse(source), ['m-1'])),
      source.replace('m-1', '\\u0000'),
    )
    const [[, leaf] = []] = jsonScalarsIn(
      maskMinted(JSON.parse(nested('"m-1"')), ['m-1']),
      0,
      () => 0,
    )
    assert.equal(leaf, '\0')
  })
})

/** A session whose two leads, on `REVOKE` and on the fixture's own path, the scan may argue. */
async function scanOf(t: TestContext) {
  const s = await closeScan(t)
  const session = s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] })
  const asked: string[] = []
  const pathOf = (id: string): string => s.leads().find(l => l.id === id)!.pathTemplate
  const stream = createStreamingTier2Coordinator(
    session,
    scripted(async ({ leadId }) => {
      asked.push(pathOf(leadId).split('/').at(-1)!)
      return { kind: 'no_verdict', detail: 'scripted abstain' }
    }),
  )
  t.after(() => stream.dispose())
  const eventsOf = (kind: string) => s.storage.eventsOfKinds(s.runId, [kind]).map(e => e.detail)
  const until = async (what: string, ready: () => boolean): Promise<void> => {
    const deadline = performance.now() + 10_000
    while (!ready()) {
      assert.ok(performance.now() < deadline, `never happened: ${what}`)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  return { s, session, stream, asked, pathOf, eventsOf, until }
}

test('2. a lead whose request nests deeper than the call stack is argued, and so is its sibling', async t => {
  const { s, stream, asked, eventsOf, until } = await scanOf(t)
  const revoke = onPath(stripped(), REVOKE)
  const facts = revoke.facts.map(f =>
    f.exchangeId === revoke.claims.probe
      ? { ...f, requestBody: nested(JSON.stringify(revoke.claims.readbackMarker)) }
      : f,
  )
  s.seal({ ...revoke, facts })
  s.seal(stripped())
  stream.start()
  await until('the sibling is argued', () => asked.includes('rotate'))
  await stream.handOverHistory()
  assert.equal(s.leads().length, 2)
  assert.deepEqual(eventsOf(TIER2_STREAM_FAULT_EVENT), [])
})

/** `JSON.stringify` fails as the engine does on a string too long to hold, for the values `isHit` names. */
function failingStringify(t: TestContext, isHit: (value: unknown, text: string) => boolean): void {
  const real = JSON.stringify
  t.mock.method(JSON, 'stringify', (...args: Parameters<typeof real>) => {
    const text = real(...args)
    if (typeof text === 'string' && isHit(args[0], text))
      throw new RangeError('Invalid string length (authorization: Bearer abcdef0123456789abcdef)')
    return text
  })
}
/** The brief of the lead on `REVOKE`, as it is hashed. */
const isRevokeBrief = (value: unknown, text: string): boolean =>
  typeof value === 'object' && value !== null && 'caseFile' in value && text.includes(REVOKE)
/** The key of the effect the lead on `REVOKE` argues, as it is settled. */
const isRevokeEffect = (value: unknown, text: string): boolean =>
  Array.isArray(value) && value[1] === 'prb' && value[2] === 'state_delta' && text.includes(REVOKE)

const assertRedactedFault = (detail: Record<string, unknown>): void => {
  assert.equal(detail['errorName'], 'RangeError')
  const message = String(detail['errorMessage'])
  assert.ok(message.startsWith('Invalid string length'))
  assert.ok(!message.includes('abcdef0123456789'), 'the credential is masked')
  assert.match(String(detail['errorFrame']), /^[\w./-]+\.ts:\d+$/)
}

describe('3. a lead whose own step throws', () => {
  for (const [stage, isHit] of [
    ['prepared', isRevokeBrief],
    ['settled', isRevokeEffect],
  ] as const)
    test(`in the scan, while it is ${stage}: recorded once, and its sibling is argued`, async t => {
      const { s, stream, asked, pathOf, eventsOf, until } = await scanOf(t)
      failingStringify(t, isHit)
      s.seal(onPath(stripped(), REVOKE))
      s.seal(stripped())
      stream.start()
      await until('the sibling is argued', () => asked.length === 1)
      // Another attempt starts another pass, which leaves the faulted lead to the close.
      s.seal(onPath(stripped(), '/api/orgs/org-a/api-keys/archive'))
      await until('the next pass argues its lead', () => asked.length === 2)
      assert.deepEqual(asked, ['rotate', 'archive'])
      const faults = eventsOf(TIER2_STREAM_FAULT_EVENT)
      assert.deepEqual(
        faults.map(f => [f['step'], pathOf(String(f['leadId']))]),
        [['review_open_lead', REVOKE]],
      )
      assertRedactedFault(faults[0]!)
    })

  test('in the close, while it is prepared: named in the end event, and its sibling is argued', async t => {
    const { s, session, pathOf, eventsOf } = await scanOf(t)
    failingStringify(t, isRevokeBrief)
    s.seal(onPath(stripped(), REVOKE))
    s.seal(stripped())
    const { argued } = await s.close(session, 'complete') // asserts that no close step failed
    assert.deepEqual(argued.map(pathOf), [ROTATE])
    const [ended] = eventsOf(TIER2_JUDGED_EVENT.failed)
    const [fault, ...others] = ended!['faultedLeads'] as { leadId: string; stage: string }[]
    assert.deepEqual(
      [pathOf(fault!.leadId), fault!.stage, others.length],
      [REVOKE, 'settlement', 0],
    )
  })

  test('in the close, while its plan folds leads: recorded, and both are still argued', async t => {
    const { s, session, pathOf, eventsOf } = await scanOf(t)
    failingStringify(t, isRevokeEffect)
    s.seal(onPath(stripped(), REVOKE))
    s.seal(stripped())
    const { argued } = await s.close(session, 'complete')
    assert.deepEqual(argued.map(pathOf).sort(), [REVOKE, ROTATE])
    const [fault, ...others] = eventsOf(TIER2_STREAM_FAULT_EVENT)
    assert.deepEqual(
      [fault!['step'], pathOf(String(fault!['leadId'])), others.length],
      ['plan_lead', REVOKE, 0],
    )
    assertRedactedFault(fault!)
  })

  test('a report names no raw body, no host directory and no more than the registered length', async t => {
    const { session, eventsOf } = await scanOf(t)
    const thrownBy = (run: () => unknown): unknown => {
      try {
        return run()
      } catch (error) {
        return error
      }
    }
    reportReviewFault(
      session,
      'a',
      thrownBy(() => JSON.parse('{"ssn": private}')),
    )
    reportReviewFault(
      session,
      'b',
      new Error('outer row text', { cause: new Error('x'.repeat(5_000)) }),
    )
    reportReviewFault(session, 'c', 'no error at all')
    const [parsed, long, bare] = eventsOf(TIER2_STREAM_FAULT_EVENT)
    assert.deepEqual([parsed!['errorMessage'], parsed!['errorMessageWithheld']], [null, true])
    assert.deepEqual([long!['truncated'], long!['detailChars']], [true, 5_000])
    const [file, line, ...rest] = String(long!['errorFrame']).split(':')
    assert.deepEqual([file, rest], [basename(import.meta.filename), []])
    assert.match(line!, /^\d+$/)
    assert.deepEqual([bare!['errorMessage'], bare!['errorFrame']], ['no error at all', null])
  })
})
