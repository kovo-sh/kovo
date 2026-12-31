/**
 * Rung 1 (`<5s`, `$0`, SYNTHETIC app, no internal mocks):
 *   (a) a `401` gate the run itself lifted for callers without a credential is a change of authority, on its own universe
 *       only; a persona's `401` is a lapsed session, and a page that was always public stays a live lead;
 *   (b) `route-coverage.json` names an unopened service once, at its top, and loses no unopened branch of an opened one.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { unvisitedRootsOf } from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import type { WireRow } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  authorityFlipReader,
  authorityFlipsOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { bash, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://app-a.test'
const REPORT = '/api/reports/7'
const FORK = 'fork-a'

type Row = WireRow & { readonly id: string; readonly forkId: string | null }

const row = (
  id: string,
  personaHandle: string | null,
  method: string,
  pathAndQuery: string,
  status: number,
  over: Partial<Row> = {},
): Row => ({
  ...{ id, forkId: FORK, origin: ORIGIN, method, pathAndQuery, personaHandle, status },
  ...over,
})

const read = (id: string, who: string | null, status: number, over: Partial<Row> = {}): Row =>
  row(id, who, 'GET', REPORT, status, over)
const OPENS = row('w', 'admin_a', 'PUT', '/api/settings/access', 200)
const flipsOf = (...rows: readonly Row[]) => authorityFlipsOf(wireSummariesOf(rows))

/** A rejected access-control round whose probe `p` read the report without a credential. */
function capsule(oracle: string, probe: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  const fact: KisFact = {
    ...{ exchangeId: 'p', seq: null, origin: ORIGIN, method: 'GET', path: REPORT, status: 200 },
    ...{ requestHeaders: {}, responseBody: '{"id":7}', actorPersona: null, actorTenant: null },
    isAnonymous: true,
    ...probe,
  }
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected', reasonCode: 'r' },
    ...{ failedStage: null, facts: [fact], personas: [], canaries: [], policyPremise: null },
    claims: { probe: 'p', anonControls: [], controls: [], transcript: ['p'] },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const pollutionOf = (rows: readonly Row[], snapshot = capsule('auth_bypass')) =>
  statePollutionOf(snapshot, {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(wireSummariesOf(rows)),
  })

describe('(a) an anonymous 401 lifted across a served write', () => {
  test('is a change of authority caused by that write, whichever way the caller was recorded', () => {
    for (const [before, after] of [
      [null, null],
      ['anonymous', null],
      [null, 'anonymous'],
      ['', null],
    ] as const) {
      const rows = [read('r', before, 401), OPENS, read('p', after, 200)]
      const [flip, ...others] = flipsOf(...rows)
      assert.ok(flip)
      assert.deepEqual(others, [])
      assert.deepEqual(
        [flip.persona, flip.direction, flip.reach, flip.forkId, flip.writesBetween],
        [null, 'granted', 'resource_family', FORK, ['w']],
      )
      assert.deepEqual([flip.refusedExchangeId, flip.servedExchangeId], ['r', 'p'])
      const pollution = pollutionOf(rows)
      assert.equal(pollution?.code, PERSONA_AUTHORITY_CHANGED)
      assert.deepEqual(pollution.causes, { kind: 'exchanges', ids: ['w'] })
      assert.deepEqual(pollution.events, [
        `GET ${REPORT} answered an anonymous caller 401, then 200, across a served write`,
      ])
    }
  })

  test('TP twin: a page with no earlier anonymous 401, or refused to a persona only, stays a live lead', () => {
    assert.equal(pollutionOf([OPENS, read('p', null, 200)]), null)
    assert.equal(pollutionOf([read('r', 'member_a', 401), OPENS, read('p', null, 200)]), null)
    assert.equal(
      pollutionOf([row('r', null, 'GET', '/api/billing/2', 401), OPENS, read('p', null, 200)]),
      null,
    )
  })

  test('TP twin: a header the refused request did not carry opened the gate, not the unrelated write', () => {
    const plain = { requestHeaders: { accept: '*/*' } }
    const FORGED: readonly Readonly<Record<string, string>>[] = [
      { 'X-Forwarded-For': '127.0.0.1' },
      { 'x-user-id': '1' },
      { authorization: 'Bearer forged' },
    ]
    for (const forged of FORGED) {
      const sent = { requestHeaders: { ...plain.requestHeaders, ...forged } }
      const rows = [read('r', null, 401, plain), OPENS, read('p', null, 200, sent)]
      assert.deepEqual(flipsOf(...rows), [])
      assert.equal(pollutionOf(rows), null)
      // Another value of the same header is another request too.
      const other = Object.fromEntries(Object.keys(forged).map(name => [name, 'other']))
      const tried = read('r', null, 401, { requestHeaders: other })
      assert.equal(pollutionOf([tried, OPENS, read('p', null, 200, sent)]), null)
    }
  })

  test('CLEAN twin: the same headers, or transport headers alone, still show the gate the write lifted', () => {
    type Headers = Readonly<Record<string, string>>
    const PAIRS: readonly (readonly [Headers, Headers])[] = [
      [
        { 'X-User-Id': '1', 'x-b': '2' },
        { 'x-b': '2', 'x-user-id': '1' },
      ],
      [
        { accept: '*/*', 'user-agent': 'a' },
        { accept: 'text/html', 'x-request-id': 'zq81' },
      ],
    ]
    for (const [before, after] of PAIRS) {
      const [refused, served] = [{ requestHeaders: before }, { requestHeaders: after }]
      const rows = [read('r', null, 401, refused), OPENS, read('p', null, 200, served)]
      assert.equal(pollutionOf(rows)?.code, PERSONA_AUTHORITY_CHANGED)
    }
    // A forged probe between them hides nothing: the plain request was lifted as well.
    const forged = { requestHeaders: { 'x-user-id': '1' } }
    const rows = [read('r', null, 401), OPENS, read('p', null, 200, forged), read('s', null, 200)]
    assert.equal(pollutionOf(rows)?.code, PERSONA_AUTHORITY_CHANGED)
  })

  test("a persona's 401 is a lapsed session, and an anonymous flip never speaks for a persona", () => {
    assert.deepEqual(flipsOf(read('r', 'member_a', 401), OPENS, read('p', 'member_a', 200)), [])
    const rows = [read('r', null, 401), OPENS, read('s', null, 200), read('p', 'member_a', 200)]
    const asMember = capsule('auth_bypass', { actorPersona: 'member_a', isAnonymous: false })
    assert.equal(pollutionOf(rows, asMember), null)
  })

  test('no served write between the answers, or one of another fork, is no flip', () => {
    const [refused, served] = [read('r', null, 401), read('p', null, 200)]
    for (const rows of [
      [refused, served],
      [refused, { ...OPENS, status: 403 }, served],
      [refused, { ...OPENS, forkId: 'fork-b' }, served],
      [OPENS, refused, served],
      [{ ...refused, forkId: 'fork-b' }, OPENS, served],
    ]) {
      assert.deepEqual(flipsOf(...rows), [])
      assert.equal(pollutionOf(rows), null)
    }
    const live = { forkId: CANONICAL_UNIVERSE }
    const inherited = flipsOf({ ...refused, ...live }, { ...OPENS, ...live }, served)
    assert.deepEqual(
      inherited.map(f => f.forkId),
      [FORK],
      'a fork is a copy of the live target, so it opens with what that saw',
    )
  })

  test('a sign-in that failed and then worked is no lifted gate; another refused write is, for itself alone', () => {
    const post = (id: string, path: string, status: number, over: Partial<Row> = {}): Row =>
      row(id, null, 'POST', path, status, over)
    const signedIn = { responseHeaders: { 'set-cookie': 'session=zq81kd02mfa7; HttpOnly' } }
    assert.deepEqual(
      flipsOf(post('r', '/api/login', 401), OPENS, post('s', '/api/login', 200, signedIn)),
      [],
    )
    const [flip] = flipsOf(post('r', '/api/notes', 401), OPENS, post('s', '/api/notes', 201))
    assert.equal(flip?.reach, 'exact_target')
  })

  test('of a caller recorded under no handle, only the lifted 401 is read', () => {
    for (const [before, after] of [
      [404, 200],
      [200, 401],
    ] as const)
      assert.deepEqual(flipsOf(read('r', null, before), OPENS, read('p', null, after)), [])
  })
})

describe('(b) unvisitedDirs names the topmost unopened directories', () => {
  const LIVE = [
    './',
    'billing/src/',
    'billing/src/routes/admin/',
    'web/src/',
    'web/src/pages/a/',
    'web/src/pages/b/',
  ]
  const rootsAfter = (...anchored: string[]) =>
    unvisitedRootsOf(
      anchored,
      LIVE.filter(d => !anchored.includes(d)),
    )

  test('an unopened service is one row; an opened one names only its unopened branches', () => {
    assert.deepEqual(rootsAfter(), ['./', 'billing/', 'web/'])
    assert.deepEqual(rootsAfter('./'), ['billing/', 'web/'])
    assert.deepEqual(rootsAfter('./', 'web/src/'), ['billing/', 'web/src/pages/'])
    assert.deepEqual(rootsAfter(...LIVE), [])
  })

  test('nothing unopened is lost: a parent of an opened directory still stands for its own files', () => {
    assert.deepEqual(rootsAfter('web/src/pages/a/'), [
      './',
      'billing/',
      'web/src/',
      'web/src/pages/b/',
    ])
    // A name that is only a prefix of another is another directory.
    assert.deepEqual(unvisitedRootsOf(['api/'], ['api-admin/src/']), ['api-admin/'])
  })

  test('a real engine run writes them to route-coverage.json, and the footer still counts every directory', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-s5-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const path of ['web/pages/a.js', 'web/lib/b.js', 'billing/src/c.js', 'billing/db/d.js']) {
      mkdirSync(dirname(join(root, path)), { recursive: true })
      writeFileSync(join(root, path), 'run()\n')
    }
    const { seen, coverage } = await runRootOverCorpus(
      root,
      [
        bash("kovo-board route - <<'EOF'\nGET /a web/pages/a.js:1\nEOF"),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      { explicitOverride: 1 },
    )
    assert.deepEqual(
      coverage.map(c => c.unvisitedDirs),
      [
        ['billing/', 'web/'],
        ['billing/', 'web/lib/'],
      ],
    )
    assert.match(JSON.stringify(seen[1]), / anchored_dirs=1\/4 /)
  })
})
