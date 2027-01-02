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

  describe('a REST write is the same request only with the same body', () => {
    const NOTES = '/api/notes'
    const JSON_TYPE = { 'content-type': 'application/json' }
    const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }
    type Sent = Partial<Row>
    const json = (requestBody: string): Sent => ({ requestHeaders: JSON_TYPE, requestBody })
    const form = (requestBody: string): Sent => ({ requestHeaders: FORM_TYPE, requestBody })
    const upload = (boundary: string, title: string): Sent => ({
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      requestBody:
        `--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\n${title}\r\n` +
        `--${boundary}--\r\n`,
    })
    const LOST: Sent = { requestHeaders: JSON_TYPE, requestBodyUnreadable: true }
    const post = (id: string, status: number, sent: Sent, who: string | null = null): Row =>
      row(id, who, 'POST', NOTES, status, sent)
    const across = (before: Sent, after: Sent): readonly Row[] => [
      post('r', 401, before),
      OPENS,
      post('p', 201, after),
    ]
    const probed = capsule('auth_bypass', { method: 'POST', path: NOTES, status: 201 })
    const codeOf = (rows: readonly Row[]) => pollutionOf(rows, probed)?.code ?? null

    test('CLEAN: the same body, however it was spelled, still shows the gate the write lifted', () => {
      const PAIRS: readonly (readonly [string, Sent, Sent])[] = [
        ['identical', json('{"title":"retro"}'), json('{"title":"retro"}')],
        ['member order and whitespace', json('{"a":1,"b":2}'), json('{"b": 2, "a": 1}')],
        ['nested members', json('{"n":{"a":1,"b":[2]}}'), json('{"n":{"b":[2],"a":1}}')],
        ['form order', form('a=1&b=x+y'), form('b=x%20y&a=1')],
        ['a fresh multipart boundary', upload('zq81', 'retro'), upload('kd02', 'retro')],
        ['no body', {}, {}],
        ['an empty body', {}, { requestBody: '' }],
        ['opaque text', { requestBody: 'retro' }, { requestBody: 'retro' }],
      ]
      for (const [name, before, after] of PAIRS) {
        const rows = across(before, after)
        assert.deepEqual(
          flipsOf(...rows).map(f => [f.refusedExchangeId, f.servedExchangeId, f.reach]),
          [['r', 'p', 'exact_target']],
          name,
        )
        assert.equal(codeOf(rows), PERSONA_AUTHORITY_CHANGED, name)
      }
    })

    test('TP twin: another body opened the gate, not the unrelated write', () => {
      const PAIRS: readonly (readonly [string, Sent, Sent])[] = [
        ['another value', json('{"author":"guest"}'), json('{"author":"alice"}')],
        ['another member', json('{"title":"x"}'), json('{"title":"x","author":"alice"}')],
        ['another JSON type', json('{"admin":"true"}'), json('{"admin":true}')],
        ['a numeral no double holds', json('9007199254740992'), json('9007199254740993')],
        ['a repeated member', json('{"a":1}'), json('{"a":0,"a":1}')],
        ['another form value', form('author=guest'), form('author=alice')],
        ['repeated fields swapped', form('a=1&a=2'), form('a=2&a=1')],
        ['another uploaded value', upload('zq81', 'x'), upload('zq81', 'y')],
        ['a body where none was sent', {}, json('{"author":"alice"}')],
      ]
      for (const [name, before, after] of PAIRS) {
        const rows = across(before, after)
        assert.deepEqual(flipsOf(...rows), [], name)
        assert.equal(codeOf(rows), null, name)
      }
    })

    test('CLEAN: a body that cannot be read may be any body, whatever was answered beside it', () => {
      const guest = json('{"author":"guest"}')
      const alice = json('{"author":"alice"}')
      const cut = json('{"author":"ali')
      for (const [before, after] of [
        [LOST, alice],
        [alice, LOST],
        [LOST, LOST],
        [cut, alice],
        [LOST, {}],
      ] as const)
        assert.equal(codeOf(across(before, after)), PERSONA_AUTHORITY_CHANGED)
      // A later readable refusal does not hide the lost one, nor a readable answer the refusal a lost body may repeat.
      const [lost, served] = [post('r', 401, LOST), post('p', 201, alice)]
      assert.equal(codeOf([lost, post('g', 401, guest), OPENS, served]), PERSONA_AUTHORITY_CHANGED)
      const rows = [post('r', 401, alice), post('g', 201, guest), OPENS, post('p', 201, LOST)]
      assert.equal(codeOf(rows), PERSONA_AUTHORITY_CHANGED)
    })

    test('a fork opens with the bodies the live target answered, and shares none of its own', () => {
      const live = { forkId: CANONICAL_UNIVERSE }
      const body = json('{"title":"retro"}')
      const refused = { ...post('r', 401, body), ...live }
      const forked = (forkId: string, sent: Sent): Row => ({ ...post(forkId, 201, sent), forkId })
      const rows = [refused, { ...OPENS, ...live }, forked('f1', body), forked('f2', body)]
      assert.deepEqual(
        flipsOf(...rows).map(f => f.forkId),
        ['f1', 'f2'],
      )
      assert.deepEqual(flipsOf(refused, { ...OPENS, ...live }, forked('f1', json('{}'))), [])
    })

    test("a persona's write of another body is no flip of its authority; the same body is", () => {
      const own = json('{"team":"b"}')
      const asMember = (before: Sent): readonly Row[] => [
        post('r', 403, before, 'member_a'),
        OPENS,
        post('p', 201, own, 'member_a'),
      ]
      assert.deepEqual(flipsOf(...asMember(json('{"team":"a"}'))), [])
      assert.equal(flipsOf(...asMember(own))[0]?.persona, 'member_a')
      assert.equal(flipsOf(...asMember(LOST))[0]?.persona, 'member_a')
    })

    test("only a write of the probe's own body is its own earlier try", () => {
      const own = json('{"role":"admin"}')
      const patch = (id: string, sent: Sent): Row =>
        row(id, 'member_a', 'PATCH', '/api/me', 200, sent)
      const kindAfter = (earlier: Sent): string => {
        const rows = [
          read('r', 'member_a', 403),
          patch('w', earlier),
          read('s', 'member_a', 200),
          patch('p', own),
        ]
        const sent: Partial<KisFact> = { actorPersona: 'member_a', isAnonymous: false }
        const probe = capsule('bfla', { ...sent, method: 'PATCH', path: '/api/me' }).facts
        const seen = capsule('bfla', { ...sent, exchangeId: 's' }).facts
        return authorityFlipReader(wireSummariesOf(rows))([...probe, ...seen]).kind
      }
      assert.equal(kindAfter(own), 'none')
      assert.equal(kindAfter(json('{"role":"viewer"}')), 'flipped')
      assert.equal(kindAfter(LOST), 'flipped')
    })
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
