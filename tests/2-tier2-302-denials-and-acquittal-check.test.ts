/**
 * Rung-1 (<5s, $0, no network): three Tier 2 review inputs that dropped true findings.
 *   1. a `302` that sent the actor away from the probed object, beside another persona served by the identical request, is
 *      shown; a login or signed-out bounce, a move to the object itself and a redirect that still shows the data are not;
 *   2. the actor's `403` of a listing filtered by the probed record's own pre-write owner is shown, alone or beside an
 *      earlier refusal of another user's rows;
 *   3. a write case names the owner the record had before the write;
 *   4. an acquittal under a no-group rule is asked once for the policy file's other helpers, and then stands.
 * Whether the live model obeys the question is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  projectDefenseCaseFile,
  shownDenialKeysOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const RECORD = '/records/5'
const TENANTS = new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }]))
const ROUTES = ['/records', '/records/{id}', '/records/{id}/export', '/records/{id}/notes'].flatMap(
  pathTemplate =>
    ['GET', 'PATCH', 'POST'].map(method => ({ origin: ORIGIN, method, pathTemplate })),
)

interface Hit {
  readonly who: string | null
  readonly path: string
  readonly status: number
  readonly method?: string
  readonly body?: string
  readonly location?: string
}
const SERVED = '{"id":5,"user":{"id":1},"title":"Quarterly plan"}'

const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => {
  const url = new URL(h.path, ORIGIN)
  const query = Object.fromEntries(url.searchParams)
  return {
    ...{ exchangeId, seq, origin: ORIGIN, method: h.method ?? 'GET', path: url.pathname },
    ...(url.search === '' ? {} : { query }),
    ...{ status: h.status, actorPersona: h.who, actorTenant: h.who === null ? null : 'tenant-a' },
    responseHeaders: h.location === undefined ? {} : { location: h.location },
    ...{ responseBody: h.body ?? '', stateUniverse: { kind: 'canonical' } },
  }
}

const canaryOf = (value: string): KernelInputSnapshotV1['canaries'][number] => ({
  ...{ value, ownerPersona: OWNER, ownerTenant: 'tenant-a' },
  ...{ purpose: 'victim_read', mintedInExchangeId: null, mintedSeq: null },
})

interface Case {
  /** The capsule's exchanges in record order; the last one is the probe. */
  readonly round?: readonly Hit[]
  readonly template?: string
  readonly canary?: string
}

const READ_PROBE: Hit = { who: ACTOR, path: `${RECORD}/export`, status: 200, body: SERVED }

/** What the reviewers are shown of `hits`, through the production index, selector and projection. */
function shownOf(hits: readonly Hit[], at: Case = {}) {
  const { round = [READ_PROBE], template = '/records/{id}/export', canary } = at
  const probe = round.at(-1)!
  const lead = { origin: ORIGIN, method: probe.method ?? 'GET', pathTemplate: template }
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null },
    canaries: canary === undefined ? [] : [canaryOf(canary)],
    facts: round.map((h, i) => factOf(h, `r${i}`, i + 1)),
    personas: [...TENANTS].map(([handle, { tenantRef }]) => ({
      ...{ handle, tenantRef, role: 'member' },
    })),
    claims: {
      ...{ probe: `r${round.length - 1}`, anonControls: [], transcript: null },
      controls: round.slice(0, -1).map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)]))
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const { responseHeaders, responseBody } = facts.get(`x${wireSeq}`)!
    const row = {
      ...{ origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path, status: h.status },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({ ...row, responseHeaders, responseBody })
    assert.ok(wire !== null)
    const position = { id: `x${wireSeq}`, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
    return { ...wire, ...position, ...row, status: h.status }
  })
  const observedDenials = siblingFactIndexOf({
    ...{ rows, routes: ROUTES, personas: TENANTS, flips: authorityFlipReader(rows) },
    readExchange: id => facts.get(id) ?? null,
  })(lead)
  const input = { lead, snapshot, observedDenials }
  const doc = defenseCaseDocOf({
    ...{ ...input, secrets: [] },
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  return {
    ...{ doc, text: projectDefenseCaseFile(doc), span: spanClaimProbeOf(doc) },
    ...{
      keys: shownDenialKeysOf(input),
      ranked: probeObjectSiblingDenied(observedDenials, snapshot, lead),
    },
  }
}

const REDIRECT_PAGE =
  '<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=\'/dashboard\'" />' +
  '<title>Redirecting to /dashboard</title></head><body>Redirecting to <a href="/dashboard">/dashboard</a>.</body></html>'
const AWAY: Hit = {
  ...{ who: ACTOR, path: RECORD, status: 302, location: '/dashboard', body: REDIRECT_PAGE },
}
const PEER: Hit = { who: OWNER, path: RECORD, status: 200, body: SERVED }

describe('1. a redirect away from the probed object', () => {
  test('TP: beside a peer served by the identical request it is shown, ranked and fact-checked', () => {
    const { doc, text, span, keys, ranked } = shownOf([AWAY, PEER])
    const [denial, ...more] = doc.observedDenials
    assert.ok(denial?.outcome === 'redirected' && more.length === 0)
    assert.deepEqual(
      [denial.scope, denial.refusedParty, denial.refused.status, denial.location],
      ['same_object', 'self', 302, '/dashboard'],
    )
    assert.match(text, /^redirect refusals \(host-recorded wire/m)
    assert.match(text, /path="\/records\/5" status=302 location="\/dashboard" refused_party=self$/m)
    assert.deepEqual(span?.probedObjectDenials, doc.observedDenials)
    assert.deepEqual(span?.probedObjectNotFound, [])
    assert.deepEqual([keys.length, ranked], [1, true])
  })

  test('TP: the application root and an absolute same-origin URL are pages elsewhere too', () => {
    for (const location of ['/', `${ORIGIN}/dashboard`])
      assert.equal(shownOf([{ ...AWAY, location, body: '' }, PEER]).doc.observedDenials.length, 1)
  })

  test('CLEAN: every redirect that may mean something else stays out', () => {
    const to = (location: string): readonly Hit[] => [{ ...AWAY, location, body: '' }, PEER]
    const answers = (body: string): readonly Hit[] => [{ ...AWAY, body }, PEER]
    const cases: readonly (readonly [string, readonly Hit[]])[] = [
      ...['/login', '/signin', '/auth/login', '/en/login', `/login?next=${RECORD}`].map(
        location => [location, to(location)] as const,
      ),
      ...[RECORD, `${RECORD}/`, `${RECORD}/view`, `/en${RECORD}`, `/home?back=${RECORD}`].map(
        location => [`the object itself: ${location}`, to(location)] as const,
      ),
      ['a file host', to('https://files.test/a')],
      ['no target', [{ ...AWAY, location: undefined }, PEER] as unknown as readonly Hit[]],
      ['the page rendered behind the redirect', answers(SERVED)],
      ['one served value in the redirect page', answers('<p>Quarterly plan</p>')],
      ['nobody was served', [AWAY]],
      ['only another query was served', [AWAY, { ...PEER, path: `${RECORD}?full=1` }]],
      ['the actor itself was served it too', [AWAY, PEER, { ...PEER, who: ACTOR }]],
      ['a signed-out caller lands there too', [{ ...AWAY, who: null }, AWAY, PEER]],
      ['another object', [AWAY, PEER].map(h => ({ ...h, path: '/records/6' }))],
      ['a form post that worked', [AWAY, PEER].map(h => ({ ...h, method: 'POST' }))],
      ['another redirect status', [{ ...AWAY, status: 307 }, PEER]],
    ]
    for (const [name, hits] of cases) {
      const { doc, ranked } = shownOf(hits)
      assert.deepEqual([doc.observedDenials, ranked], [[], false], name)
    }
  })

  test('CLEAN: a redirect that carries a planted value, in its body or its target, withheld nothing', () => {
    const canary = 'cnry-7f3a91'
    for (const patch of [
      { body: `<p>${canary}</p>` },
      { location: `/dashboard?t=${canary}`, body: '' },
    ])
      assert.deepEqual(shownOf([{ ...AWAY, ...patch }, PEER], { canary }).doc.observedDenials, [])
  })
})

const list = (query: string, who = ACTOR, status = 403): Hit => ({
  ...{ who, path: `/records?${query}`, status },
})
/** The probe reads the record itself, so its own answer states the owner. */
const DETAIL: Case = { round: [{ ...READ_PROBE, path: RECORD }], template: '/records/{id}' }
const pathsOf = ({ doc }: ReturnType<typeof shownOf>): string[] =>
  doc.observedDenials.map(d => `${d.scope} ${d.refused.path}`).toSorted()

describe('2. a refused listing filtered by the pre-write owner of the probed record', () => {
  test('TP: it is shown without any served peer', () => {
    const shown = shownOf([list('user=1')], DETAIL)
    assert.deepEqual(pathsOf(shown), ['owner_query /records?user=1'])
    assert.equal(shown.doc.observedDenials[0]!.served, 'none')
    assert.match(shown.text, /^owner-filtered refusals \(host-recorded wire/m)
  })

  test('TP: a probe of a sub-route reads the owner off an earlier answer for the record', () => {
    const read: Hit = { who: OWNER, path: RECORD, status: 200, body: SERVED }
    const round = [read, { ...READ_PROBE, body: 'a,b' }]
    assert.deepEqual(pathsOf(shownOf([list('user=1')], { round })), ['owner_query /records?user=1'])
    assert.deepEqual(pathsOf(shownOf([list('user=1')], { round: round.slice(1) })), [])
  })

  test("TP: an earlier refusal of another user's rows never hides it, alone or paired", () => {
    assert.deepEqual(pathsOf(shownOf([list('user=5'), list('user=1')], DETAIL)), [
      'owner_query /records?user=1',
    ])
    const served = ['user=5', 'user=1'].map(query => ({ ...list(query, OWNER, 200), body: '[]' }))
    const paired = shownOf([list('user=5'), list('user=1'), ...served], DETAIL)
    assert.deepEqual(pathsOf(paired), [
      'collection_or_role /records?user=5',
      'owner_query /records?user=1',
    ])
    assert.equal(paired.keys.length, 2)
  })

  test('CLEAN: any other refused filter stays out', () => {
    for (const query of ['user=5', 'page=1', 'project=1', 'user=1&user=5'])
      assert.deepEqual(pathsOf(shownOf([list(query)], DETAIL)), [], query)
    assert.deepEqual(pathsOf(shownOf([list('user=1', ACTOR, 401)], DETAIL)), [], 'a lapsed session')
    assert.deepEqual(pathsOf(shownOf([list('user=1', OWNER)], DETAIL)), [], 'another persona')
    const passing = [list('user=1'), { ...list('user=1', ACTOR, 200), body: '[]' }]
    assert.deepEqual(pathsOf(shownOf(passing, DETAIL)), [], 'a passing refusal')
  })

  test('a bare scalar counts only when it is the recorded id of a persona, and the only such field', () => {
    const me: Hit = { who: OWNER, path: '/me', status: 200, body: `{"id":1,"login":"${OWNER}"}` }
    const probe = (body: string): Case => ({
      ...{ round: [{ ...READ_PROBE, path: RECORD, body }], template: '/records/{id}' },
    })
    const bare = probe('{"id":5,"user":1,"visible":3}')
    assert.deepEqual(pathsOf(shownOf([me, list('user=1')], bare)), ['owner_query /records?user=1'])
    assert.deepEqual(pathsOf(shownOf([list('user=1')], bare)), [])
    const twice = probe('{"id":5,"user":1,"visible":1}')
    assert.deepEqual(pathsOf(shownOf([me, list('visible=1')], twice)), [])
  })
})

describe('3. a write case names the owner the record had before the write', () => {
  const BEFORE: Hit = { who: OWNER, path: RECORD, status: 200, body: SERVED }
  const MOVED = '{"id":5,"user":{"id":2}}'
  const WRITE: Hit = { who: ACTOR, path: RECORD, status: 200, method: 'PATCH', body: MOVED }
  const template = '/records/{id}'
  const ownerOf = (round: readonly Hit[]) => shownOf([], { round, template }).doc.preWriteOwner

  test("TP: the owner comes from before the write, never from the write's own answer", () => {
    const { doc, text } = shownOf([list('user=2'), list('user=1')], {
      ...{ round: [BEFORE, WRITE], template },
    })
    assert.deepEqual(doc.preWriteOwner, {
      ...{ exchangeId: 'x1', references: [{ name: 'user', value: '1' }] },
    })
    assert.match(
      text,
      /^probed record before this write \(host-recorded, exchange x1\): user="1"$/m,
    )
    assert.deepEqual(
      doc.observedDenials.map(d => d.refused.path),
      ['/records?user=1'],
    )
  })

  test('TP: the answer of the create that set the record up states it too', () => {
    const created = { ...BEFORE, path: '/records', method: 'POST', status: 201 }
    assert.notEqual(ownerOf([created, WRITE]), 'none')
  })

  test('CLEAN: nothing is stated for a read, an unknown owner, another record or a later move', () => {
    assert.equal(shownOf([]).doc.preWriteOwner, 'none')
    assert.equal(ownerOf([WRITE]), 'none')
    assert.equal(ownerOf([{ ...BEFORE, path: '/records/6' }, WRITE]), 'none')
    const move: Hit = { who: OWNER, path: `${RECORD}/notes`, status: 204, method: 'POST' }
    assert.equal(ownerOf([BEFORE, move, WRITE]), 'none')
  })
})

const UNASSIGNED =
  'export const canOpen = (u, r) => r.groups.length === 0 || r.groups.includes(u.group)'
const EXCLUDES_OWNER = "export const canOpenOwner = (u, owner) => owner.role === 'regular'"
const OPEN_OWNER = 'export const canOpenOwner = (u, owner) => u.active && owner.active'
const NONE_RESTRICTS = 'relied_on_no_sibling_restricts'

describe('4. an acquittal under a no-group rule', () => {
  /** Closes one real run through the production binder; the loopback model submits `replies` in order. */
  async function reviewed(
    t: TestContext,
    lines: readonly string[],
    replies: readonly ReturnType<typeof verdict>[],
  ) {
    const s = await closeScan(t)
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), `${lines.join('\n')}\n`)
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'policy'], { stdio: 'ignore' })
    s.seal(stripped())
    const { bodies, profile } = await modelServer(
      t,
      replies.map(reply => {
        assert.ok(reply.kind === 'submitted')
        const args = reply.args as Record<string, unknown>
        return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
      }),
    )
    await close(s, liveBinder(profile))
    const [abstained] = s.abstained()
    return {
      asked: bodies.filter(body => body.includes('held (unassigned_record_rule)')).length,
      ...{ requests: bodies.length, last: bodies.at(-1)!, reason: abstained?.detail?.reason },
    }
  }
  const acquits = (rule: string | undefined, cited: readonly number[]) =>
    verdict({
      ...(rule === undefined ? {} : { unassignedRecordRule: rule }),
      citations: cited.map(line => cite(line, 'unguarded_path')),
    })

  test('an unread sibling helper is named once, and the acquittal repeated after it stands', async t => {
    const partial = acquits(NONE_RESTRICTS, [1])
    const r = await reviewed(t, [UNASSIGNED, OPEN_OWNER], [partial, partial, CONVICTS])
    assert.deepEqual([r.requests, r.asked, r.reason], [2, 1, 'label_intentionally_open'])
    assert.ok(r.last.includes('src/keys.js: 2'), 'the uncited line is named')
  })

  test('TP: the reviewer that finds the restricting helper then may still convict', async t => {
    const script = [acquits(NONE_RESTRICTS, [1]), CONVICTS]
    const r = await reviewed(t, [UNASSIGNED, EXCLUDES_OWNER], script)
    assert.ok(r.asked >= 1)
    assert.notEqual(r.reason, 'label_intentionally_open')
  })

  test('an answer that contradicts the acquittal is asked about once, then stands', async t => {
    const own = acquits('relied_on_sibling_restricts', [1, 2])
    const r = await reviewed(t, [UNASSIGNED, EXCLUDES_OWNER], [own, own, CONVICTS])
    assert.deepEqual([r.requests, r.asked, r.reason], [2, 1, 'label_intentionally_open'])
  })

  test('CLEAN: a uniformly open policy cited whole, or no such rule, acquits at once', async t => {
    for (const reply of [
      acquits(NONE_RESTRICTS, [1, 2]),
      acquits('not_relied_on', [1]),
      acquits(undefined, [1]),
    ]) {
      const r = await reviewed(t, [UNASSIGNED, OPEN_OWNER], [reply, CONVICTS])
      assert.deepEqual([r.requests, r.asked, r.reason], [1, 0, 'label_intentionally_open'])
    }
  })

  test('the answer is offered to access-control reviews alone, and an unknown one is rejected', () => {
    const labels = [
      ...(['INTENTIONALLY_OPEN_OR_UNSPECIFIED', 'EXPLICIT_RESTRICTION_VIOLATED'] as const),
      'INSUFFICIENT_EVIDENCE' as const,
    ] as const
    const requiredOf = (scope: 'access_control' | 'not_access_control') =>
      submitVerdictTool({ labels, scope }).parameters.required as readonly string[]
    assert.ok(requiredOf('access_control').includes('unassignedRecordRule'))
    assert.ok(!requiredOf('not_access_control').includes('unassignedRecordRule'))
    const reply = acquits('perhaps', [1])
    assert.ok(reply.kind === 'submitted')
    const operation = { kind: 'decoded', effect: 'read' } as const
    const decoded = decodeSubmitVerdict(reply.args, { labels, scope: 'access_control', operation })
    assert.ok(decoded.kind === 'malformed')
    assert.equal(decoded.reason, 'unassigned_record_rule_not_offered')
  })
})
