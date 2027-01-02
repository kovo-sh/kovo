/**
 * Rung-1 (<5s, $0, no network): what the run recorded beside a probe and a blind reviewer is shown of it.
 *   - denials: a baseline refusal on one fork pairs with a serve on the live target, unless that persona's authority on the
 *     route flipped in the run. The actor's own refusals show under one structural scope each; a peer's only on the very
 *     probed object;
 *   - identity: what the application answered the actor on reads that name no object, raw but redacted, without a persona
 *     handle, a config role or a verdict;
 *   - the span-claim check reads exactly the same facts, and a changed identity answer reopens an acquittal.
 * The last tests close a real run over a real store.
 */
import { POLICY_DISCLAIMER_SYSTEM_PROMPT } from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import type { AttorneyBrief } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { WithholdsPriorJudgment } from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  shownDenialKeysOf,
  type CaseIdentityRead,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  rowStateUniverseOf,
  withRowUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const PEER = 'principal_c'
const TASK = '/projects/7/tasks/99'
const LEAD = { origin: ORIGIN, method: 'GET', pathTemplate: '/projects/{projectId}/tasks/{taskId}' }
const TENANTS = new Map([ACTOR, OWNER, PEER].map(handle => [handle, { tenantRef: 'tenant-a' }]))
const ROUTES = [
  LEAD.pathTemplate,
  ...['/projects/{projectId}/tasks/{taskId}/history', '/projects/{projectId}', '/owners/{ownerId}'],
  ...['/tasks/{taskId}', '/tasks', '/invoices', '/admin/settings', '/me'],
]

interface Hit {
  readonly who: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly method?: string
  readonly forkId?: string | null
}
const hit = (who: string, path: string, status: number, over: Partial<Hit> = {}): Hit => ({
  ...{ who, path, status },
  ...over,
})
/** The actor refused `path`, the owner served it. */
const refusedTo = (who: string, path: string, status: number): readonly Hit[] => [
  hit(who, path, status),
  hit(OWNER, path, 200),
]

const factOf = (h: Hit, exchangeId: string): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: h.method ?? 'GET', status: h.status },
  ...{ path: h.path, actorPersona: h.who, actorTenant: null, responseHeaders: {} },
  responseBody: typeof h.body === 'string' ? h.body : JSON.stringify(h.body ?? { ok: true }),
})

function capsule(probe: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  return {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'withheld_code', failedStage: null, canaries: [], policyPremise: null },
    facts: [
      {
        ...factOf(hit(ACTOR, TASK, 200, { body: { id: 99, ownerId: 41, count: 5 } }), 'p'),
        ...{ seq: 1, actorTenant: 'tenant-a', stateUniverse: { kind: 'canonical' } },
        ...probe,
      },
    ],
    personas: [...TENANTS].map(([handle, { tenantRef }]) => ({
      ...{ handle, tenantRef, role: 'configured-rank-9' },
    })),
    claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'withheld reason' },
  }
}

/** The run's sibling facts through the production index and flip reader. */
function factsOf(hits: readonly Hit[]) {
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`)]))
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const id = `x${wireSeq}`
    const { responseBody, responseHeaders } = facts.get(id)!
    const row = {
      ...{ origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path, status: h.status },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({ ...row, responseBody, responseHeaders })
    assert.ok(wire !== null)
    const forkId = h.forkId === undefined ? CANONICAL_UNIVERSE : h.forkId
    return { ...wire, ...{ id, wireSeq, forkId, finalOrigin: null }, ...row, status: h.status }
  })
  const forkOf = new Map(rows.map(r => [r.id, r.forkId]))
  return siblingFactIndexOf({
    identities: new Map(),
    rows,
    routes: ROUTES.map(pathTemplate => ({ origin: ORIGIN, method: 'GET', pathTemplate })),
    personas: TENANTS,
    flips: authorityFlipReader(rows),
    readExchange: id => withRowUniverse(facts.get(id)!, () => forkOf.get(id)),
  })(LEAD)
}

const SECRET = 'operator-held-value-77'
function shownOf(hits: readonly Hit[], snapshot = capsule()) {
  const input = { lead: LEAD, snapshot, observedDenials: factsOf(hits) }
  const doc = defenseCaseDocOf({
    ...input,
    secrets: [{ value: SECRET, placeholder: '[REDACTED:operator]' }],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  const span = spanClaimProbeOf(doc)
  assert.ok(span !== null)
  return {
    ...{ doc, span, text: projectDefenseCaseFile(doc), keys: shownDenialKeysOf(input) },
    denials: doc.observedDenials
      .map(d => `${d.operation} ${d.refused.status} ${d.refusedParty} ${d.scope}`)
      .sort(),
  }
}

describe('baseline denials across universes', () => {
  const HISTORY = `${TASK}/history`
  const refused = (forkId: string | null): Hit => hit(ACTOR, HISTORY, 403, { forkId })
  const served = (forkId: string | null): Hit => hit(OWNER, HISTORY, 200, { forkId })

  test('TP: a refusal on one universe pairs with a serve on another, beside a probe of a third', () => {
    for (const [a, b] of [
      ['f1', CANONICAL_UNIVERSE],
      [CANONICAL_UNIVERSE, 'f1'],
      ['f1', 'f2'],
    ] as const)
      for (const universe of [CANONICAL_UNIVERSE, 'f3'] as const) {
        const snapshot = capsule({ stateUniverse: rowStateUniverseOf(universe) })
        const { denials, keys, text } = shownOf([refused(a), served(b)], snapshot)
        assert.equal(denials.length, 1, `${a} / ${b} / ${universe}`)
        assert.equal(keys.length, 1)
        assert.ok(!/fork|universe|canonical/.test(text), 'where it ran is never projected')
      }
  })

  test('TP: a refusal recorded before the write that flipped it still stands; CLEAN: one after it does not', () => {
    const write = hit(OWNER, '/tasks', 201, { method: 'POST', forkId: 'f1' })
    const granted = hit(ACTOR, HISTORY, 200, { forkId: 'f1' })
    const baseline = [refused(CANONICAL_UNIVERSE), served(CANONICAL_UNIVERSE)]
    assert.equal(shownOf([...baseline, write]).denials.length, 1, 'a write alone flips nothing')
    assert.equal(shownOf([...baseline, write, granted]).denials.length, 1)
    // The owner lost the record across a write of the same universe: what it answers from then on is no baseline.
    const revoked = [
      hit(ACTOR, HISTORY, 200, { forkId: 'f1' }),
      write,
      hit(ACTOR, HISTORY, 403, { forkId: 'f1' }),
      hit(OWNER, HISTORY, 200, { forkId: 'f1' }),
    ]
    assert.deepEqual(shownOf(revoked).denials, [])
    // Another persona's flip is not this actor's.
    const other = [PEER].flatMap(who => [
      hit(who, HISTORY, 403, { forkId: 'f1' }),
      write,
      hit(who, HISTORY, 200, { forkId: 'f1' }),
    ])
    const parties = shownOf([...baseline, ...other]).doc.observedDenials.map(d => d.refusedParty)
    assert.equal(
      new Set(parties).size,
      2,
      'the actor and the peer were each refused before that write',
    )
    assert.equal(parties.length, 2)
  })
})

describe('an identity read beside a later flip', () => {
  const me = (forkId: string): Hit => hit(ACTOR, '/me', 200, { forkId, body: { login: ACTOR } })
  const shown = (hits: readonly Hit[]) => shownOf(hits).doc.actorIdentity.length
  const write = (forkId: string): Hit => hit(OWNER, '/tasks', 201, { method: 'POST', forkId })

  test('TP: a live GET /me outlives a flip that came later or ran on a fork; CLEAN: one after the flip is left out', () => {
    const lost = (forkId: string) => [write(forkId), hit(ACTOR, '/me', 403, { forkId })]
    const live = me(CANONICAL_UNIVERSE)
    assert.equal(shown([live]), 1)
    assert.equal(shown([live, ...lost(CANONICAL_UNIVERSE)]), 1)
    assert.equal(
      shown([live, ...lost('f1')]),
      1,
      'a fork that flipped says nothing of the live target',
    )
    assert.equal(shown([me('f1'), ...lost('f1')]), 1, 'the fork flipped after its own read')
    const refused = hit(ACTOR, '/me', 403, { forkId: CANONICAL_UNIVERSE })
    assert.equal(shown([refused, write(CANONICAL_UNIVERSE), live]), 0)
  })
})

describe('denial scopes', () => {
  test('TP: the actor itself is shown each structural class, the 404s of an object apart', () => {
    const cases: readonly (readonly [string, number, string])[] = [
      [`${TASK}/history`, 403, 'same_object'],
      [`${TASK}/history`, 404, 'same_object'],
      ['/projects/7', 403, 'parent_object'],
      ['/projects/7', 404, 'parent_object'],
      // Named by the probe's own answer: `ownerId: 41`.
      ['/owners/41', 403, 'parent_object'],
      ['/tasks?user=1', 403, 'collection_or_role'],
      ['/admin/settings', 403, 'collection_or_role'],
      // A query on a collection the probe's route does not name: the same credential, refused elsewhere.
      ['/invoices?user=1', 403, 'collection_or_role'],
    ]
    for (const [path, status, scope] of cases) {
      const { denials, doc, span, text } = shownOf(refusedTo(ACTOR, path, status))
      assert.equal(denials.length, 1, path)
      assert.ok(denials[0]!.endsWith(`${status} self ${scope}`), denials[0])
      assert.equal(text.includes('observed denials ('), scope === 'same_object' && status === 403)
      const [entries, others] =
        status === 404
          ? [span.probedObjectNotFound, span.probedObjectDenials]
          : [span.probedObjectDenials, span.probedObjectNotFound]
      assert.deepEqual([entries, others], [doc.observedDenials, []], 'the check reads the same')
    }
  })

  test('CLEAN: a 404 of an object-free route, another object and a mere shared number say nothing', () => {
    for (const [path, status] of [
      ['/tasks?user=1', 404],
      ['/admin/settings', 404],
      ['/projects/8', 403],
      ['/tasks/5', 403],
      // `count: 5` and the task's own `id: 99` name no owner.
      ['/owners/5', 403],
      ['/owners/99', 403],
    ] as const)
      assert.deepEqual(shownOf(refusedTo(ACTOR, path, status)).denials, [], `${path} ${status}`)
  })

  test('a lone refusal is shown only of a read naming nothing, and never as served to another persona', () => {
    const lone = shownOf([hit(ACTOR, '/admin/settings', 403)])
    assert.deepEqual(lone.denials, ['GET /admin/settings 403 self collection_or_role'])
    assert.equal(lone.doc.observedDenials[0]!.served, 'none')
    const others = [hit(ACTOR, '/tasks?user=1', 403), hit(OWNER, '/tasks?user=1&all=1', 200)]
    assert.deepEqual(shownOf(others).denials, [])
  })

  test('a peer is shown only on the probed object itself', () => {
    const { denials } = shownOf(
      [`${TASK}/history`, '/projects/7', '/tasks?user=1', '/admin/settings'].flatMap(path =>
        refusedTo(PEER, path, 403),
      ),
    )
    assert.equal(denials.length, 1)
    assert.ok(denials[0]!.endsWith('403 peer same_object'))
  })

  test('one denial per route, outcome and scope', () => {
    const twice = [403, 401, 404].flatMap(status => refusedTo(ACTOR, '/projects/7', status))
    assert.deepEqual(
      shownOf(twice)
        .denials.map(d => d.split(' ')[2])
        .sort(),
      ['403', '404'],
    )
  })
})

describe('actor identity reads', () => {
  const profile = (who: string, over: object = {}) =>
    hit(who, '/me', 200, { body: { login: who, tier: `${who}-tier`, ...over } })

  test('TP: the actor own profile reaches both readers, redacted, without harness config or verdicts', () => {
    const own = profile(ACTOR, { password: 'short-key-value', memo: SECRET })
    const { doc, span, text } = shownOf([own, profile(OWNER)])
    const [read, ...more] = doc.actorIdentity
    assert.ok(read !== undefined && more.length === 0)
    assert.deepEqual([read.operation, read.status, read.response.kind], ['GET /me', 200, 'full'])
    assert.deepEqual(span.actorIdentity, doc.actorIdentity)
    const files = priorExchangeBodiesOf(doc)
    const shown = `${text}\n${JSON.stringify(span)}\n${files.map(f => f.text).join('\n')}`
    assert.ok(shown.includes(`${ACTOR}-tier`), 'the raw application bytes are shown')
    assert.ok(!JSON.stringify(doc.actorIdentity).includes(`${OWNER}-tier`), 'only its own')
    const [other, ...rest] = doc.ownerIdentity
    assert.ok(other !== undefined && rest.length === 0)
    assert.match(JSON.stringify(other.response), new RegExp(`${OWNER}-tier`))
    assert.equal(other.relationToProbedObject, 'none_recorded', "another persona's is set apart")
    for (const withheld of ['short-key-value', SECRET, 'configured-rank-9', 'withheld', 'tenant-a'])
      assert.ok(!shown.includes(withheld), withheld)
    const { response: _raw, ...harness } = read
    assert.ok(!JSON.stringify(harness).includes(ACTOR), 'the harness names no persona handle')
  })

  test('a long answer is a file the case names, a short one stays in its row', () => {
    const long = shownOf([profile(ACTOR, { bio: 'b'.repeat(400) }), profile(OWNER)])
    const [file] = priorExchangeBodiesOf(long.doc)
    assert.ok(file !== undefined && file.text.includes('b'.repeat(400)))
    assert.ok(long.text.includes(`/kovo-shared/prior-exchanges/${file.name}`))
    assert.ok(!long.text.includes('b'.repeat(400)))
    const short = shownOf([hit(ACTOR, '/me', 200, { body: { n: 1 } }), profile(OWNER)])
    assert.deepEqual(priorExchangeBodiesOf(short.doc), [])
    assert.ok(short.text.includes(JSON.stringify('{"n":1}')))
  })

  test('TP: an answer stating an attested identity needs no other persona beside it', () => {
    assert.equal(shownOf([profile(ACTOR)]).doc.actorIdentity.length, 1)
    assert.equal(shownOf([hit(ACTOR, '/me', 200)]).doc.actorIdentity.length, 0)
  })

  test('TP: a top-level role listing answered differently per persona reaches the case file', () => {
    const roles = (who: string) =>
      hit(who, '/me', 200, { body: [{ id: 3, scope: `${who}-scope` }] })
    const { doc, text } = shownOf([roles(ACTOR), roles(OWNER)])
    assert.equal(doc.actorIdentity.length, 1)
    assert.match(JSON.stringify(doc.actorIdentity[0]!.response), new RegExp(`${ACTOR}-scope`))
    assert.ok(text.includes(`${ACTOR}-scope`))
  })

  test('CLEAN: a shared answer, a shared listing, an object read and a refusal are no identity', () => {
    const both = (path: string, bodyOf: (who: string) => unknown, status = 200): readonly Hit[] =>
      [ACTOR, OWNER].map(who => hit(who, path, status, { body: bodyOf(who) }))
    for (const [name, hits] of [
      ['shared', both('/me', () => ({ login: ACTOR }))],
      ['shared listing', both('/me', () => [{ login: ACTOR }, { login: OWNER }])],
      ['shared markup', both('/me', () => `<p>${ACTOR}</p>`)],
      ['object', both('/owners/41', who => ({ login: who }))],
      ['query', both('/me?user=1', who => ({ login: who }))],
      ['refusal', both('/me', who => ({ login: who }), 403)],
      ['another persona', [profile(OWNER), profile(PEER)]],
    ] as const)
      assert.deepEqual(shownOf(hits).doc.actorIdentity, [], name)
    const anonymous = capsule({ actorPersona: null, actorTenant: null, isAnonymous: true })
    assert.deepEqual(shownOf([profile(ACTOR)], anonymous).doc.actorIdentity, [])
  })

  test('the read of the probe own universe is preferred, then the live one', () => {
    const on = (forkId: string) => ({ ...profile(ACTOR, { at: forkId }), forkId })
    const pick = (universe: string, ...hits: readonly Hit[]): string => {
      const at = capsule({ stateUniverse: rowStateUniverseOf(universe) })
      const [read, ...more] = shownOf(hits, at).doc.actorIdentity
      assert.ok(read?.response.kind === 'full' && more.length === 0)
      return (JSON.parse(read.response.text) as { at: string }).at
    }
    const all = [on('f2'), on(CANONICAL_UNIVERSE), on('f1')]
    assert.equal(pick('f1', ...all), 'f1')
    assert.equal(pick('f3', ...all), CANONICAL_UNIVERSE)
    assert.equal(pick('f3', on('f2')), 'f2')
  })

  test('its acquittal keys move with an answer shown and with nothing else', () => {
    const keysOf = (...hits: readonly Hit[]) => shownOf(hits).keys
    const base = keysOf(profile(ACTOR), profile(OWNER))
    assert.equal(base.length, 2, 'the actor own one, and the other account beside it')
    assert.deepEqual(keysOf(profile(OWNER), profile(ACTOR), profile(ACTOR)), base)
    const [own, other] = base
    const [sameOwn, changed] = keysOf(profile(OWNER, { x: 1 }), profile(ACTOR))
    assert.equal(sameOwn, own, 'the answer of another account never moves the actor own key')
    assert.notEqual(changed, other)
    assert.notDeepEqual(keysOf(profile(ACTOR, { tier: 'raised' }), profile(OWNER)), base)
  })

  test('no verdict, note or hint has a place on it', () => {
    type Withheld = Pick<CaseIdentityRead, keyof WithholdsPriorJudgment & keyof CaseIdentityRead>
    const none: Withheld = {}
    // @ts-expect-error a reject code can never ride an identity read
    const leaked: Withheld = { rejectCode: 'x' }
    assert.notDeepEqual(none, leaked)
  })
})

test('the span-claim check is told how to read both facts', () => {
  const prompt = POLICY_DISCLAIMER_SYSTEM_PROMPT.replace(/\s+/g, ' ')
  assert.ok(!prompt.includes('no application role is recorded for any party'))
  for (const phrase of [
    'raw application responses that show it (an actorIdentity body',
    'collection_or_role no object',
  ])
    assert.ok(prompt.includes(phrase), phrase)
})

describe('a run closed for real', () => {
  const me = (who: string, tier: string): RecordedHit => ({
    ...{ who, status: 200, method: 'GET', path: '/api/me' },
    response: JSON.stringify({ login: who, tier }),
  })
  const ACTIVE = 'policy.review.actor_identity_reads'

  test('its profile reads reach the brief, and a changed one reopens an acquittal', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.record([me('member_a', 'basic'), me('owner_a', 'full')])
    const briefs: AttorneyBrief[] = []
    const closed = async (reads: number): Promise<number> => {
      const session = s.open()
      const { argued } = await s.closePaused(session, async brief => {
        briefs.push(brief)
        return ACQUITS
      })
      assert.equal(session.graph.trace.get(ACTIVE), reads)
      return argued.length
    }
    assert.equal(await closed(1), 1)
    assert.match(briefs[0]!.caseFile, /actor identity reads \(/)
    assert.match(briefs[0]!.caseFile, /GET \/api\/me status=200/)
    const [actorPart, otherPart, ...rest] = briefs[0]!.caseFile.split(
      'other account identity reads (',
    )
    assert.ok(actorPart!.includes('basic') && !actorPart!.includes('full\\"'))
    assert.ok(otherPart!.includes('full\\"') && !otherPart!.includes('basic') && rest.length === 0)
    assert.equal(await closed(0), 0, 'unchanged evidence is never argued again')
    s.record([{ ...me('member_a', 'x'), path: '/api/session' }])
    assert.equal(await closed(2), 1, 'a new identity read is new evidence')
  })

  test('CLEAN: with no personalized read the section and its counter stay empty', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    const shared = { ...me('x', 'y'), path: '/api/version' }
    s.record([
      { ...shared, who: 'member_a' },
      { ...shared, who: 'owner_a' },
    ])
    const session = s.open()
    let caseFile = ''
    await s.close(session, 'complete', async brief => {
      caseFile = brief.caseFile
      return ACQUITS
    })
    assert.ok(caseFile !== '' && !caseFile.includes('actor identity reads'))
    assert.equal(session.graph.trace.get(ACTIVE), 0)
  })
})
