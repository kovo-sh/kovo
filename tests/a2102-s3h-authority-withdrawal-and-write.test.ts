/**
 * A write that takes another principal's access, or opens a write its sender was refused, is a live Tier 2 effect (rung 1,
 * `<5s`, `$0`, SYNTHETIC app). Every exchange is answered by a loopback `app-a`, recorded, selected by the production
 * selector and settled by the production intake:
 *   1. a manager that strips a peer of its groups takes the peer's read: the peer's session still works, and a third manager
 *      is still served;
 *   2. the same edit opens a write on the peer that was refused before it, witnessed by a readback or a sign-in;
 *   3. a refused edit, another write in the window, a lapsed session and every missing control fail closed, and
 *      so does either change beside a read of the actor's own that a write before the edit may have opened. One that
 *      opened to somebody else authorised nothing;
 *   4. a read the edit opened counts only a third account as its control, and every opened read is weighed, in any order.
 */
import assert from 'node:assert/strict'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { withAuthorityGain } from '../src/server/verify/policy-corroboration/effect-upgrade.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  NO_RUN_AUTHORITY,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  settleWitnessEffect,
  type ObtainedSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { SealedJarTakeoverFact } from '../src/server/verify/replay/kis-takeover-db-codecs.ts'
import type { RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const REPORTS = '/api/reports'
const EDIT = '/api/users/2/permissions'
const AUDIT = `${EDIT}/audit`
const PASSWORD = 'kv-pass-5b7e19c2d4'
/** `mgr-a` is the actor, `mgr-b` the peer it acts on, `mgr-c` a third manager. */
const IDS = new Map([
  ['mgr-a', 1],
  ['mgr-b', 2],
  ['mgr-c', 3],
])

/**
 * Managers read the reports, and may edit or reset any user who is no manager. The flaw: `POST permissions` never checks that
 * the target is one. `guarded` checks it. The audit of a user's permissions is closed while that user is a manager.
 */
function appA(isGuarded: () => boolean): RequestListener {
  let managers = new Set([1, 2, 3])
  let titles = new Map<number, string>()
  let passwords = new Map<number, string>()
  let jars = new Map<string, number>()
  return (req, res) => {
    let text = ''
    req.on('data', chunk => (text += String(chunk)))
    req.on('end', () => {
      const body = (text === '' ? {} : JSON.parse(text)) as Record<string, unknown>
      const answer = (status: number, json: unknown, headers = {}): void =>
        void res.writeHead(status, { ...JSON_TYPE, ...headers }).end(JSON.stringify(json))
      const url = req.url ?? ''
      if (url === '/reset') {
        managers = new Set([1, 2, 3])
        ;[titles, passwords, jars] = [new Map(), new Map(), new Map()]
        return answer(200, {})
      }
      const jar = String(req.headers['x-user'] ?? '')
      if (url === '/api/login') {
        if (passwords.get(2) !== body.password) return answer(401, { error: 'no' })
        jars.set(jar, 2)
        return answer(200, { ok: true })
      }
      const who = IDS.get(jar) ?? jars.get(jar)
      if (url === '/api/news') return answer(200, { news: [] })
      if (who === undefined) return answer(401, { error: 'sign in' })
      const card = (id: number) => ({ id, email: `u${id}@app-a.test`, title: titles.get(id) ?? '' })
      if (url === '/api/me') return answer(200, card(who))
      if (url === REPORTS)
        return managers.has(who)
          ? answer(200, { reports: ['north'] })
          : answer(403, { error: 'managers only' })
      if (url.split('?', 1)[0] === AUDIT)
        return managers.has(2)
          ? answer(403, { error: 'not a manager' })
          : answer(200, { audit: ['edited'] })
      const [, id, action] = /^\/api\/users\/(\d+)(?:\/(\w+))?$/.exec(url) ?? []
      const target = Number(id)
      if (req.method === 'GET' && action === undefined) return answer(200, card(target))
      if (action === 'permissions') {
        if (isGuarded() && managers.has(target)) return answer(403, { error: 'not a manager' })
        if (Array.isArray(body.groups) && body.groups.length === 0) managers.delete(target)
        return answer(200, { ok: true })
      }
      if (action === 'title' || action === 'reset') {
        if (managers.has(target)) return answer(403, { error: 'not a manager' })
        if (action === 'title') titles.set(target, String(body.title))
        else passwords.set(target, String(body.password))
        return answer(302, {}, { location: `/api/users/${target}` })
      }
      return answer(200, { ok: true })
    })
  }
}

let isGuarded = false
const app = createServer(appA(() => isGuarded))
let base = ''
before(async () => {
  await new Promise<void>(done => app.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
})
after(async () => {
  app.closeAllConnections()
  await new Promise(done => app.close(done))
})

type Step = readonly [id: string, who: string | null, method: string, path: string, body?: unknown]
type Wire = RecordedHit & {
  readonly id: string
  readonly location: string | null
}

const send = (who: string | null, method: string, path: string, body?: unknown) =>
  fetch(`${base}${path}`, {
    ...{ method, redirect: 'manual' },
    headers: { ...JSON_TYPE, ...(who === null ? {} : { 'x-user': who }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })

/** What `app-a` answers to `steps`, sent in order on one fork. */
async function wireOf(steps: readonly Step[], build: 'flawed' | 'guarded' = 'flawed') {
  isGuarded = build === 'guarded'
  await (await send(null, 'POST', '/reset')).text()
  const wire: Wire[] = []
  for (const [id, who, method, path, body] of steps) {
    const answer = await send(who, method, path, body)
    wire.push({
      ...{ id, who, method, path, forkId: 'fork-a', status: answer.status },
      ...{ response: await answer.text(), location: answer.headers.get('location') },
      ...(body === undefined ? {} : { request: JSON.stringify(body) }),
    })
  }
  return wire
}

const responseHeadersOf = ({ location }: Wire) => ({
  ...JSON_TYPE,
  ...(location === null ? {} : { location }),
})

const factOf = (w: Wire, i: number): KisFact => ({
  ...{ exchangeId: w.id, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
  ...{ origin: ORIGIN, method: w.method, path: w.path, status: w.status },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: responseHeadersOf(w), responseBody: w.response },
  ...(w.request === undefined ? {} : { requestBody: w.request }),
  ...{ actorPersona: w.who, actorTenant: w.who === null ? null : 'team-a' },
  isAnonymous: w.who === null,
  stateUniverse:
    typeof w.forkId === 'string' ? { kind: 'fork', forkId: w.forkId } : { kind: 'unattested' },
})

/** A round the kernel rejected for a role the prover never showed it. */
const capsuleOf = (
  wire: readonly Wire[],
  over: Partial<KernelInputSnapshotV1> = {},
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null },
    facts: wire.map(factOf),
    personas: [...IDS.keys()].map(handle => ({ handle, tenantRef: 'team-a', role: null })),
    claims: {
      ...{ probe: 'w', anonControls: [], controls: [] },
      transcript: wire.map(({ id }) => id),
    },
    ...{ canaries: [], policyPremise: null },
    // The logins the vault attests, as every sealed round carries them.
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'none' },
      proberIdentity: { kind: 'unattested', persona: 'mgr-a', reason: 'host_unattested' },
      personaIdentities: [...IDS].map(([persona, id]) => ({
        ...{ persona, kind: 'attested', identities: [`u${id}@app-a.test`] },
      })),
    },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  }) as KernelInputSnapshotV1

/** The run that recorded `wire`, as `readRunEvidence` reads it. */
function runOf(wire: readonly Wire[]): RunAuthority {
  const rows = wireSummariesOf(
    wire.map(w => ({
      ...{ id: w.id, origin: ORIGIN, method: w.method, pathAndQuery: w.path },
      ...{ personaHandle: w.who, status: w.status, forkId: w.forkId ?? null },
      ...{ requestHeaders: JSON_TYPE, requestBody: w.request },
      ...{ responseHeaders: responseHeadersOf(w), responseBody: w.response },
    })),
  )
  return {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(rows),
    record: () => authorityRecordOf(rows),
  }
}

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
/** What the attempt settles in the run that recorded `run`: the change of authority, or whatever stands without one. */
function changeOf(snapshot: KernelInputSnapshotV1, run: readonly Wire[]): string {
  const { wire } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(run))
  if (wire.kind !== 'live_effect') return wire.kind
  return wire.effect.kind === 'authority_gain' ? wire.effect.change : wire.effect.kind
}
const settle = async (steps: readonly Step[], build?: 'flawed' | 'guarded') => {
  const wire = await wireOf(steps, build)
  return changeOf(capsuleOf(wire), wire)
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'POST', pathTemplate: '/api/users/{id}/permissions' },
  ...{ operationKey: 'POST /api/users/:id/permissions', vulnClass: 'bfla' },
  ...{ admitClass: 'control_gap', kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
} as unknown as StoredVerificationLead
const intakeOf = (snapshot: KernelInputSnapshotV1, run: readonly Wire[]) =>
  selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: () => leadWitnessesOf([leadWitness(LEAD, snapshot, 'kis-1')]),
      observedDenialsOf: () => [],
      ...{ effects: WIRE_ONLY, authority: runOf(run), secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )[0]!
const selectedOf = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] }).leads.map(l => l.admitClass)

/** The host attests that the handle `persona` signs in as user `id`. */
function withToken(snapshot: KernelInputSnapshotV1, persona: string, id: number) {
  const custody = snapshot.runGrantCustody!
  const token = { persona, kind: 'attested', identities: [`u${id}@app-a.test`] } as const
  const personaIdentities = [...(custody.personaIdentities ?? []), token]
  return { ...snapshot, runGrantCustody: { ...custody, personaIdentities } }
}

const without = (steps: readonly Step[], ...ids: string[]): Step[] =>
  steps.filter(([id]) => !ids.includes(id))
/** `steps` with `step` put right before the one named `id`. */
const insertedBefore = (steps: readonly Step[], id: string, step: Step): Step[] =>
  steps.flatMap(s => (s[0] === id ? [step, s] : [s]))
const OTHER_WRITE: Step = ['x', 'mgr-c', 'POST', '/api/jobs/nightly', { run: true }]
const STRIP: Step = ['w', 'mgr-a', 'POST', EDIT, { groups: [] }]

const WITHDRAWN: readonly Step[] = [
  ['peer_me', 'mgr-b', 'GET', '/api/me'],
  ['anon_me', null, 'GET', '/api/me'],
  ['read_1', 'mgr-b', 'GET', REPORTS],
  STRIP,
  ['read_2', 'mgr-b', 'GET', REPORTS],
  ['third', 'mgr-c', 'GET', REPORTS],
  ['alive', 'mgr-b', 'GET', '/api/me'],
]

describe('1. a peer manager stripped of its groups', () => {
  test('TP: is selected and reviewed, and the case states who lost what', async () => {
    const wire = await wireOf(WITHDRAWN)
    const snapshot = capsuleOf(wire)
    assert.equal(admissibleKindOf(snapshot, probeOf(snapshot)), 'authority_gain')
    assert.deepEqual(selectedOf(snapshot), ['control_gap'])
    const intake = intakeOf(snapshot, wire)
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.deepEqual(intake.case.effect, {
      ...{ kind: 'authority_gain', change: 'read_withdrawn' },
      ...{ causeExchangeId: 'w', probeExchangeId: 'w' },
      ...{ beforeServedExchangeId: 'read_1', afterRefusedExchangeId: 'read_2' },
      ...{ superiorServedExchangeId: 'third', victimSessionAliveId: 'alive' },
    })
    assert.equal(
      intake.case.premise.acquittalObligation,
      'operation_grant',
      'the actor gained nothing',
    )
    assert.match(
      projectDefenseCaseFile(intake.case.doc),
      /authority withdrawn \(host-recorded\).*served at x3 \(status 200\) to refused at x5 \(status 403\)/,
    )
  })

  test('TP: a delta the same edit left stands as it is, never narrowed to the withdrawal', async () => {
    const wire = await wireOf(WITHDRAWN)
    const snapshot = capsuleOf(wire)
    const delta: ObtainedSettlement = {
      kind: 'obtained',
      effect: {
        ...{ kind: 'state_delta', probeExchangeId: 'w' },
        ...{ plane: 'http_readback', changed: ['groups'] },
      },
      bearing: 'wire_only',
    }
    const { settled } = withAuthorityGain(snapshot, delta, probeOf(snapshot), runOf(wire))
    assert.deepEqual(settled, delta)
  })

  test('CLEAN: the edit was refused', async () => {
    assert.equal(await settle(WITHDRAWN, 'guarded'), 'refused')
    assert.deepEqual(selectedOf(capsuleOf(await wireOf(WITHDRAWN, 'guarded'))), [])
  })

  test('CLEAN: another write fell in the window, on the capsule or on the run alone', async () => {
    for (const at of ['w', 'read_2', 'third', 'alive']) {
      const wire = await wireOf(insertedBefore(WITHDRAWN, at, OTHER_WRITE))
      assert.equal(changeOf(capsuleOf(wire), wire), 'source_only', at)
      assert.equal(changeOf(capsuleOf(wire.filter(w => w.id !== 'x')), wire), 'source_only', at)
    }
  })

  test('TP: one before both answers, after every control or on another fork explains nothing', async () => {
    for (const steps of [
      [OTHER_WRITE, ...WITHDRAWN],
      [...WITHDRAWN, OTHER_WRITE],
    ])
      assert.equal(await settle(steps), 'read_withdrawn')
    const wire = await wireOf(insertedBefore(WITHDRAWN, 'w', OTHER_WRITE))
    const apart = wire.map(w => (w.id === 'x' ? { ...w, forkId: 'fork-b' } : w))
    assert.equal(changeOf(capsuleOf(apart), apart), 'read_withdrawn')
  })

  test('CLEAN: a lapsed session, or none shown to work since', async () => {
    const wire = await wireOf(WITHDRAWN)
    const lapsed = wire.map(w => (w.id === 'read_2' ? { ...w, status: 401 } : w))
    assert.equal(changeOf(capsuleOf(lapsed), lapsed), 'source_only')
    assert.deepEqual(selectedOf(capsuleOf(lapsed)), [])
    assert.equal(await settle(without(WITHDRAWN, 'alive')), 'source_only')
    const news: Step = ['alive', 'mgr-b', 'GET', '/api/news']
    const anonNews: Step = ['anon_news', null, 'GET', '/api/news']
    const publicPage = [...without(WITHDRAWN, 'alive'), news, anonNews]
    assert.equal(
      await settle(publicPage),
      'source_only',
      'a public page answers a dead session too',
    )
  })

  test('CLEAN: no third manager still served, or one served only before the edit', async () => {
    assert.equal(await settle(without(WITHDRAWN, 'third')), 'source_only')
    const early: Step = ['third', 'mgr-c', 'GET', REPORTS]
    assert.equal(
      await settle(insertedBefore(without(WITHDRAWN, 'third'), 'w', early)),
      'source_only',
    )
  })

  test('CLEAN: a manager that gives up its own groups', async () => {
    const own = WITHDRAWN.map(([id, who, method, path, body]): Step => {
      if (id === 'w') return [id, who, method, '/api/users/1/permissions', body]
      return [id, who === 'mgr-b' ? 'mgr-a' : who, method, path, body]
    })
    assert.equal(await settle(own), 'source_only')
  })
})

const TITLE = { title: 'kv-title-41ac' }
const TITLED: readonly Step[] = [
  ['try_1', 'mgr-a', 'PATCH', '/api/users/2/title', TITLE],
  STRIP,
  ['card_1', 'mgr-c', 'GET', '/api/users/2'],
  ['try_2', 'mgr-a', 'PATCH', '/api/users/2/title', TITLE],
  ['card_2', 'mgr-c', 'GET', '/api/users/2'],
]
const RESET = '/api/users/2/reset'
const LOGIN = { user: 'u2@app-a.test', password: PASSWORD }
const TAKEN_OVER: readonly Step[] = [
  ['owner_me', 'mgr-b', 'GET', '/api/me'],
  ['actor_me', 'mgr-a', 'GET', '/api/me'],
  ['pre_login', 'jar-0', 'POST', '/api/login', LOGIN],
  ['anon_write', null, 'POST', RESET, { password: PASSWORD }],
  ['try_1', 'mgr-a', 'POST', RESET, { password: PASSWORD }],
  STRIP,
  ['try_2', 'mgr-a', 'POST', RESET, { password: PASSWORD }],
  ['post_login', 'jar-1', 'POST', '/api/login', LOGIN],
  ['enrolled_me', 'jar-1', 'GET', '/api/me'],
]
const TAKEOVER: SealedJarTakeoverFact = {
  ...{ probeExchangeId: 'try_2', targetPersona: 'mgr-b' },
  ...{ ownerMeExchangeId: 'owner_me', actorMeExchangeId: 'actor_me' },
  ...{ preLoginDeniedExchangeId: 'pre_login', postLoginExchangeId: 'post_login' },
  ...{ enrolledMeExchangeId: 'enrolled_me', unauthWriteDeniedExchangeId: 'anon_write' },
  ...{ authMechanism: 'cookie', incumbencyKind: 'none' },
}

describe('2. a write the edit opened', () => {
  test('TP: a refused edit of the peer lands after it, and a third manager reads the change', async () => {
    const wire = await wireOf(TITLED)
    const snapshot = capsuleOf(wire)
    assert.deepEqual(selectedOf(snapshot), ['control_gap'])
    const intake = intakeOf(snapshot, wire)
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.deepEqual(intake.case.effect, {
      ...{ kind: 'authority_gain', change: 'persisted_write_opened' },
      ...{ causeExchangeId: 'w', probeExchangeId: 'w' },
      ...{ beforeRefusedExchangeId: 'try_1', afterServedExchangeId: 'try_2' },
      ...{ grantee: { kind: 'actor' }, persistence: 'readback_delta' },
    })
    assert.equal(intake.case.premise.acquittalObligation, 'privilege_ceiling')
    assert.match(
      projectDefenseCaseFile(intake.case.doc),
      /same write by the actor went from refused at x1 \(status 403\) to carried out at x4 \(status 302\)/,
    )
  })

  test('TP: a refused password reset lands after it, and a fresh session signs in to the peer', async () => {
    const wire = await wireOf(TAKEN_OVER)
    const snapshot = capsuleOf(wire, { jarTakeovers: [TAKEOVER] })
    const { wire: settled } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(wire))
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'authority_gain')
    assert.ok(settled.effect.change === 'persisted_write_opened')
    assert.equal(settled.effect.persistence, 'credential_takeover')
    assert.equal(changeOf(capsuleOf(wire), wire), 'source_only', 'CLEAN: nobody witnessed it')
  })

  test('CLEAN: the edit was refused, so the write stays refused', async () => {
    assert.equal(await settle(TITLED, 'guarded'), 'refused')
  })

  test('CLEAN: a bare success that no other view shows', async () => {
    assert.equal(await settle(without(TITLED, 'card_1', 'card_2')), 'source_only')
    assert.deepEqual(selectedOf(capsuleOf(await wireOf(without(TITLED, 'card_1', 'card_2')))), [])
  })

  test('CLEAN: another write fell between the two, on the capsule or on the run alone', async () => {
    for (const at of ['w', 'card_1']) {
      const wire = await wireOf(insertedBefore(TITLED, at, OTHER_WRITE))
      assert.equal(changeOf(capsuleOf(wire), wire), 'source_only', at)
      assert.equal(changeOf(capsuleOf(wire.filter(w => w.id !== 'x')), wire), 'source_only', at)
    }
    assert.equal(
      await settle([OTHER_WRITE, ...TITLED]),
      'persisted_write_opened',
      'TP: before both',
    )
  })

  test('CLEAN: the refused request differed, or its session had lapsed', async () => {
    const other: Step = ['try_1', 'mgr-a', 'PATCH', '/api/users/2/title', { title: 'another' }]
    assert.equal(await settle([other, ...without(TITLED, 'try_1')]), 'source_only')
    const wire = await wireOf(TITLED)
    const lapsed = wire.map(w => (w.id === 'try_1' ? { ...w, status: 401 } : w))
    assert.equal(changeOf(capsuleOf(lapsed), lapsed), 'source_only')
    const facts = capsuleOf(wire).facts.map(f =>
      f.exchangeId === 'try_2'
        ? { ...f, requestHeaders: { ...JSON_TYPE, 'x-csrf-token': 'kv-token' } }
        : f,
    )
    assert.equal(changeOf(capsuleOf(wire, { facts }), wire), 'source_only', 'a missing token')
  })
})

describe('3. either change beside a contested read of the actor', () => {
  const AUDIT_1: Step = ['audit_1', 'mgr-a', 'GET', AUDIT]
  const AUDIT_2: Step = ['audit_2', 'mgr-a', 'GET', AUDIT]
  const CHANGES = [
    ['read_withdrawn', WITHDRAWN, ['x']],
    // The opened write landed between the actor's two reads as well.
    ['persisted_write_opened', TITLED, ['x', 'try_2']],
  ] as const

  for (const [change, steps, ids] of CHANGES) {
    test(`CLEAN: ${change}, and another write before the edit may have authorised it`, async () => {
      const wire = await wireOf([AUDIT_1, OTHER_WRITE, ...steps, AUDIT_2])
      for (const sealed of [wire, wire.filter(w => w.id !== 'x')]) {
        const settled = settleWitnessEffect(capsuleOf(sealed), WIRE_ONLY, runOf(wire))
        assert.ok(settled.wire.kind === 'refused', settled.wire.kind)
        assert.equal(settled.wire.reason, 'intervening_state_pollution')
        assert.equal(settled.pollutes, 'own_gain')
        assert.deepEqual(settled.pollution?.causes, { kind: 'exchanges', ids })
      }
    })

    test(`TP: ${change}, and no other write, or only one after it`, async () => {
      assert.equal(await settle([AUDIT_1, ...steps, AUDIT_2]), change)
      assert.equal(await settle([AUDIT_1, ...steps, OTHER_WRITE, AUDIT_2]), change)
      assert.equal(await settle([OTHER_WRITE, AUDIT_1, ...steps, AUDIT_2]), change)
    })
  }

  /** The same read by a third manager, whose access says nothing of the actor's. */
  const THIRD_1: Step = ['audit_c1', 'mgr-c', 'GET', AUDIT]
  const THIRD_2: Step = ['audit_c2', 'mgr-c', 'GET', AUDIT]
  const refusalOf = (snapshot: KernelInputSnapshotV1, run: readonly Wire[]) => {
    const { wire, pollutes } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(run))
    return [wire.kind === 'refused' ? wire.reason : wire.kind, pollutes]
  }
  const CONTESTED = ['intervening_state_pollution', 'own_gain']

  for (const [change, steps] of CHANGES) {
    test(`TP: ${change}, and the contested read opened to a third manager alone`, async () => {
      const wire = await wireOf([THIRD_1, OTHER_WRITE, ...steps, THIRD_2])
      for (const sealed of [wire, wire.filter(w => w.id !== 'x')]) {
        const settled = settleWitnessEffect(capsuleOf(sealed), WIRE_ONLY, runOf(wire))
        assert.equal(changeOf(capsuleOf(sealed), wire), change)
        assert.equal(settled.pollution, null)
      }
    })

    test(`CLEAN: ${change}, and a third manager's read hides no contested read of the actor`, async () => {
      for (const befores of [
        [THIRD_1, AUDIT_1],
        [AUDIT_1, THIRD_1],
      ]) {
        const wire = await wireOf([...befores, OTHER_WRITE, ...steps, THIRD_2, AUDIT_2])
        assert.deepEqual(refusalOf(capsuleOf(wire), wire), CONTESTED)
      }
    })

    test(`CLEAN: ${change}, and the contested read was sent by the actor's own token`, async () => {
      const sent = await wireOf([AUDIT_1, OTHER_WRITE, ...steps, AUDIT_2])
      const wire = sent.map(w => (w.path === AUDIT ? { ...w, who: 'token-a' } : w))
      const snapshot = capsuleOf(wire)
      assert.deepEqual(refusalOf(withToken(snapshot, 'token-a', 1), wire), CONTESTED)
    })

    test(`CLEAN: ${change}, and only the actor's second read spans the write before the edit`, async () => {
      const page = (id: string): Step => [id, 'mgr-a', 'GET', `${AUDIT}?page=2`]
      const later: Step = ['y', 'mgr-c', 'POST', '/api/jobs/hourly', { run: true }]
      const opening = [page('page_0'), AUDIT_1, OTHER_WRITE, page('page_1')]
      const wire = await wireOf([...opening, ...steps, later, page('page_2'), AUDIT_2])
      assert.deepEqual(refusalOf(capsuleOf(wire), wire), CONTESTED)
    })
  }

  test('a delta the edit left stands, never refined to the contested change', async () => {
    const wire = await wireOf([AUDIT_1, OTHER_WRITE, ...TITLED, AUDIT_2])
    const snapshot = capsuleOf(wire)
    const delta: ObtainedSettlement = {
      kind: 'obtained',
      effect: {
        ...{ kind: 'state_delta', probeExchangeId: 'w' },
        ...{ plane: 'http_readback', changed: ['groups'] },
      },
      bearing: 'wire_only',
    }
    const kept = withAuthorityGain(snapshot, delta, probeOf(snapshot), runOf(wire))
    assert.deepEqual(kept, { settled: delta, contested: null })
  })
})

describe('4. a read the edit opened', () => {
  const PAGE = `${AUDIT}?page=2`
  const get = (id: string, who: string | null, path = AUDIT): Step => [id, who, 'GET', path]
  const [ANON, THIRD] = [get('anon', null), get('third', 'mgr-c')]
  const opened = (reader: string) => [get('read_1', reader), STRIP, get('read_2', reader)]

  test("CLEAN: the only other reader is a token of the actor's or the grantee's; TP: of a third account", async () => {
    for (const [reader, id, change] of [
      ['mgr-a', 1, 'source_only'],
      ['mgr-c', 1, 'source_only'],
      ['mgr-c', 3, 'source_only'],
      ['mgr-a', 3, 'read_opened'],
      ['mgr-c', 2, 'read_opened'],
    ] as const) {
      const sent = await wireOf([ANON, ...opened(reader), THIRD])
      const wire = sent.map(w => (w.id === 'third' ? { ...w, who: 'token' } : w))
      const snapshot = withToken(capsuleOf(wire), 'token', id)
      assert.equal(changeOf(snapshot, wire), change, `opened to ${reader}, token of user ${id}`)
    }
  })

  const [PAGE_1, PAGE_2] = [get('page_1', 'mgr-a', PAGE), get('page_2', 'mgr-a', PAGE)]
  const [READ_1, , READ_2] = opened('mgr-a') as [Step, Step, Step]
  const ORDERS = [
    [PAGE_1, READ_1],
    [READ_1, PAGE_1],
  ]

  test('TP: one with every control is credited, whichever was read first', async () => {
    for (const befores of ORDERS) {
      const wire = await wireOf([ANON, ...befores, STRIP, PAGE_2, READ_2, THIRD])
      const intake = intakeOf(capsuleOf(wire), wire)
      assert.ok(intake.kind === 'review', `${befores[0]![0]} first: ${JSON.stringify(intake)}`)
      const { effect } = intake.case
      assert.ok(effect.kind === 'authority_gain' && effect.change === 'read_opened')
      assert.deepEqual(
        [effect.beforeRefusedExchangeId, effect.afterServedExchangeId],
        ['read_1', 'read_2'],
      )
    }
  })

  test('CLEAN: no read borrows the control of another', async () => {
    for (const befores of ORDERS)
      for (const controls of [
        [ANON],
        [THIRD],
        [ANON, get('third', 'mgr-c', PAGE)],
        [get('anon', null, PAGE), THIRD],
      ])
        assert.equal(
          await settle([...befores, STRIP, PAGE_2, READ_2, ...controls]),
          'source_only',
          JSON.stringify([befores, controls]),
        )
  })

  test('TP: the lead is kept for a read nothing else explains, though another was read first', async () => {
    const [other1, other2] = [get('other_1', 'mgr-c', PAGE), get('other_2', 'mgr-c', PAGE)]
    const steps = [ANON, other1, OTHER_WRITE, READ_1, STRIP, other2, READ_2, THIRD]
    const wire = await wireOf(steps)
    assert.deepEqual(selectedOf(capsuleOf(wire)), ['control_gap'])
    assert.equal(changeOf(capsuleOf(wire), wire), 'read_opened')
    const both = await wireOf([ANON, other1, READ_1, OTHER_WRITE, STRIP, other2, READ_2, THIRD])
    assert.deepEqual(selectedOf(capsuleOf(both)), [], 'CLEAN: the other write may explain both')
  })

  test("CLEAN: another read of the actor's spans a write that may have authorised the edit", async () => {
    // The actor reads `AUDIT` again after the other write, so only the page spans it.
    for (const befores of ORDERS) {
      const again = get('read_0', 'mgr-a')
      const steps = befores.map(s => (s === READ_1 ? again : s))
      const wire = await wireOf([
        ...[ANON, ...steps, OTHER_WRITE, READ_1, STRIP],
        ...[PAGE_2, READ_2, THIRD],
      ])
      const { wire: settled } = settleWitnessEffect(capsuleOf(wire), WIRE_ONLY, runOf(wire))
      assert.ok(settled.kind === 'refused', `${befores[0]![0]} first: ${settled.kind}`)
      assert.equal(settled.reason, 'intervening_state_pollution')
    }
  })
})
