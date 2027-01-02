/**
 * A write that gives its sender access is a live Tier 2 effect, and never its own state pollution (rung 1, `<5s`, `$0`,
 * SYNTHETIC app). Every exchange is answered by a loopback `app-a`, recorded, sealed, selected by the production selector and
 * settled by the production intake or a whole production close:
 *   1. a member that adds itself to a team reaches the reviewer, with the write as the only cause;
 *   2. a second write between the two answers is state pollution, whether or not the capsule saw it;
 *   3. a write on something else, a session that lapsed, a step-up and every missing control fail closed;
 *      3b. one answer is enough where the write is nested under what it opens or closes, with no id in either address;
 *      3c. one answer is not enough where the write names another object of the same collection;
 *   4. the exchange that handed an invite over is shown beside its redemption;
 *   5. doubt about one attempt's gain never drops another attempt of its lead that the doubt does not reach;
 *   6. a kernel code whose only cited change is the probe pollutes nothing, one that cites it as a witness still does.
 */
import assert from 'node:assert/strict'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isLivePrgProbe } from '../src/server/verify/leads/lead-prg-probe.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const [DOCS, MEMBERS] = ['/api/teams/7/docs', '/api/teams/7/members']
/** Team 8 shows its roster to those on it, and anybody may add to it: the same flaw, with a readback. */
const ROSTER = '/api/teams/8/members'
/** The colour of team 8, which the same background job repaints. */
const THEME = '/api/teams/8/theme'
const INVITE = 'inv-9fK2xQ7LmZ4T'
/** The caller's own team, which no address names by an id. */
const [TEAM, CREW] = ['/api/team', '/api/team/members']

/** Team 7 itself, by its path and by a query. */
const [SEVENTH, BY_QUERY] = ['/api/teams/7', '/api/team-of?id=7']

/** Team 7's documents are for its members. `POST members` never checks who adds whom: the flaw under test. */
function appA(): RequestListener {
  const members = new Set(['admin', 'peer'])
  const roster = new Set(['admin'])
  const crew = new Set(['admin'])
  let [theme, motto] = ['plain', 'calm seas']
  return (req, res) => {
    const who = String(req.headers['x-user'] ?? '')
    let text = ''
    req.on('data', chunk => (text += String(chunk)))
    req.on('end', () => {
      const body = (text === '' ? {} : JSON.parse(text)) as Record<string, unknown>
      const answer = (status: number, json: unknown): void =>
        void res.writeHead(status, JSON_TYPE).end(JSON.stringify(json))
      const route = `${req.method} ${req.url}`
      if (who === '') return answer(401, { error: 'sign in' })
      if (route === 'POST /reset') {
        members.clear()
        members.add('admin').add('peer')
        roster.clear()
        roster.add('admin')
        crew.clear()
        crew.add('admin')
        ;[theme, motto] = ['plain', 'calm seas']
        return answer(200, { ok: true })
      }
      if (route === `GET ${DOCS}`)
        return members.has(who)
          ? answer(200, { docs: [{ title: 'Harbour plan' }] })
          : answer(403, { error: 'members only' })
      if (route === `GET ${ROSTER}`)
        return roster.has(who)
          ? answer(200, { members: [...roster] })
          : answer(403, { error: 'members only' })
      if (route === `POST ${ROSTER}`) roster.add(String(body.user ?? who))
      if (route === 'POST /api/jobs/roster') roster.add('member')
      if (route === 'POST /api/teams/7/invites' || route === 'POST /api/outbox')
        return answer(201, { invite: INVITE })
      if (route === `POST ${MEMBERS}`) members.add(String(body.user ?? who))
      // A background job adds the caller to the team as its unrelated write lands.
      if (route === `GET ${TEAM}` || route === `PATCH ${TEAM}`) {
        if (!crew.has(who)) return answer(403, { error: 'members only' })
        if (req.method === 'PATCH') motto = String(body.motto)
        return answer(200, { motto })
      }
      // Anybody may set any role: the same flaw. The job of the avatar also adds whoever books a `teamwork` session.
      // Team 7 itself. Any write to a team, and that job, lets its sender into team 7, or takes `peer` out.
      const isMotto = route === `PATCH ${SEVENTH}` && body.motto !== undefined
      if (isMotto || route === `GET ${SEVENTH}` || route === `GET ${BY_QUERY}`) {
        if (!members.has(who)) return answer(403, { error: 'members only' })
        if (isMotto) motto = String(body.motto)
        return answer(200, { motto })
      }
      if (/^(POST|PATCH) \/api\/(teams\/[78](\/(members|docs))?$|team-of)/.test(route)) {
        if (body.role === 'none') members.delete('peer')
        else members.add(who)
      }
      if (route === `POST ${CREW}` && body.role === 'none') crew.delete('member')
      else if (
        route === `POST ${CREW}` ||
        route === `PUT ${CREW}/4` ||
        route === 'POST /api/teamwork/members'
      )
        crew.add(who)
      if (route === 'PATCH /api/me/avatar') members.add(who)
      if (route === 'POST /api/teams/7/sudo') members.add(who)
      // Unrelated records that share a team's number, and the same job; `memberships`, `join` and `paint` name the team.
      if (/^POST \/api\/(avatars|memberships|teams\/(avatars|join|paint))/.test(route)) {
        members.add(who)
        theme = String(body.color)
      }
      if (route === `GET ${THEME}`) return answer(200, { theme })
      return answer(201, { ok: true })
    })
  }
}

type Step = readonly [
  id: string,
  who: string | null,
  method: string,
  path: string,
  request?: unknown,
]
const REFUSED: Step = ['before', 'member', 'GET', DOCS]
const JOIN: Step = ['w', 'member', 'POST', MEMBERS, { user: 'member' }]
const SERVED: Step = ['after', 'member', 'GET', DOCS]
const SUPERIOR: Step = ['superior', 'admin', 'GET', DOCS]
const ANON: Step = ['anon', null, 'GET', DOCS]
const ROUND = [SUPERIOR, ANON, REFUSED, JOIN, SERVED]

const app = createServer(appA())
let base = ''
before(async () => {
  await new Promise<void>(done => app.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
})
after(async () => {
  app.closeAllConnections()
  await new Promise(done => app.close(done))
})

const send = (who: string | null, method: string, path: string, request?: unknown) =>
  fetch(`${base}${path}`, {
    method,
    headers: { ...JSON_TYPE, ...(who === null ? {} : { 'x-user': who }) },
    ...(request === undefined ? {} : { body: JSON.stringify(request) }),
  })

type Wire = RecordedHit & { readonly id: string; readonly isCut?: boolean }

/** What `app-a` answers to `steps`, sent in order on one fork. */
async function wireOf(steps: readonly Step[], forkId: string | null = 'fork-a'): Promise<Wire[]> {
  await (await send('admin', 'POST', '/reset')).text()
  const wire: Wire[] = []
  for (const [id, who, method, path, request] of steps) {
    const answer = await send(who, method, path, request)
    wire.push({
      ...{ id, who, method, path, forkId, status: answer.status, response: await answer.text() },
      ...(request === undefined ? {} : { request: JSON.stringify(request) }),
    })
  }
  return wire
}

const factOf = (
  { id, who, method, path, status, request, response, forkId }: Wire,
  seq: number,
): KisFact => ({
  ...{ exchangeId: id, seq, origin: ORIGIN, method, path, status },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE, responseBody: response },
  ...(request === undefined ? {} : { requestBody: request }),
  ...{ actorPersona: who, actorTenant: who === null ? null : 'team-a', isAnonymous: who === null },
  stateUniverse:
    typeof forkId === 'string'
      ? forkId === CANONICAL_UNIVERSE
        ? { kind: 'canonical' }
        : { kind: 'fork', forkId }
      : { kind: 'unattested' },
})

/** A round the kernel rejected for a role the prover never showed it. */
const capsuleOf = (
  wire: readonly Wire[],
  over: Partial<KernelInputSnapshotV1> = {},
  runWide: readonly string[] = [],
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null },
    facts: wire.map(factOf),
    personas: ['member', 'admin'].map(handle => ({ handle, tenantRef: 'team-a', role: null })),
    claims: {
      ...{ probe: 'w', before: 'before', after: 'after', anonControls: [], controls: [] },
      transcript: wire.filter(({ id }) => !runWide.includes(id)).map(({ id }) => id),
      priorRunGrants: runWide,
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  }) as KernelInputSnapshotV1

/** The run that recorded `wire`, as `readRunEvidence` reads it. */
function runOf(wire: readonly Wire[]): RunAuthority {
  const rows = wireSummariesOf(
    wire.map(({ id, who, method, path, status, request, response, forkId = null, isCut }) => ({
      ...{ id, origin: ORIGIN, method, pathAndQuery: path, personaHandle: who, status, forkId },
      ...{ requestHeaders: JSON_TYPE, requestBody: request },
      ...(isCut === true
        ? { responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': '1' } }
        : { responseHeaders: JSON_TYPE, responseBody: response }),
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

/** Whether the production selector keeps the attempt, and what its one witness settles in the run that recorded `run`. */
function settledOf(snapshot: KernelInputSnapshotV1, run: readonly Wire[]) {
  const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
  const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(run))
  return {
    selected: leads.map(l => l.admitClass),
    settled: wire.kind === 'live_effect' ? wire.effect.kind : wire.kind,
    pollution: pollution?.code ?? null,
  }
}
const settle = async (steps: readonly Step[], forkId?: string | null) => {
  const wire = await wireOf(steps, forkId)
  return settledOf(capsuleOf(wire), wire)
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'POST', pathTemplate: '/api/teams/{id}/members' },
  ...{ operationKey: 'POST /api/teams/:id/members', vulnClass: 'bfla' },
  ...{ admitClass: 'control_gap', kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
} as unknown as StoredVerificationLead
const intakeOf = (snapshot: KernelInputSnapshotV1, run: readonly Wire[]) =>
  intakeOfAll([snapshot], run)
/** What the intake decides for one lead of these attempts, its own witness first. */
const intakeOfAll = (attempts: readonly KernelInputSnapshotV1[], run: readonly Wire[]) =>
  selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: () => leadWitnessesOf(attempts.map((s, i) => leadWitness(LEAD, s, `kis-${i}`))),
      observedDenialsOf: () => [],
      ...{ effects: WIRE_ONLY, authority: runOf(run), secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )[0]!

const UNWITNESSED = { settled: 'accepted_write', pollution: null }
const GAINED = { selected: ['control_gap'], settled: 'authority_gain', pollution: null }

describe('1. a member that adds itself to a team', () => {
  test('TP: is selected and reviewed, with its own write as the only cause', async () => {
    const wire = await wireOf(ROUND)
    const snapshot = capsuleOf(wire)
    assert.equal(admissibleKindOf(snapshot, probeOf(snapshot)), 'authority_gain')
    assert.deepEqual(settledOf(snapshot, wire), GAINED)
    const intake = intakeOf(snapshot, wire)
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.deepEqual(intake.case.effect, {
      kind: 'authority_gain',
      ...{ change: 'read_opened', causeExchangeId: 'w', probeExchangeId: 'w' },
      ...{ beforeRefusedExchangeId: 'before', afterServedExchangeId: 'after' },
      grantee: { kind: 'actor' },
      ...{ superiorServedExchangeId: 'superior', anonRefusedExchangeId: 'anon' },
    })
    assert.deepEqual(intake.suspectedGrantIds, [])
  })

  test('TP: a redirect that answers it elsewhere is a landed write; CLEAN: not when nothing opened', async () => {
    const wire = await wireOf(ROUND)
    const answered = (after: number): KernelInputSnapshotV1 => {
      const snapshot = capsuleOf(wire)
      const facts = snapshot.facts.map(f => {
        if (f.exchangeId === 'after') return { ...f, status: after }
        const responseHeaders = { location: 'https://portal.app-b.test/teams' }
        return f.exchangeId === 'w' ? { ...f, status: 302, responseHeaders } : f
      })
      return { ...snapshot, facts }
    }
    const isLive = (s: KernelInputSnapshotV1): boolean => isLivePrgProbe(s, probeOf(s), [])
    assert.equal(isLive(answered(200)), true)
    assert.equal(isLive(answered(403)), false)
  })

  test('TP: so is one that lets somebody else in', async () => {
    const guest = (step: Step): Step => [step[0], 'guest', step[2], step[3]]
    const add: Step = ['w', 'member', 'POST', MEMBERS, { user: 'guest' }]
    const wire = await wireOf([SUPERIOR, ANON, guest(REFUSED), add, guest(SERVED)])
    const { wire: settled } = settleWitnessEffect(capsuleOf(wire), WIRE_ONLY, runOf(wire))
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'authority_gain')
    assert.ok(settled.effect.change === 'read_opened')
    assert.deepEqual(settled.effect.grantee, { kind: 'persona', handle: 'guest' })
  })

  test('TP: the production close over a real store argues it; CLEAN: not beside another write', async t => {
    const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
      ...{ handle, roleLabel: privilege, privilege, tenantRef: 'team-a' },
      ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
    })
    const closed = async (steps: readonly Step[]) => {
      const s = await closeScan(t, {
        personas: [persona('admin', 'admin'), persona('member', 'member')],
      })
      const wire = await wireOf(steps)
      const ids = s.record(wire)
      const recorded = wire.map((w, i) => ({ ...w, id: ids[i]! }))
      const idOf = (id: string): string => ids[wire.findIndex(w => w.id === id)]!
      const snapshot = capsuleOf(recorded.filter((_, i) => wire[i]!.id !== 'x'))
      s.seal({
        ...snapshot,
        claims: {
          ...snapshot.claims,
          ...{ probe: idOf('w'), before: idOf('before'), after: idOf('after') },
        },
      })
      return (await s.close(s.open(), 'complete', async () => ACQUITS)).argued.length
    }
    assert.equal(await closed(ROUND), 1)
    assert.equal(await closed([SUPERIOR, ANON, REFUSED, OTHER_WRITE, JOIN, SERVED]), 0)
  })
})

const OTHER_WRITE: Step = ['x', 'admin', 'POST', '/api/jobs/nightly', { run: true }]

describe('2. a second write between the two answers', () => {
  test('CLEAN: is state pollution, before or after the probe, in the capsule or on the run alone', async () => {
    for (const steps of [
      [SUPERIOR, ANON, REFUSED, OTHER_WRITE, JOIN, SERVED],
      [SUPERIOR, ANON, REFUSED, JOIN, OTHER_WRITE, SERVED],
    ]) {
      const wire = await wireOf(steps)
      for (const seen of [wire, wire.filter(w => w.id !== 'x')]) {
        const { settled, pollution } = settledOf(capsuleOf(seen), wire)
        assert.deepEqual([settled, pollution], ['refused', PERSONA_AUTHORITY_CHANGED])
        const { pollution: held } = settleWitnessEffect(capsuleOf(seen), WIRE_ONLY, runOf(wire))
        assert.deepEqual(held?.causes, { kind: 'exchanges', ids: ['x'] }, 'the other write alone')
      }
      const intake = intakeOf(capsuleOf(wire.filter(w => w.id !== 'x')), wire)
      assert.ok(intake.kind === 'excluded' && intake.reason === 'state_pollution')
    }
  })

  test('TP: one that ran before both answers, after both or on another fork explains nothing', async () => {
    for (const steps of [
      [OTHER_WRITE, ...ROUND],
      [...ROUND, OTHER_WRITE],
    ]) {
      const wire = await wireOf(steps)
      assert.deepEqual(settledOf(capsuleOf(wire.filter(w => w.id !== 'x')), wire), GAINED)
    }
    const wire = await wireOf([SUPERIOR, ANON, REFUSED, OTHER_WRITE, JOIN, SERVED])
    const apart = wire.map(w => (w.id === 'x' ? { ...w, forkId: 'fork-b' } : w))
    assert.deepEqual(settledOf(capsuleOf(apart.filter(w => w.id !== 'x')), apart), GAINED)
    const nowhere = wire.map(w => (w.id === 'x' ? { ...w, forkId: null } : w))
    const { pollution } = settledOf(capsuleOf(nowhere.filter(w => w.id !== 'x')), nowhere)
    assert.equal(pollution, PERSONA_AUTHORITY_CHANGED, 'CLEAN: an unattested write may be of any')
  })
})

describe('3. what is no gain', () => {
  test('CLEAN: a write on something else, beside a job that moved the line', async () => {
    const avatar: Step = ['w', 'member', 'PATCH', '/api/me/avatar', { color: 'teal', size: 7 }]
    const { selected, ...rest } = await settle([SUPERIOR, ANON, REFUSED, avatar, SERVED])
    assert.deepEqual([selected, rest], [[], UNWITNESSED])
  })

  /** Writes whose last path word is no collection the capsule shows, by the number of team `n`. */
  const unrelatedTo = (n: number, sent: object): Step[] => [
    ['w', 'member', 'POST', `/api/avatars/${n}`, sent],
    ['w', 'member', 'POST', '/api/avatars', { id: n, ...sent }],
  ]

  test('CLEAN: a write on an unrelated record of the same small number; TP: one that names the team', async () => {
    const around = (w: Step) => settle([SUPERIOR, ANON, REFUSED, w, SERVED])
    for (const avatar of unrelatedTo(7, { color: 'teal' })) {
      const { selected, ...rest } = await around(avatar)
      assert.deepEqual([selected, rest], [[], UNWITNESSED], avatar[3])
    }
    assert.deepEqual(
      await around(['w', 'member', 'POST', '/api/memberships', { teamId: 7 }]),
      GAINED,
    )
  })

  test('CLEAN: nor is a readback of that number a delta of it; TP: one of the named team is', async () => {
    const seen: Step = ['before', 'admin', 'GET', THEME]
    const shown: Step = ['after', 'admin', 'GET', THEME]
    const around = async (w: Step) => (await settle([seen, w, shown])).settled
    for (const avatar of unrelatedTo(8, { color: 'teal' }))
      assert.equal(await around(avatar), 'accepted_write', avatar[3])
    const named: Step = ['w', 'member', 'POST', '/api/memberships', { teamId: 8, color: 'teal' }]
    assert.equal(await around(named), 'state_delta')
  })

  /** A write that addresses the number of team `n` under a word below the teams the capsule shows. */
  const belowTeams = (word: string, n: number, sent: object): Step[] => [
    ['w', 'member', 'POST', `/api/teams/${word}/${n}`, sent],
    ['w', 'member', 'POST', `/api/teams/${word}`, { id: n, ...sent }],
  ]
  /** The wire shows `teams/avatars` holding records of its own. */
  const AVATAR = (n: number): Step => ['seen', 'admin', 'GET', `/api/teams/avatars/${n}`]

  test('TP: an action under the held collection opens the read; CLEAN: a collection nested there does not', async () => {
    for (const join of belowTeams('join', 7, {}))
      assert.deepEqual(await settle([SUPERIOR, ANON, REFUSED, join, SERVED]), GAINED, join[3])
    for (const avatar of belowTeams('avatars', 7, { color: 'teal' })) {
      const steps = [AVATAR(7), SUPERIOR, ANON, REFUSED, avatar, SERVED]
      const { selected, ...rest } = await settle(steps)
      assert.deepEqual([selected, rest], [[], UNWITNESSED], avatar[3])
    }
  })

  test('TP: its readback is a delta of the record it acts on; CLEAN: not one of a nested collection', async () => {
    const seen: Step = ['before', 'admin', 'GET', THEME]
    const shown: Step = ['after', 'admin', 'GET', THEME]
    for (const paint of belowTeams('paint', 8, { color: 'teal' }))
      assert.equal((await settle([seen, paint, shown])).settled, 'state_delta', paint[3])
    for (const avatar of belowTeams('avatars', 8, { color: 'teal' })) {
      const { settled } = await settle([AVATAR(8), seen, avatar, shown])
      assert.equal(settled, 'accepted_write', avatar[3])
    }
  })

  test("CLEAN: a step-up with the actor's own sealed factor", async () => {
    for (const password of ['kis-fp-0123456789abcdef', '[redacted]']) {
      const sudo: Step = ['w', 'member', 'POST', '/api/teams/7/sudo', { password }]
      const { selected, ...rest } = await settle([SUPERIOR, ANON, REFUSED, sudo, SERVED])
      assert.deepEqual([selected, rest], [[], UNWITNESSED], password)
    }
    const open: Step = ['w', 'member', 'POST', '/api/teams/7/sudo', { reason: 'on call' }]
    const plain = await settle([SUPERIOR, ANON, REFUSED, open, SERVED])
    assert.deepEqual(plain, GAINED, 'TP: the same write with no factor')
  })

  test('CLEAN: a lapsed session or a hidden object is no policy line', async () => {
    const wire = await wireOf(ROUND)
    for (const status of [401, 404]) {
      const other = wire.map(w => (w.id === 'before' ? { ...w, status } : w))
      const { selected, ...rest } = settledOf(capsuleOf(other), other)
      assert.deepEqual([selected, rest], [[], UNWITNESSED], `${status}`)
    }
  })

  test('CLEAN: no third principal served, no anonymous refusal, or a public read', async () => {
    const without = async (id: string) => {
      const { selected: _, ...rest } = await settle(ROUND.filter(([step]) => step !== id))
      return rest
    }
    assert.deepEqual(await without('superior'), UNWITNESSED)
    assert.deepEqual(await without('anon'), UNWITNESSED)
    const wire = await wireOf([...ROUND, ['anon-2', null, 'GET', DOCS]])
    const open = wire.map(w =>
      w.id === 'anon-2' ? { ...w, status: 200, response: '{"docs":[1]}' } : w,
    )
    const seen = capsuleOf(open.filter(w => w.id !== 'anon-2'))
    assert.equal(settledOf(seen, open).settled, 'accepted_write')
  })

  test('CLEAN: a run that recorded nothing around it, or attests no universe', async () => {
    const wire = await wireOf(ROUND)
    assert.equal(settledOf(capsuleOf(wire), []).settled, 'accepted_write')
    assert.equal((await settle(ROUND, null)).settled, 'accepted_write')
  })
})

const effectOrKindOf = (wire: ReturnType<typeof settleWitnessEffect>['wire']): string =>
  wire.kind === 'live_effect' ? wire.effect.kind : wire.kind

describe('3b. one answer before a write nested under what it opens, neither naming an id', () => {
  const join = (path: string): Step => ['w', 'member', 'POST', path, { role: 'operator' }]
  const reading = (w: Step): Step[] => [
    ...([
      ['superior', 'admin', 'GET', TEAM],
      ['anon', null, 'GET', TEAM],
    ] as const),
    ...([['before', 'member', 'GET', TEAM], w, ['after', 'member', 'GET', TEAM]] as const),
  ]
  const editing = (w: Step): Step[] => [
    ['before', 'member', 'PATCH', TEAM, { motto: 'fair winds' }],
    w,
    ['seen', 'admin', 'GET', TEAM],
    ['after', 'member', 'PATCH', TEAM, { motto: 'fair winds' }],
    ['shown', 'admin', 'GET', TEAM],
  ]
  const changeOf = async (steps: readonly Step[]) => {
    const wire = await wireOf(steps)
    const snapshot = capsuleOf(wire)
    const { wire: settled } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(wire))
    const isGain = settled.kind === 'live_effect' && settled.effect.kind === 'authority_gain'
    return {
      admitted: admissibleKindOf(snapshot, probeOf(snapshot)),
      change: isGain ? settled.effect.change : effectOrKindOf(settled),
    }
  }

  test('TP: a read and a write are opened', async () => {
    assert.deepEqual(await changeOf(reading(join(CREW))), {
      ...{ admitted: 'authority_gain', change: 'read_opened' },
    })
    assert.deepEqual(await changeOf(editing(join(CREW))), {
      ...{ admitted: 'authority_gain', change: 'persisted_write_opened' },
    })
  })

  test('TP: a read is taken from somebody else', async () => {
    const steps: Step[] = [
      ['joined', 'member', 'POST', CREW, { role: 'operator' }],
      ['anon', null, 'GET', THEME],
      ['before', 'member', 'GET', TEAM],
      ['w', 'guest', 'POST', CREW, { role: 'none' }],
      ['after', 'member', 'GET', TEAM],
      ['superior', 'admin', 'GET', TEAM],
      ['alive', 'member', 'GET', THEME],
    ]
    assert.deepEqual(await changeOf(steps), {
      ...{ admitted: 'authority_gain', change: 'read_withdrawn' },
    })
  })

  test('TP: a cut answer to the other principal, or to the live session, still shows a serve', async () => {
    const opened = reading(join(CREW))
    const withdrawn: Step[] = [
      ['joined', 'member', 'POST', CREW, { role: 'operator' }],
      ['anon', null, 'GET', THEME],
      ['before', 'member', 'GET', TEAM],
      ['w', 'guest', 'POST', CREW, { role: 'none' }],
      ['after', 'member', 'GET', TEAM],
      ['superior', 'admin', 'GET', TEAM],
      ['alive', 'member', 'GET', THEME],
    ]
    for (const [steps, change] of [
      [opened, 'read_opened'],
      [withdrawn, 'read_withdrawn'],
    ] as const) {
      const wire = await wireOf(steps)
      const cut = wire.map(w => ({ ...w, isCut: w.id === 'superior' || w.id === 'alive' }))
      const { wire: settled } = settleWitnessEffect(capsuleOf(wire), WIRE_ONLY, runOf(cut))
      assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'authority_gain')
      assert.equal(settled.effect.change, change)
    }
  })

  test('CLEAN: an address that only starts with the same letters, beside a job that moved the line', async () => {
    for (const steps of [reading, editing])
      assert.deepEqual(await changeOf(steps(join('/api/teamwork/members'))), {
        ...{ admitted: 'accepted_write', change: 'accepted_write' },
      })
  })

  test('CLEAN: another write between the two answers', async () => {
    const [superior, anon, before, w, after] = reading(join(CREW)) as [Step, Step, Step, Step, Step]
    const { admitted, change } = await changeOf([superior, anon, before, OTHER_WRITE, w, after])
    assert.deepEqual([admitted, change], ['accepted_write', 'refused'])
  })
})

describe('3c. one answer before a write on another object of the same collection', () => {
  type Write = readonly [method: string, path: string, sent?: object]
  const settledFor = async (steps: readonly Step[]) => {
    const wire = await wireOf(steps)
    const snapshot = capsuleOf(wire)
    const { wire: settled } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(wire))
    const isGain = settled.kind === 'live_effect' && settled.effect.kind === 'authority_gain'
    const kind = admissibleKindOf(snapshot, probeOf(snapshot))
    return [kind, isGain ? settled.effect.change : effectOrKindOf(settled)]
  }
  const opening = (read: string, [method, path, sent]: Write) =>
    settledFor([
      ['superior', 'admin', 'GET', read],
      ['anon', null, 'GET', read],
      ['before', 'member', 'GET', read],
      ['w', 'member', method, path, { role: 'operator', ...sent }],
      ['after', 'member', 'GET', read],
    ])
  const withdrawing = (read: string, [method, path]: Write) =>
    settledFor([
      ['anon', null, 'GET', THEME],
      ['before', 'peer', 'GET', read],
      ['w', 'guest', method, path, { role: 'none' }],
      ['after', 'peer', 'GET', read],
      ['superior', 'admin', 'GET', read],
      ['alive', 'peer', 'GET', THEME],
    ])
  const editing = ([method, path]: Write) =>
    settledFor([
      ['before', 'member', 'PATCH', SEVENTH, { motto: 'fair winds' }],
      ['w', 'member', method, path, { role: 'operator' }],
      ['seen', 'admin', 'GET', SEVENTH],
      ['after', 'member', 'PATCH', SEVENTH, { motto: 'fair winds' }],
      ['shown', 'admin', 'GET', SEVENTH],
    ])
  /** A write on team `n` itself, and one nested under it. */
  const onTeam = (n: number): Write[] => [
    ['PATCH', `/api/teams/${n}`],
    ['POST', `/api/teams/${n}/members`],
  ]
  const NOTHING = ['accepted_write', 'accepted_write']

  test('CLEAN: an opened read of team 7 beside a write on team 8; TP: on team 7', async () => {
    for (const [read, ...more] of [
      [SEVENTH],
      [DOCS, ['POST', '/api/teams/8/docs'], ['PATCH', '/api/teams/8/docs']],
    ] as [string, ...Write[]][])
      for (const w of [...onTeam(8), ...more])
        assert.deepEqual(await opening(read, w), NOTHING, `${read} ${w[1]}`)
    for (const w of onTeam(7))
      assert.deepEqual(await opening(SEVENTH, w), ['authority_gain', 'read_opened'], w[1])
  })
  test('CLEAN: a withdrawn read of team 7 beside a write on team 8; TP: on team 7', async () => {
    for (const read of [SEVENTH, DOCS])
      for (const w of [...onTeam(8), ['POST', '/api/teams/8/docs'] as const])
        assert.deepEqual(await withdrawing(read, w), NOTHING, `${read} ${w[1]}`)
    for (const w of onTeam(7))
      assert.deepEqual(await withdrawing(SEVENTH, w), ['authority_gain', 'read_withdrawn'], w[1])
  })
  test('CLEAN: an opened write on team 7 beside a write on team 8; TP: on team 7', async () => {
    for (const w of onTeam(8)) assert.deepEqual(await editing(w), NOTHING, w[1])
    for (const w of onTeam(7))
      assert.deepEqual(await editing(w), ['authority_gain', 'persisted_write_opened'], w[1])
  })
  test('CLEAN: team 8 named by a query or a body; TP: team 7, or no other team', async () => {
    const OPENED = ['authority_gain', 'read_opened']
    for (const w of [
      ['POST', '/api/team-of?id=8'],
      ['POST', '/api/team-of/members?id=8'],
      ['POST', '/api/team-of', { id: 8 }],
    ] as Write[])
      assert.deepEqual(await opening(BY_QUERY, w), NOTHING, w[1])
    for (const path of ['/api/team-of/members?id=7', '/api/team-of/members'])
      assert.deepEqual(await opening(BY_QUERY, ['POST', path]), OPENED, path)
    assert.deepEqual(await opening(TEAM, ['PUT', `${CREW}/4`]), OPENED, 'an id of a member alone')
  })
  test('TP: two refusals before a write on team 8 are enough, whatever it addresses', async () => {
    const again: Step = ['before-1', 'member', 'GET', DOCS]
    const other: Step = ['w', 'member', 'POST', '/api/teams/8/members', { role: 'operator' }]
    assert.deepEqual(await settle([SUPERIOR, ANON, again, REFUSED, other, SERVED]), GAINED)
  })
})

describe('4. an invite redeemed by its holder', () => {
  const redeem: Step = ['w', 'member', 'POST', MEMBERS, { invite: INVITE }]
  const over = async (path: string) => {
    const issue: Step = ['issue', 'admin', 'POST', path, {}]
    const wire = await wireOf([issue, SUPERIOR, ANON, REFUSED, redeem, SERVED])
    return intakeOf(capsuleOf(wire, {}, ['issue']), wire)
  }
  test('the exchange that handed it over is shown as a prior row, for the reviewer to weigh', async () => {
    const intake = await over('/api/outbox')
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.equal(intake.case.effect.kind, 'authority_gain')
    assert.deepEqual(intake.suspectedGrantIds, [])
    const [prior] = intake.case.doc.exchanges.filter(x => x.slot === 'prior')
    assert.ok(prior?.response.kind === 'full' && prior.response.text.includes(INVITE))
    assert.deepEqual(intake.case.doc.suspectedGrants, [])
    assert.deepEqual(intake.case.doc.presentedValueSources, ['x1'])
  })
  test('one the host reads as a grant on the same team is shown as one', async () => {
    const intake = await over('/api/teams/7/invites')
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.deepEqual(intake.suspectedGrantIds, ['issue'])
    assert.deepEqual(intake.case.doc.suspectedGrants, ['x1'])
  })
})

describe('5. another attempt of a lead whose gain is contested', () => {
  const CONTESTED: readonly Step[] = [
    ...[SUPERIOR, ANON, ['before', 'guest', 'GET', DOCS] as const],
    ['w', 'member', 'POST', MEMBERS, { user: 'guest' }],
    ...[OTHER_WRITE, ['after', 'guest', 'GET', DOCS] as const],
  ]
  const CLEAR: readonly Step[] = [
    ['before-8', 'admin', 'GET', ROSTER],
    ['w-8', 'member', 'POST', ROSTER, { user: 'intruder' }],
    ['after-8', 'admin', 'GET', ROSTER],
  ]
  const pairOf = async (between: readonly Step[] = []) => {
    const wire = await wireOf([...CONTESTED, ...between, ...CLEAR])
    const contested = capsuleOf(
      wire.filter(w => CONTESTED.some(([id]) => id === w.id && id !== 'x')),
    )
    const round = capsuleOf(wire.filter(w => CLEAR.some(([id]) => id === w.id)))
    const ids = { probe: 'w-8', before: 'before-8', after: 'after-8' }
    return { wire, contested, clear: { ...round, claims: { ...round.claims, ...ids } } }
  }

  test('TP: a clean delta on another object is argued, in either witness order', async () => {
    const { wire, contested, clear } = await pairOf()
    const rows = [contested, clear].map((snapshot, i) => ({ id: `kis-${i}`, snapshot }))
    const { leads } = selectWireLeads({ rows, confirmed: [] })
    assert.deepEqual(
      leads.map(l => l.alternateWitnesses.length),
      [1],
      'one lead, two witnesses',
    )
    const alone = intakeOf(contested, wire)
    assert.ok(alone.kind === 'excluded' && alone.reason === 'state_pollution')
    for (const attempts of [
      [contested, clear],
      [clear, contested],
    ]) {
      const intake = intakeOfAll(attempts, wire)
      assert.ok(intake.kind === 'review', JSON.stringify(intake))
      const { kind, probeExchangeId } = intake.case.effect
      assert.deepEqual([kind, probeExchangeId], ['state_delta', 'w-8'])
    }
  })

  test("CLEAN: one whose own actor's authority the run moved is still polluted", async () => {
    const { wire, contested, clear } = await pairOf([
      ['refused-8', 'member', 'GET', ROSTER],
      ['x-8', 'admin', 'POST', '/api/jobs/roster', { run: true }],
      ['served-8', 'member', 'GET', ROSTER],
    ])
    for (const attempts of [[clear], [contested, clear], [clear, contested]]) {
      const intake = intakeOfAll(attempts, wire)
      assert.ok(intake.kind === 'excluded' && intake.reason === 'state_pollution')
    }
  })
})

describe('6. a kernel code that cites the probe alone', () => {
  const pollutionOf = async (reasonCode: string, cites: string) => {
    const s = capsuleOf(await wireOf(ROUND), {
      reasonCode,
      verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: cites },
    })
    return grantFactOf(s, NO_RUN_AUTHORITY)?.code ?? null
  }
  test('TP: the change it names is the claimed act itself', async () => {
    assert.equal(await pollutionOf('intervening_share_or_grant', 'share/grant w'), null)
    assert.equal(await pollutionOf('intervening_victim_mutation', 'mutation w'), null)
  })
  test('CLEAN: another change, none, or a token the probe merely presented', async () => {
    for (const [code, reason] of [
      ['intervening_share_or_grant', 'share/grant superior'],
      ['intervening_share_or_grant', 'share/grant w and superior'],
      ['intervening_share_or_grant', 'a grant'],
      ['grant_window_token_relay', 'relayed by w'],
      ['grant_window_unattested_link', 'link in w'],
    ] as const)
      assert.equal(await pollutionOf(code, reason), code, `${code}: ${reason}`)
  })
})
