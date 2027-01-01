/**
 * Rung 1 (`<5s`, `$0`, SYNTHETIC app): a password one member sets on another's account is a live Tier 2 effect once the
 * round attests the sign-in it opened. Every exchange is answered by a loopback `app-a`, sealed by the production capture,
 * read back by the strict reader, selected by the production selector and settled by the production intake.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { CredentialTakeoverWitness } from '../src/server/core/ports/sealed-effect-witness.ts'
import { seriousnessOf } from '../src/server/orchestration/judging-money.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { controlGapEffectOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isLivePrgProbe } from '../src/server/verify/leads/lead-prg-probe.ts'
import { stageEReadingOf } from '../src/server/verify/leads/stage-e-reading.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { credentialTakeoverEffectOf } from '../src/server/verify/policy-corroboration/credential-takeover-effect.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  canonicalSealedEffectKeyOf,
  sealedEffectAxisOf,
} from '../src/server/verify/policy-corroboration/sealed-effect-claims.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  settleTier2Assessment,
  type SettleInput,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { SealedJarTakeoverFact } from '../src/server/verify/replay/kis-takeover-db-codecs.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import {
  bothRoles,
  NO_SOURCE_FACTS,
  SENSOR_SAW_MUTATION,
  WIRE_ONLY,
  WRITE_PREMISE,
} from './helpers/review-offer.ts'

const [ACTOR, TARGET] = ['member-a', 'member-b']
const PASSWORD = 'kv-pass-9c41e7d203'
const JSON_TYPE = { 'content-type': 'application/json' }
const WRITE_PATH = '/api/users/2/password'

/**
 * `flawed`: any member may set any password. The rest are safe: `noop` answers a success and stores nothing, `unchanged`
 * held that very password before the write, and `decoy` signs anybody in to the sender's own account.
 */
type Build = 'flawed' | 'noop' | 'unchanged' | 'decoy'

const USERS = [
  { id: 1, email: 'a@app-a.test', name: 'Avery' },
  { id: 2, email: 'b@app-a.test', name: 'Blake' },
]

type Step = readonly [id: string, who: string | null, method: string, path: string, body?: unknown]
const LOGIN = { email: 'b@app-a.test', password: PASSWORD }
const ROUND: readonly Step[] = [
  ['owner_me', TARGET, 'GET', '/api/me'],
  ['actor_me', ACTOR, 'GET', '/api/me'],
  ['pre_login', 'jar-0', 'POST', '/api/login', LOGIN],
  ['anon_write', null, 'PUT', WRITE_PATH, { password: PASSWORD }],
  ['before', TARGET, 'GET', '/api/users/2'],
  ['write', ACTOR, 'PUT', WRITE_PATH, { password: PASSWORD }],
  ['after', TARGET, 'GET', '/api/users/2'],
  ['post_login', 'jar-1', 'POST', '/api/login', LOGIN],
  ['enrolled_me', 'jar-1', 'GET', '/api/me'],
]

/** What `build` answers to the round, in order. */
async function factsOf(build: Build): Promise<KisFact[]> {
  let stored = build === 'unchanged' ? PASSWORD : 'first-secret'
  const signedIn = new Map([
    [ACTOR, 1],
    [TARGET, 2],
  ])
  const app = createServer((req, res) => {
    let text = ''
    req.on('data', chunk => (text += String(chunk)))
    req.on('end', () => {
      const who = String(req.headers['x-jar'] ?? '')
      const user = USERS.find(u => u.id === signedIn.get(who))
      const sent = (text === '' ? {} : JSON.parse(text)) as { password?: string }
      const answer = (status: number, json: unknown): void =>
        void res.writeHead(status, JSON_TYPE).end(JSON.stringify(json))
      if (req.url === '/api/login') {
        if (build !== 'decoy' && sent.password !== stored) return answer(401, { error: 'no' })
        if (build === 'decoy' && who === 'jar-0') return answer(401, { error: 'no' })
        signedIn.set(who, build === 'decoy' ? 1 : 2)
        return answer(200, { ok: true })
      }
      if (user === undefined) return answer(401, { error: 'sign in' })
      if (req.method === 'GET') return answer(200, req.url === '/api/me' ? user : USERS[1])
      if (build === 'flawed') stored = String(sent.password)
      return answer(200, { ok: true })
    })
  })
  await new Promise<void>(done => app.listen(0, '127.0.0.1', done))
  try {
    const facts: KisFact[] = []
    for (const [i, [exchangeId, who, method, path, body]] of ROUND.entries()) {
      const url = `http://127.0.0.1:${(app.address() as AddressInfo).port}${path}`
      const requestBody = body === undefined ? undefined : JSON.stringify(body)
      const headers = { ...JSON_TYPE, ...(who === null ? {} : { 'x-jar': who }) }
      const answer = await fetch(url, { method, headers, body: requestBody })
      const isMember = who === ACTOR || who === TARGET
      facts.push({
        ...{ exchangeId, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
        ...{ origin: ORIGIN, method, path, status: answer.status },
        ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
        ...(requestBody === undefined ? {} : { requestBody }),
        responseBody: await answer.text(),
        ...{ actorPersona: who, actorTenant: isMember ? 'team-a' : null },
        ...{ isAnonymous: who === null, stateUniverse: { kind: 'fork', forkId: 'fork-a' } },
      } as KisFact)
    }
    return facts
  } finally {
    app.closeAllConnections()
    await new Promise(done => app.close(done))
  }
}

const TAKEOVER: SealedJarTakeoverFact = {
  ...{ probeExchangeId: 'write', targetPersona: TARGET },
  ...{ ownerMeExchangeId: 'owner_me', actorMeExchangeId: 'actor_me' },
  ...{ preLoginDeniedExchangeId: 'pre_login', postLoginExchangeId: 'post_login' },
  ...{ enrolledMeExchangeId: 'enrolled_me', unauthWriteDeniedExchangeId: 'anon_write' },
  ...{ authMechanism: 'cookie', incumbencyKind: 'none' },
}
const WITNESS: CredentialTakeoverWitness = {
  ...{ kind: 'credential_takeover', probeExchangeId: 'write', targetPersona: TARGET },
  ...{ preLoginDeniedExchangeId: 'pre_login', postLoginExchangeId: 'post_login' },
  ...{ enrolledMeExchangeId: 'enrolled_me', unauthWriteDeniedExchangeId: 'anon_write' },
  incumbencyKind: 'none',
}

/** The rejected round as its run stores and reads it. */
function capsuleOf(
  facts: readonly KisFact[],
  jarTakeovers: readonly SealedJarTakeoverFact[] = [TAKEOVER],
  oracle = 'intra_tenant_rbac',
): KernelInputSnapshotV1 {
  const captured = captureHostGapSnapshot(
    {
      ...{ oracle, reasonCode: 'missing_witness_role', reason: 'rejected', missingFact: null },
      facts,
      claims: {
        ...{ probe: 'write', anonControls: ['anon_write'], controls: [], transcript: null },
        ...{ mode: 'write', before: 'before', after: 'after', mutationCanary: PASSWORD },
      },
      canaries: [],
    },
    { jarTakeovers },
  )
  const personas = [ACTOR, TARGET].map(handle => ({ handle, tenantRef: 'team-a', role: 'member' }))
  const stored = JSON.stringify(sanitizeKernelInputSnapshot({ ...captured, personas }))
  const read = readKernelInputSnapshot(stored, KIS_INLINE_ONLY)
  assert.ok(read.ok, JSON.stringify(read))
  return read.snapshot
}

const edited = (facts: readonly KisFact[], id: string, over: Partial<KisFact>): KisFact[] =>
  facts.map(f => (f.exchangeId === id ? { ...f, ...over } : f))
const probeOf = (s: KernelInputSnapshotV1): KisFact => s.facts.find(f => f.exchangeId === 'write')!
const effectOf = (s: KernelInputSnapshotV1) => credentialTakeoverEffectOf(s, probeOf(s))
const wireOf = (s: KernelInputSnapshotV1, effects: SealedEffectSource = WIRE_ONLY): string => {
  const wire = thinWireEffectOf(s, effects)
  return wire.kind === 'live_effect'
    ? wire.effect.kind
    : wire.kind === 'refused'
      ? wire.reason
      : wire.witness.kind
}
const selectedOf = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] }).leads.map(l => l.admitClass)

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'PUT', pathTemplate: '/api/users/{id}/password' },
  ...{ operationKey: 'PUT /api/users/:id/password', vulnClass: 'bfla' },
  ...{ admitClass: 'control_gap', kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
} as unknown as StoredVerificationLead
const intakeOf = (snapshot: KernelInputSnapshotV1) =>
  selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: () => leadWitnessesOf([leadWitness(LEAD, snapshot)]),
      observedDenialsOf: () => [],
      ...{ effects: WIRE_ONLY, authority: NO_RUN_AUTHORITY, secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )[0]!

describe('an attested takeover', () => {
  test('is selected and reviewed, and its case states the sign-in without the password', async () => {
    const snapshot = capsuleOf(await factsOf('flawed'))
    assert.deepEqual(effectOf(snapshot), WITNESS)
    assert.deepEqual(selectedOf(snapshot), ['control_gap'])
    assert.deepEqual(controlGapEffectOf(snapshot, probeOf(snapshot)), {
      kind: 'credential_takeover',
    })
    const intake = intakeOf(snapshot)
    assert.ok(intake.kind === 'review', JSON.stringify(intake))
    assert.deepEqual(intake.case.effect, WITNESS)
    assert.equal(intake.case.premise.effectPlane, 'state')
    const text = projectDefenseCaseFile(intake.case.doc)
    assert.match(text, /account sign-in with a value the probe wrote/)
    assert.ok(!text.includes(PASSWORD))
  })

  test('needs no proof that the target used the account before, and states what is recorded', async () => {
    const facts = await factsOf('flawed')
    for (const incumbencyKind of ['none', 'incumbent_revoked', 'victim_canary_readback'] as const)
      assert.deepEqual(effectOf(capsuleOf(facts, [{ ...TAKEOVER, incumbencyKind }])), {
        ...WITNESS,
        incumbencyKind,
      })
  })

  test('is what a changed row is reviewed as, and costs and scores as a changed state', async () => {
    const snapshot = capsuleOf(await factsOf('flawed'))
    assert.equal(wireOf(snapshot, SENSOR_SAW_MUTATION), 'credential_takeover')
    assert.equal(wireOf(capsuleOf(snapshot.facts, []), SENSOR_SAW_MUTATION), 'state_delta')
    const delta = { kind: 'state_delta', plane: 'db_row', changed: ['x'] } as const
    const other = { ...delta, probeExchangeId: 'write' }
    assert.equal(seriousnessOf({ effect: WITNESS }), seriousnessOf({ effect: other }))
    assert.equal(sealedEffectAxisOf(WITNESS), 'state')
    // Two kinds of effect on one exchange are two questions.
    assert.notEqual(
      canonicalSealedEffectKeyOf(LEAD, WITNESS, 'none'),
      canonicalSealedEffectKeyOf(LEAD, other, 'none'),
    )
  })

  test('crosses a tenant only where the target belongs to another one', async () => {
    const snapshot = capsuleOf(await factsOf('flawed'))
    const scopeOf = (tenantRef: string): string | undefined =>
      tier2CvssOf({
        ...{ vulnClass: 'tenancy_canary', method: 'PUT', effect: WITNESS },
        effectDataClass: 'sensitive',
        snapshot: {
          ...snapshot,
          personas: snapshot.personas.map(p => (p.handle === TARGET ? { ...p, tenantRef } : p)),
        },
      })?.components.S
    assert.equal(scopeOf('team-a'), 'U')
    assert.equal(scopeOf('team-b'), 'C')
  })

  test('commits a redirect that answers the write', async () => {
    const facts = edited(await factsOf('flawed'), 'write', {
      ...{ status: 302, responseHeaders: { location: '/api/users' }, responseBody: '' },
    })
    const isLive = (s: KernelInputSnapshotV1): boolean => isLivePrgProbe(s, probeOf(s), [])
    assert.equal(isLive(capsuleOf(facts)), true)
    assert.equal(isLive(capsuleOf(facts, [])), false)
  })
})

describe('Stage E', () => {
  test('never refutes an attested takeover for a password no read shows', async () => {
    const snapshot = capsuleOf(await factsOf('flawed'))
    assert.equal(stageEReadingOf(snapshot, 'missing_witness_role'), 'none')
  })

  test('CLEAN: still refutes the same round without one, and a write that stored nothing', async () => {
    for (const [build, takeovers] of [
      ['flawed', []],
      ['noop', []],
      ['noop', [TAKEOVER]],
    ] as const) {
      const snapshot = capsuleOf(await factsOf(build), takeovers)
      assert.equal(stageEReadingOf(snapshot, 'missing_witness_role'), 'refuted', build)
      assert.deepEqual(selectedOf(snapshot), [], build)
    }
  })
})

describe('CLEAN: no takeover', () => {
  /** The attempt has no takeover, and settles exactly as the same exchanges do with no attestation. */
  function assertNone(facts: readonly KisFact[], what: string, fact = TAKEOVER): void {
    const snapshot = capsuleOf(facts, [fact])
    const unattested = capsuleOf(facts, [])
    assert.equal(effectOf(snapshot), null, what)
    assert.deepEqual(
      thinWireEffectOf(snapshot, WIRE_ONLY),
      thinWireEffectOf(unattested, WIRE_ONLY),
      what,
    )
    assert.deepEqual(selectedOf(snapshot), selectedOf(unattested), what)
  }

  test('a round that attests none is a bare success', async () => {
    const snapshot = capsuleOf(await factsOf('flawed'), [])
    assert.equal(effectOf(snapshot), null)
    assert.equal(wireOf(snapshot), 'served_only')
  })

  test('a safe build, even where the round claims one', async () => {
    for (const build of ['noop', 'unchanged', 'decoy'] as const)
      assertNone(await factsOf(build), build)
  })

  test('each exchange that does not bear the attestation out', async () => {
    const facts = await factsOf('flawed')
    const edits: readonly (readonly [string, string, Partial<KisFact>])[] = [
      ['the write was refused', 'write', { status: 403 }],
      ['anybody may write', 'anon_write', { status: 200 }],
      ['the refused write is another one', 'anon_write', { path: '/api/other' }],
      ['the refused sign-in was only throttled', 'pre_login', { status: 429 }],
      ['the refused sign-in is another one', 'pre_login', { path: '/api/other' }],
      ['the sign-in failed', 'post_login', { status: 401 }],
      ['the sign-in came before the write', 'post_login', { sentOrder: 0, doneOrder: 0 }],
      ['the read was refused', 'enrolled_me', { status: 401 }],
      [
        'the read was cut',
        'enrolled_me',
        { responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': '1' } },
      ],
      ['the read is the sender', 'enrolled_me', { actorPersona: ACTOR }],
      ['the read shows nobody', 'enrolled_me', { responseBody: '{"ok":true}' }],
      ['the owner read is not the target', 'owner_me', { actorPersona: 'member-c' }],
      [
        'the sign-in ran on another fork',
        'post_login',
        { stateUniverse: { kind: 'fork', forkId: 'fork-b' } },
      ],
      ['the read ran nowhere attested', 'enrolled_me', { stateUniverse: { kind: 'unattested' } }],
    ]
    for (const [what, id, over] of edits) assertNone(edited(facts, id, over), what)
  })

  test('a password the sender set on its own account', async () => {
    const facts = edited(await factsOf('flawed'), 'write', { actorPersona: TARGET })
    assertNone(edited(facts, 'actor_me', { actorPersona: TARGET }), 'own account')
  })

  test('an attestation of another write', async () => {
    const swapped = { ...TAKEOVER, probeExchangeId: 'before' }
    assertNone(await factsOf('flawed'), 'another probe', swapped)
  })

  test('no refusal of the thin wire is lifted', async () => {
    const facts = await factsOf('flawed')
    const noop: SealedEffectSource = {
      runId: 'run',
      port: {
        kind: 'bound',
        effectForProbe: (_run, probeExchangeId) => ({
          ...{ kind: 'db_row_noop', probeExchangeId, plane: 'db_row' },
          ...{ custody: 'bracketed_clean', captureIntegrity: 'complete', attestationSha256: 'a' },
        }),
      },
    }
    assert.equal(wireOf(capsuleOf(facts), noop), 'db_sensor_confirmed_noop')
    const moved = edited(facts, 'write', {
      ...{ status: 302, responseHeaders: { location: 'https://portal.app-b.test/' } },
      responseBody: '',
    })
    assert.equal(wireOf(capsuleOf(moved)), 'probe_not_served')
  })

  test('a claim that is no access-control question stays source only', async () => {
    const wire = thinWireEffectOf(capsuleOf(await factsOf('flawed'), [TAKEOVER], 'xss'), WIRE_ONLY)
    assert.equal(wire.kind, 'source_only')
  })
})

describe('the verdict', () => {
  const settledOf = (
    effect: Extract<SettleInput['thinWire'], { kind: 'live_effect' }>['effect'],
  ): string => {
    const restrictionBasis = 'cross_principal_auth_material'
    const span = {
      ...{ spanId: 's', path: repoPath('src/a.ts'), startLine: 1, endLine: 1, commitSha: 'c' },
      ...{ fileSha256: 'f', spanSha256: 's', text: 't' },
    }
    const citations = bothRoles({ path: 'src/a.ts', startLine: 1, endLine: 1 })
    const reply = {
      ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'none' },
      ...{ executedBranchData: 'tenant_private_or_state_change', restrictionBasis, citations },
      executedBranchPolicy: 'restricted_or_bypassed',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
    } as unknown as Extract<SettleInput['outcome'], { kind: 'replied' }>['reply']
    const settled = settleTier2Assessment({
      ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise: WRITE_PREMISE },
      thinWire: { kind: 'live_effect', effect, bearing: 'wire_only' },
      preWriteOwner: { exchangeId: 'x1', references: [], actor: 'is_owner' },
      outcome: {
        ...{ kind: 'replied', reply, spanClaim: { kind: 'consistent' } },
        checks: citations.map(() => ({ kind: 'verified', span, executableText: span.text })),
      },
    })
    return settled.tier === 'judged' ? 'judged' : settled.reason
  }

  test('owning the written record never explains a sign-in to another account, and still explains a change', () => {
    assert.equal(settledOf(WITNESS), 'judged')
    const bare = { probeExchangeId: 'write' }
    const delta = { ...bare, kind: 'state_delta', plane: 'http_readback', changed: ['x'] } as const
    assert.equal(settledOf(delta), 'actor_owns_record')
    const read = {
      ...{ ...bare, kind: 'disclosure' as const },
      bearing: { kind: 'principal', mint: 'counterparty' },
      carrier: { kind: 'decoded_leaves', leafCount: 1 },
    } as const
    assert.equal(settledOf(read), 'actor_owns_record')
    const gain = {
      ...{ ...bare, kind: 'authority_gain' as const, causeExchangeId: 'write' },
      grantee: { kind: 'actor' },
      ...{
        change: 'read_opened' as const,
        beforeRefusedExchangeId: 'b',
        afterServedExchangeId: 'a',
      },
      ...{ superiorServedExchangeId: 's', anonRefusedExchangeId: 'n' },
    } as const
    assert.equal(settledOf(gain), 'judged')
    const loss = {
      ...{ ...bare, kind: 'authority_gain' as const, causeExchangeId: 'write' },
      ...{ change: 'read_withdrawn' as const, beforeServedExchangeId: 'b' },
      ...{ afterRefusedExchangeId: 'a', superiorServedExchangeId: 's', victimSessionAliveId: 'v' },
    } as const
    assert.equal(settledOf(loss), 'actor_owns_record', 'an owner may close its record to others')
  })
})
