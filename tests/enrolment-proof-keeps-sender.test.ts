/**
 * Who sent each request of a `cross_account_enrollment` proof, from the recorded wire to the lead selection: a real
 * brokered round on 127.0.0.1, the production capture, its stored row read back, then the production selector.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isAnonymousKisFact } from '../src/server/verify/policy-corroboration/wire-request.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { isActorlessKisFact } from '../src/server/verify/replay/kis-capsule-arms.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import {
  DECOY,
  FACTOR,
  fixture,
  PERSONAS,
  SCRIPT,
  sha256,
} from './helpers/cross-account-enrollment-round.ts'
import { reviewsOf } from './helpers/service-event-round.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBER: LoopbackPersona = {
  ...{ handle: 'member', tenant: 'tenant-one', role: 'member' },
  token: 'fixture-member-session',
}
const PEOPLE = [...PERSONAS, MEMBER]

/** `line` must be in the shared script, so an edit of it can never silently leave the round as it was. */
function swap(script: string, line: string, by: string): string {
  assert.ok(script.includes(line), `the shared script holds: ${line}`)
  return script.replace(line, by)
}
const LINEAGE =
  "lineage: { kind: 'jar_registered', freshIdentifierMint: freshId, registrationHops: [ref('prerequisite')], actorMe: ref('aliveBefore') }"
/** The shared round whose actor is `sender` instead of an account it registered itself. */
const sentBy = (sender: string): string =>
  swap(
    swap(SCRIPT, 'const principalA = kovo.jar()', `const principalA = ${sender}`),
    LINEAGE,
    "lineage: { kind: 'credential_free' }",
  )

const ENROL = "principalA.fetch('/enroll', { method: 'POST', json: { account: 'principal_b' } })"
/** The owner lists the keys of the account right before and right after the enrolment. */
const withKeyList = (script: string): string =>
  swap(
    swap(
      swap(
        script,
        "let key = ''",
        "let key = ''\nconst keyName = kovo.mint('mutationCanary')\nawait owner.fetch('/keys')",
      ),
      ENROL,
      "principalA.fetch('/enroll', { method: 'POST', json: { account: 'principal_b', name: keyName } })",
    ),
    "await kovo.control('enrolledMe'",
    "await owner.fetch('/keys')\nawait kovo.control('enrolledMe'",
  )

/** The shared target, whose owner can also list the names of the keys on the account. */
function keyListing(enforcesOwnership: boolean) {
  const route = fixture(enforcesOwnership)
  const keys: { readonly name: string }[] = []
  return (req: FixtureRequest): FixtureReply => {
    if (req.url.pathname === '/keys')
      return req.actor === 'principal_b' ? [200, { keys }] : [403, { error: 'forbidden' }]
    const reply = route(req)
    if (req.url.pathname === '/enroll' && reply[0] === 201)
      keys.push({ name: String(req.json['name']) })
    return reply
  }
}

const readBack = (snapshot: KernelInputSnapshotV1) => {
  const { leads, drops } = selectWireLeads({ rows: [{ id: 'proof', snapshot }], confirmed: [] })
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  assert.ok(probe, 'the enrolment request is a fact of the proof')
  return { snapshot, probe, leads, dropped: [...drops.keys()] }
}

/** The accounts the capture itself lists for the judged round, without the run's own roster the store adds to them. */
function accountsOf({ scenario, verdict }: KernelInputSnapshotV1): readonly string[] {
  assert.ok(scenario?.family === 'cross_account_enrollment')
  const { family, input } = scenario
  return captureScenarioSnapshot({ family, input, verdict })
    .personas.map(p => `${p.handle}@${p.tenantRef}`)
    .sort()
}

async function roundOf(t: TestContext, script: string, enforcesOwnership = false) {
  const origin = await startJsonFixture(t, PEOPLE, keyListing(enforcesOwnership))
  const kis = loopbackKisCapture(t, origin, PEOPLE)
  const { host, factLog } = loopbackProveHost(t, origin, PEOPLE, { kernelSnapshots: kis.port })
  const identities = new Map(PEOPLE.map(p => [p.handle, [p.handle]]))
  assert.equal(bindProberIdentityPort(factLog, identities), true)
  const out = await kis.prove(host, {
    oracle: 'cross_account_enrollment',
    mode: 'factor_handoff',
    script,
    args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
  })
  assert.deepEqual(kis.failures, [])
  const row = kis.rows.find(r => r.oracle === 'cross_account_enrollment')
  const snapshot = row && kis.read(row)
  assert.ok(row && snapshot?.scenario, `the round sealed its proof: ${JSON.stringify(out)}`)
  return { out, kis, row, ...readBack(snapshot) }
}

const BY_MEMBER = sentBy("kovo.user('member')")

test('a signed-in member enrols into another account: an open lead that names the member', async t => {
  const { out, snapshot, probe, leads, dropped } = await roundOf(t, withKeyList(BY_MEMBER))
  assert.deepEqual([out.confirmed, out.reasonCode], [false, 'actor_authority_foreign'])
  assert.deepEqual([leads.length, dropped], [1, []])
  assert.equal(leads[0]!.probeExchangeId, probe.exchangeId)
  assert.deepEqual([probe.actorPersona, probe.actorTenant], ['member', 'tenant-one'])
  assert.equal(isAnonymousKisFact(snapshot, probe), false)
  assert.equal(snapshot.opId, 'POST /enroll')
  assert.deepEqual(
    reviewsOf(leads, snapshot).map(r => r.kind),
    ['review'],
  )
  assert.deepEqual(accountsOf(snapshot), [
    'member@tenant-one',
    'peer@tenant-one',
    'principal_b@tenant-one',
  ])
})

test('a proof stored before its accounts were listed still opens, with its verdict unchanged', async t => {
  const { kis, row, snapshot } = await roundOf(t, withKeyList(BY_MEMBER))
  const stored = JSON.parse(row.snapshotJson) as Record<string, unknown>
  assert.ok(Array.isArray(stored['personas']) && stored['personas'].length > 0)
  const older = kis.read({ ...row, snapshotJson: JSON.stringify({ ...stored, personas: [] }) })
  assert.ok(older, 'the older proof opens')
  assert.deepEqual(older.personas, [])
  assert.deepEqual([older.outcome, older.verdict], [snapshot.outcome, snapshot.verdict])
  const replayed = evaluateSnapshot(older)
  assert.deepEqual(
    [replayed?.confirmed, replayed?.reasonCode],
    [older.verdict.confirmed, older.verdict.reasonCode],
  )
  const { probe, leads } = readBack(older)
  assert.deepEqual([probe.actorPersona, leads.length], ['member', 1])
})

test('an enrolment that was only accepted names its sender, and no lead rests on it alone', async t => {
  const { probe, leads, dropped } = await roundOf(t, BY_MEMBER)
  assert.equal(probe.actorPersona, 'member')
  assert.deepEqual([leads, dropped], [[], ['reject_class_not_admissible']])
})

test('clean twin: a refused enrolment opens no lead', async t => {
  const { out, probe, leads, dropped } = await roundOf(t, withKeyList(BY_MEMBER), true)
  assert.equal(out.confirmed, false)
  assert.deepEqual([probe.actorPersona, probe.status], ['member', 403])
  assert.deepEqual([leads, dropped], [[], ['probe_not_live_2xx']])
})

test('an enrolment sent with no credential stays anonymous', async t => {
  const { out, snapshot, probe, leads, dropped } = await roundOf(
    t,
    withKeyList(sentBy("kovo.user('anonymous')")),
  )
  assert.equal(out.confirmed, false)
  assert.equal(isAnonymousKisFact(snapshot, probe), true)
  assert.deepEqual([leads, dropped], [[], ['probe_anonymous_on_access_control']])
})

test('a sender the host could not attest is unknown: neither anonymous nor signed in', async t => {
  // A credential of the script's own beside the member's: the host cannot say whom the target took the request for.
  const script = swap(
    BY_MEMBER,
    ENROL,
    "principalA.fetch('/enroll', { method: 'POST', headers: { 'x-api-key': 'script-own-9c1e' }, json: { account: 'principal_b' } })",
  )
  const { out, snapshot, probe, leads, dropped } = await roundOf(t, script)
  assert.deepEqual([out.confirmed, out.reasonCode], [false, 'cae_arm_unattested'])
  assert.equal(probe.armIdentity?.kind, 'unattested')
  assert.deepEqual([probe.actorPersona, isActorlessKisFact(probe)], [null, true])
  assert.equal(isAnonymousKisFact(snapshot, probe), false)
  assert.deepEqual([leads, dropped], [[], ['probe_operation_unbound']])
})

test('an account the round registered itself is still read as signed out, and its round still confirms', async t => {
  const { out, snapshot, probe } = await roundOf(t, SCRIPT)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(isAnonymousKisFact(snapshot, probe), true)
  assert.deepEqual(accountsOf(snapshot), ['peer@tenant-one', 'principal_b@tenant-one'])
})
