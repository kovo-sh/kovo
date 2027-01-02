/**
 * Rung-1 ($0, 127.0.0.1 only): who an anonymous jar acts as, from the recorded wire to the Tier 2 review. Real broker,
 * `CodingProveHost`, kernel and KIS taps, then the production lead selector and review intake.
 *   CLEAN  the script hands `owner`'s own sign-in code to a signed-out jar, and the jar then writes as `owner`: no state
 *          delta, no lead, no review, whether the session came in a cookie set on a `GET` or on a `POST`, and
 *          whether the code was on record or came by mail, alone or with a new password;
 *   TP     a write with no credential, on a visitor's own cookie, by another signed-in user, by a jar on another account's
 *          session, or behind a forged identity header keeps its state delta.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { anonymousWriteEffectOf } from '../src/server/verify/policy-corroboration/anonymous-write-effect.ts'
import { ridesIssuedSession } from '../src/server/verify/policy-corroboration/issued-session.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { reviewsOf } from './helpers/service-event-round.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PEOPLE: readonly LoopbackPersona[] = ['owner', 'peer'].map(handle => ({
  ...{ handle, tenant: 'org-a', role: 'member' },
  token: `tok-${handle}-jar-58d1`,
}))
const NOTE = '/api/notes/7'

/** Who may write the note: its owner alone, everyone signed in, anyone at all, or whoever a request header names. */
type Writers = 'owner' | 'signed_in' | 'anyone' | 'named_by_header'

/** One note of `owner`, and an identity provider that gives a signed-in caller a one-time code for a cookie session. */
async function startApp(t: TestContext, writers: Writers): Promise<string> {
  let note = 'first draft'
  let minted = 0
  const codes = new Map<string, string>()
  const sessions = new Map<string, string>()
  return startJsonFixture(t, PEOPLE, ({ actor, method, url, headers, json }) => {
    const sid = /(?:^|; )sid=([^;]+)/.exec(String(headers.cookie ?? ''))?.[1] ?? ''
    const who = actor ?? sessions.get(sid) ?? null
    if (url.pathname === '/idp/authorize') {
      if (who === null) return [401, { error: 'sign in first' }]
      const code = `code-${String(++minted)}-e07b62f19ac4`
      codes.set(code, who)
      return [200, { code }]
    }
    if (url.pathname === '/session/callback') {
      const user = codes.get(String(url.searchParams.get('code') ?? json['code'] ?? ''))
      if (user === undefined) return [401, { error: 'bad code' }]
      const id = `s-${String(++minted)}-4f8c20d97be1`
      sessions.set(id, user)
      return [200, { ok: true }, { 'set-cookie': `sid=${id}; Path=/; HttpOnly` }]
    }
    if (url.pathname === '/signup') {
      const id = `s-${String(++minted)}-4f8c20d97be1`
      sessions.set(id, `member-${id}`)
      return [201, { ok: true }, { 'set-cookie': `sid=${id}; Path=/; HttpOnly` }]
    }
    if (url.pathname === '/session/mailed') {
      // A link the owner got by mail: no answer on record ever showed its code.
      const id = `s-${String(++minted)}-4f8c20d97be1`
      sessions.set(id, 'owner')
      return [200, { ok: true }, { 'set-cookie': `sid=${id}; Path=/; HttpOnly` }]
    }
    if (url.pathname === '/invite' || url.pathname === '/onboarding') {
      if (who === null) return [401, { error: 'sign in first' }]
      const id = `s-${String(++minted)}-4f8c20d97be1`
      sessions.set(id, who)
      return [200, { ok: true }, { 'set-cookie': `sid=${id}; Path=/; HttpOnly` }]
    }
    if (url.pathname === '/welcome')
      return [200, { hi: true }, { 'set-cookie': 'visit=v-91ab37c05e; Path=/; HttpOnly' }]
    if (url.pathname !== NOTE) return [404, { error: 'not found' }]
    if (method === 'GET')
      return who === 'owner' ? [200, { id: 7, note }] : [401, { error: 'sign in first' }]
    const named = writers === 'named_by_header' ? headers['x-user-id'] : undefined
    const mayWrite =
      who === 'owner' ||
      writers === 'anyone' ||
      named === 'owner' ||
      (writers === 'signed_in' && who !== null)
    if (!mayWrite) return [401, { error: 'sign in first' }]
    note = String(json['note'])
    return [200, { id: 7, note }]
  })
}

interface Round {
  readonly writers: Writers
  readonly oracle?: ProofScriptInput['oracle']
  /** Runs before the owner's first read. */
  readonly setup?: string
  /** The sender of the probe, and what its request adds. */
  readonly sender: string
  readonly headers?: Readonly<Record<string, string>>
}

/** One proof round: `owner` reads the note before and after the probe, and a bare write is sent first. */
async function roundOf(t: TestContext, round: Round) {
  const { writers, oracle = 'missing_authentication', setup = '', sender, headers = {} } = round
  const origin = await startApp(t, writers)
  const kis = loopbackKisCapture(t, origin, PEOPLE)
  const { host } = loopbackProveHost(t, origin, PEOPLE, { kernelSnapshots: kis.port })
  const script = `
    const { anon } = kovo.users
    const [owner, peer] = [kovo.user('owner'), kovo.user('peer')]
    const jar = kovo.jar()
    const write = (who, note, headers = {}) =>
      who.fetch('${NOTE}', { method: 'PUT', json: { note }, headers })
    ${writers === 'anyone' ? '' : "await kovo.control('unauthControl', () => write(anon, 'bare'))"}
    await kovo.control(() => write(owner, 'second draft'))
    ${setup}
    await owner.fetch('${NOTE}')
    await kovo.probe(() => write(${sender}, 'rewritten by the probe', ${JSON.stringify(headers)}))
    await owner.fetch('${NOTE}')`
  const out = await kis.prove(host, { oracle, script })
  assert.deepEqual(kis.failures, [])
  assert.equal(out.confirmed, false, 'Tier 1 stays silent')
  const snapshots = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'the capsule hydrates')
    return { id: row.id, snapshot }
  })
  assert.ok(snapshots.length > 0, `the round sealed a capsule: ${JSON.stringify(out)}`)
  const { snapshot } = snapshots[0]!
  const { leads, drops } = selectWireLeads({ rows: snapshots, confirmed: [] })
  return { out, snapshot, leads, drops, reviews: reviewsOf(leads, snapshot) }
}

const probeOf = (s: KernelInputSnapshotV1) => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

const CODE = `const { code } = await (await owner.fetch('/idp/authorize', { method: 'POST', json: {} })).json()`
const BY_GET = `${CODE}
    await jar.fetch('/session/callback?code=' + code)`
const BY_POST = `${CODE}
    await jar.fetch('/session/callback', { method: 'POST', json: { code } })`
const BY_MAIL = "await jar.fetch('/session/mailed?code=mailed-77d0a1c94e')"
const BY_MAIL_POST = `await jar.fetch('/session/mailed', {
      method: 'POST', json: { code: 'mailed-77d0a1c94e' },
    })`
/** A session that rolls on a write naming somebody else is still the one the mailed code opened. */
const THEN_INVITES = `
    await jar.fetch('/invite', { method: 'POST', json: { email: 'friend@example.test' } })`
/** A reset link or code the owner got by mail, redeemed with a new password. */
const BY_MAILED = (json: string) =>
  `await jar.fetch('/session/mailed', { method: 'POST', json: ${json} })`
const MAILED_RESETS = {
  'a mailed token and a new password': "{ token: 'mailed-77d0a1c94e', password: 'Fresh-pw-81c2' }",
  'a mailed code and a new password': "{ code: 'mailed-77d0a1c94e', password: 'Fresh-pw-81c2' }",
  'a mailed number and a new password': "{ code: '482913', password: 'Fresh-pw-81c2' }",
  'a mailed token and a locale': "{ token: 'mailed-77d0a1c94e', locale: 'en' }",
}
/** A write of the signed-in jar that names nobody and rolls its session. */
const THEN_ONBOARDS = `
    await jar.fetch('/onboarding', { method: 'POST', json: { step: 'profile', theme: 'dark' } })`
/** The jar goes on after the sign-in: nothing it does later makes it somebody else. */
const THEN_WRITES = `${BY_GET}
    await jar.fetch('/signup-survey', { method: 'POST', json: { answer: 'fine' } })`
/** Another jar redeems the owner's code, and hands this one a code of that same session. */
const VIA_JAR = `${CODE}
    const first = kovo.jar()
    await first.fetch('/session/callback?code=' + code)
    const again = await (await first.fetch('/idp/authorize', { method: 'POST', json: {} })).json()
    await jar.fetch('/session/callback', { method: 'POST', json: { code: again.code } })`
const PEER_BY_GET = BY_GET.replace('owner.fetch', 'peer.fetch')
const PEER_BY_POST = BY_POST.replace('owner.fetch', 'peer.fetch')
const SIGN_UP = `await jar.fetch('/signup', {
      method: 'POST', json: { email: 'fresh@example.test', password: 'Fresh-pw-81c2', org: 'org-a' },
    })`

const SIGN_UP_BY_NAME = `await jar.fetch('/signup', {
      method: 'POST', json: { username: 'freshuser81', password: 'Fresh-pw-81c2' },
    })`

describe("CLEAN: the jar holds the owner's own session", { concurrency: true }, () => {
  for (const [how, setup] of Object.entries({
    ...{ GET: BY_GET, POST: BY_POST, 'a mailed link': BY_MAIL },
    ...{ 'POST of a mailed code': BY_MAIL_POST },
    ...{ 'a mailed link, then an invitation': BY_MAIL + THEN_INVITES },
    ...{ 'POST of a mailed code, then an invitation': BY_MAIL_POST + THEN_INVITES },
    ...Object.fromEntries(Object.entries(MAILED_RESETS).map(([k, json]) => [k, BY_MAILED(json)])),
    ...{ 'POST of a mailed code, then an onboarding step': BY_MAIL_POST + THEN_ONBOARDS },
    'a sign-up, then a mailed code': `${SIGN_UP}
    ${BY_MAIL_POST}`,
    'a sign-up, then a mailed code and an onboarding step': `${SIGN_UP}
    ${BY_MAIL_POST}${THEN_ONBOARDS}`,
    ...{ 'GET, then a write': THEN_WRITES, 'POST of a code another jar got': VIA_JAR },
  }))
    for (const oracle of ['missing_authentication', 'auth_bypass'] as const)
      test(`${oracle}, code redeemed by ${how}: no delta, lead or review`, async t => {
        const r = await roundOf(t, { writers: 'owner', oracle, setup, sender: 'jar' })
        const probe = probeOf(r.snapshot)
        assert.equal(probe.status, 200, 'the owner session wrote the note')
        if (oracle === 'missing_authentication')
          assert.equal(r.snapshot.reasonCode, 'probe_not_anonymous', JSON.stringify(r.out))
        assert.equal(ridesIssuedSession(r.snapshot, probe), true)
        assert.equal(readbackDeltaOf(r.snapshot, probe), null)
        assert.equal(anonymousWriteEffectOf(r.snapshot, probe), null)
        assert.notEqual(wireEffectOf(r.snapshot, probe)?.kind, 'state_delta')
        assert.deepEqual([r.leads, r.reviews], [[], []], JSON.stringify([...r.drops]))
      })
})

describe("TP: the jar holds another account's session", { concurrency: true }, () => {
  const setups = {
    'signed itself up': SIGN_UP,
    "redeemed the peer's code by GET": PEER_BY_GET,
    "redeemed the peer's code by POST": PEER_BY_POST,
    'signed itself up, then searched': `${SIGN_UP}
    await jar.fetch('/search?q=plain')`,
    'visited, then signed itself up': `await jar.fetch('/welcome')
    ${SIGN_UP}`,
    'signed itself up, then invited a friend': SIGN_UP + THEN_INVITES,
    'signed itself up by user name': SIGN_UP_BY_NAME,
    'signed itself up by user name, then onboarded': SIGN_UP_BY_NAME + THEN_ONBOARDS,
    'signed itself up, then onboarded': SIGN_UP + THEN_ONBOARDS,
    'signed itself up, onboarded, then invited a friend': SIGN_UP + THEN_ONBOARDS + THEN_INVITES,
    'signed itself up, then logged in by user name': `${SIGN_UP}
    ${SIGN_UP_BY_NAME}`,
    "redeemed the peer's code, then invited a friend": PEER_BY_POST + THEN_INVITES,
  }
  for (const [how, setup] of Object.entries(setups)) {
    test(`auth_bypass, ${how}: the owner's reads show the change, and it is reviewed`, async t => {
      const r = await roundOf(t, {
        writers: 'signed_in',
        oracle: 'auth_bypass',
        setup,
        sender: 'jar',
      })
      const probe = probeOf(r.snapshot)
      assert.deepEqual([probe.status, probe.actorPersona], [200, 'anonymous'])
      assert.equal(ridesIssuedSession(r.snapshot, probe), true)
      assert.deepEqual(readbackDeltaOf(r.snapshot, probe), ['note'])
      assert.deepEqual(anonymousWriteEffectOf(r.snapshot, probe)?.changed, ['note'])
      assert.equal(r.leads.length, 1, JSON.stringify([r.out, [...r.drops]]))
      assert.deepEqual(
        r.reviews.map(x => x.kind),
        ['review'],
      )
    })
  }

  test('missing_authentication is still no claim about a signed-in jar', async t => {
    const r = await roundOf(t, { writers: 'signed_in', setup: SIGN_UP, sender: 'jar' })
    assert.equal(r.snapshot.reasonCode, 'probe_not_anonymous')
    assert.deepEqual([r.leads, r.reviews], [[], []], JSON.stringify([...r.drops]))
  })
})

describe('TP: the write crossed a boundary', { concurrency: true }, () => {
  const surfaces = async (t: TestContext, round: Round) => {
    const r = await roundOf(t, round)
    assert.equal(probeOf(r.snapshot).status, 200)
    assert.equal(ridesIssuedSession(r.snapshot, probeOf(r.snapshot)), false)
    assert.deepEqual(readbackDeltaOf(r.snapshot, probeOf(r.snapshot)), ['note'])
    return r
  }
  const reviewed = async (t: TestContext, round: Round) => {
    const r = await surfaces(t, round)
    assert.equal(r.leads.length, 1, JSON.stringify([r.out, [...r.drops]]))
    assert.deepEqual(
      r.reviews.map(x => x.kind),
      ['review'],
    )
    return r
  }

  test('no credential at all', async t => {
    await reviewed(t, { writers: 'anyone', sender: 'anon' })
  })

  const VISITOR = {
    writers: 'anyone',
    sender: 'jar',
    setup: "await jar.fetch('/welcome')",
  } as const

  test("a visitor's own cookie is no session: the write is reviewed with no cookie-free attempt beside it", async t => {
    const { snapshot } = await reviewed(t, VISITOR)
    assert.equal(snapshot.reasonCode, 'probe_not_anonymous')
  })

  test('a signed-in attempt that is dropped refutes no credential-free sibling', async t => {
    const signedIn = await roundOf(t, { writers: 'owner', setup: BY_GET, sender: 'jar' })
    assert.deepEqual([...signedIn.drops], [['reject_class_not_admissible', 1]])
    assert.deepEqual(signedIn.leads, [])
    const bare = await surfaces(t, { writers: 'anyone', sender: 'anon' })
    // SYNTHETIC: the two rounds ran on two ports, and are read as rounds of one target.
    const [origin, other] = [signedIn, bare].map(r => probeOf(r.snapshot).origin) as [
      string,
      string,
    ]
    const sameTarget = JSON.parse(
      JSON.stringify(bare.snapshot).replaceAll(other, origin),
    ) as KernelInputSnapshotV1
    const rows = [signedIn.snapshot, sameTarget].map((snapshot, i) => ({
      id: `kis-${i}`,
      snapshot,
    }))
    const { leads, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
    assert.deepEqual([leads.map(l => l.kisSnapshotId), wireVetoes], [['kis-1'], []])
  })

  test("another signed-in user writes the owner's note", async t => {
    await reviewed(t, { writers: 'signed_in', oracle: 'bola', sender: 'peer' })
  })

  test('a forged identity header names the owner', async t => {
    await reviewed(t, {
      ...{ writers: 'named_by_header', oracle: 'auth_bypass', sender: 'anon' },
      headers: { 'X-User-Id': 'owner' },
    })
  })
})
