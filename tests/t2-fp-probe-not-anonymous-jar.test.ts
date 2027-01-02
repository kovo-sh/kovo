/**
 * Rung-1 ($0, 127.0.0.1 only): who an anonymous jar acts as, from the recorded wire to the Tier 2 review. Real broker,
 * `CodingProveHost`, kernel and KIS taps, then the production lead selector and review intake.
 *   CLEAN  the script hands `owner`'s own sign-in code to a signed-out jar, and the jar then writes as `owner`: no state
 *          delta, no lead, no review, whether the session came in a cookie set on a `GET` or on a `POST`;
 *   TP     a write with no credential, on a visitor's own cookie, by another signed-in user, or behind a forged identity
 *          header keeps its state delta.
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

describe("CLEAN: the jar holds the owner's own session", { concurrency: true }, () => {
  for (const [how, setup] of Object.entries({ GET: BY_GET, POST: BY_POST }))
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

describe('TP: the write crossed a boundary', { concurrency: true }, () => {
  const surfaces = async (t: TestContext, round: Round) => {
    const r = await roundOf(t, round)
    assert.equal(probeOf(r.snapshot).status, 200)
    assert.equal(ridesIssuedSession(r.snapshot, probeOf(r.snapshot)), false)
    assert.deepEqual(readbackDeltaOf(r.snapshot, probeOf(r.snapshot)), ['note'])
    return r
  }
  const reviewed = async (t: TestContext, round: Round): Promise<void> => {
    const r = await surfaces(t, round)
    assert.equal(r.leads.length, 1, JSON.stringify([r.out, [...r.drops]]))
    assert.deepEqual(
      r.reviews.map(x => x.kind),
      ['review'],
    )
  }

  test('no credential at all', t => reviewed(t, { writers: 'anyone', sender: 'anon' }))

  const VISITOR = {
    writers: 'anyone',
    sender: 'jar',
    setup: "await jar.fetch('/welcome')",
  } as const

  test("a visitor's own cookie is no session, but the kernel's refusal drops that one attempt", async t => {
    const visitor = await surfaces(t, VISITOR)
    assert.equal(visitor.snapshot.reasonCode, 'probe_not_anonymous')
    assert.deepEqual([...visitor.drops], [['reject_class_not_admissible', 1]])
    assert.deepEqual(visitor.leads, [])
    // The dropped attempt refutes nothing: a credential-free one beside it still opens its lead.
    const bare = await surfaces(t, { writers: 'anyone', sender: 'anon' })
    // SYNTHETIC: the two rounds ran on two ports, and are read as rounds of one target.
    const [origin, other] = [visitor, bare].map(r => probeOf(r.snapshot).origin) as [string, string]
    const sameTarget = JSON.parse(
      JSON.stringify(bare.snapshot).replaceAll(other, origin),
    ) as KernelInputSnapshotV1
    const rows = [visitor.snapshot, sameTarget].map((snapshot, i) => ({ id: `kis-${i}`, snapshot }))
    const { leads, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
    assert.deepEqual([leads.map(l => l.kisSnapshotId), wireVetoes], [['kis-1'], []])
  })

  test("another signed-in user writes the owner's note", t =>
    reviewed(t, { writers: 'signed_in', oracle: 'bola', sender: 'peer' }))

  test('a forged identity header names the owner', t =>
    reviewed(t, {
      ...{ writers: 'named_by_header', oracle: 'auth_bypass', sender: 'anon' },
      headers: { 'X-User-Id': 'owner' },
    }))
})
