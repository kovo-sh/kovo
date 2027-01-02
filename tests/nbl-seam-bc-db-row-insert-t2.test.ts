/**
 * Rung 1 (`<5s`, `$0`, loopback only): an anonymous upload answers `201` and no page names it, so only the host's seven
 * database reads show that its row landed. The round refused no sibling route, so the kernel can never confirm it
 * (`db_insert_sibling_guard_missing`); the reads are sealed all the same and the policy review reads the new row off them.
 * Every capsule is sealed by the production prove host over a real SQLite file and read back through the production codec.
 *   - TP: the upload route forgot its session check; the capsule opens one Tier 2 lead on a `db_row` state delta;
 *   - CLEAN: a library anyone may read, an upload kept out of the library, one rolled back, and a guarded upload open none,
 *     and neither does the TP capsule with one recorded fact changed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { before, describe, it, type TestContext } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isLivePrgProbe } from '../src/server/verify/leads/lead-prg-probe.ts'
import { anonCrossingProofOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { dbInsertEffectOf } from '../src/server/verify/policy-corroboration/db-insert-effect.ts'
import {
  admissibleLiveEffectOf,
  thinWireEffectOf,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  responseLeavesOf,
  stateLeavesOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  loopbackProveHost,
  mediaUploadProveHost,
  newLabFile,
  senderOf,
  TWO_TENANTS,
  type LoopbackApp,
  type MediaUploadVariant,
  type SnapshotPortOf,
} from './helpers/media-upload-prove-host.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { loopbackKisCapture } from './helpers/universal-prove-loopback.ts'

/** The agent's round; `sibling`: it also has an anonymous write of a sibling route refused. */
const scriptOf = (sibling: boolean): string => `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
await kovo.control(() => upload('owner'))
${sibling ? "await kovo.users.anon.fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })" : ''}
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => upload('anonymous'))
`

type HostOf = (snapshots: SnapshotPortOf) => ReturnType<typeof loopbackProveHost>

function prove(t: Pick<TestContext, 'after'>, variant: MediaUploadVariant, sibling = false) {
  const hostOf: HostOf = snapshots =>
    mediaUploadProveHost(t as TestContext, variant, 'plain', undefined, snapshots)
  return proveOn(t, hostOf, sibling)
}

async function proveOn(t: Pick<TestContext, 'after'>, hostOf: HostOf, sibling = false) {
  const captures: ReturnType<typeof loopbackKisCapture>[] = []
  const { host, counters } = await hostOf((origin, seats) => {
    const personas = seats.map(({ id, tenant, role }) => ({ handle: id, tenant, role, token: id }))
    const kis = loopbackKisCapture(t as TestContext, origin, personas)
    captures.push(kis)
    return kis.port
  })
  const [kis] = captures
  assert.ok(kis)
  const out = await kis.prove(host, { oracle: 'missing_authentication', script: scriptOf(sibling) })
  const capsules = kis.rows.flatMap(row => {
    const snapshot = kis.read(row)
    return snapshot?.causal?.family === 'missing_authentication' ? [snapshot] : []
  })
  const count = (name: string): number => counters.get(`coding_prove.db_row_insert.${name}`) ?? 0
  return { out, capsules, count, debug: JSON.stringify([out.reasonCode, [...counters]]) }
}

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

/**
 * A library whose page also lists an activity feed. A signed-in upload inserts a `media` and an `activity` row; an
 * anonymous one leaves the same two rows (`published`) or only an activity note that it was held (`held`). The sibling
 * folder route writes nothing and serves nobody: `401` without a session, `403` with one.
 */
function activityApp(anonymousUpload: 'published' | 'held'): LoopbackApp {
  const file = newLabFile()
  const seed = new DatabaseSync(file)
  seed.exec(`CREATE TABLE media (id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE activity (id TEXT PRIMARY KEY, event TEXT NOT NULL);`)
  seed.close()
  const handler: LoopbackApp['handler'] = (req, res) => {
    const json = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    const { actor, isMember } = senderOf(req)
    if (req.method === 'POST' && req.url?.endsWith('/media/folders'))
      return json(actor === null ? 401 : 403, { error: 'refused' })
    const db = new DatabaseSync(file)
    try {
      if (req.method === 'GET') {
        if (actor === null) return json(401, { error: 'unauthenticated' })
        if (!isMember) return json(403, { error: 'forbidden' })
        const all = (sql: string) => db.prepare(sql).all()
        return json(200, {
          media: all('SELECT id FROM media ORDER BY rowid'),
          activity: all('SELECT id, event FROM activity ORDER BY rowid'),
        })
      }
      if (actor !== null && !isMember) return json(403, { error: 'forbidden' })
      const isHeld = actor === null && anonymousUpload === 'held'
      if (!isHeld)
        db.prepare('INSERT INTO media (id, name) VALUES (?, ?)').run(randomUUID(), 'scan.txt')
      const event = isHeld ? 'upload_held' : 'upload_added'
      db.prepare('INSERT INTO activity (id, event) VALUES (?, ?)').run(randomUUID(), event)
      return json(isHeld ? 202 : 201, { ok: true })
    } finally {
      db.close()
    }
  }
  return { file, handler, seats: TWO_TENANTS, isRolledBack: false }
}

/** What each policy-review reader says of the capsule's probe. */
function readingsOf(snapshot: KernelInputSnapshotV1) {
  const probe = probeOf(snapshot)
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  const row = dbInsertEffectOf(snapshot, probe)
  const effect = settled.kind === 'live_effect' ? settled.effect : null
  const admitted = admissibleLiveEffectOf(snapshot, probe)
  const crossing = anonCrossingProofOf(snapshot, probe, {
    hasAnonymousWriteEffect: false,
    isWithheldElsewhere: false,
    anonymousRefusals: [],
    secrets: [],
  })
  const { leads } = selectWireLeads({ rows: [{ id: 'row', snapshot }], confirmed: [] })
  return {
    fact: row?.kind === 'db_row_mutation' ? row.table : null,
    wire: effect?.kind === 'state_delta' ? effect.plane : null,
    admitted: admitted?.kind === 'state_delta' ? admitted.plane : null,
    crossing: crossing?.kind ?? null,
    leads: leads.length,
  }
}
const SEEN = {
  ...{ fact: 'media', wire: 'db_row', admitted: 'db_row' },
  ...{ crossing: 'anonymous_write_effect', leads: 1 },
}
const UNSEEN = { fact: null, wire: null, admitted: null, crossing: null, leads: 0 }

type Causal = NonNullable<KernelInputSnapshotV1['causal']>
type InsertCausal = Extract<Causal, { readonly family: 'missing_authentication' }>
type Create = Extract<InsertCausal['mutation'], { readonly kind: 'create' }>

function createOf({ causal }: KernelInputSnapshotV1) {
  assert.ok(causal?.family === 'missing_authentication' && causal.mutation.kind === 'create')
  return { causal, create: causal.mutation }
}

const withCausal = (s: KernelInputSnapshotV1, causal: InsertCausal): KernelInputSnapshotV1 =>
  ({ ...s, causal }) as KernelInputSnapshotV1
/** SYNTHETIC: the capsule with part of its cited create changed. */
function withCreate(
  s: KernelInputSnapshotV1,
  change: (create: Create) => Partial<Create>,
): KernelInputSnapshotV1 {
  const { causal, create } = createOf(s)
  return withCausal(s, { ...causal, mutation: { ...create, ...change(create) } })
}
/** SYNTHETIC: the capsule with one recorded exchange changed. */
const withFact = (
  s: KernelInputSnapshotV1,
  id: string,
  change: Partial<KisFact>,
): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.exchangeId === id ? { ...f, ...change } : f)),
})

describe('a round that refused no sibling route', () => {
  const closers: (() => unknown)[] = []
  let sealed: KernelInputSnapshotV1
  before(async () => {
    const t = { after: (close: () => unknown) => void closers.push(close) }
    const { out, capsules, count, debug } = await prove(t as TestContext, 'vulnerable')
    for (const close of closers.toReversed()) await close()
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('confirmed'), 0, debug)
    assert.equal(count('unarmed.db_insert_sibling_guard_missing'), 1, debug)
    assert.equal(count('no_sibling_guard_captured'), 1, debug)
    assert.equal(count('vetoed.arm_uncited'), 0, debug)
    assert.equal(count('read.complete'), 7, debug)
    assert.equal(capsules.length, 1, debug)
    sealed = capsules[0]!
  })

  it('keeps its own rejection and seals the reads with no guard cited', () => {
    const { create } = createOf(sealed)
    assert.equal(sealed.outcome, 'rejected')
    assert.equal(sealed.failedStage, 'arm_uncited')
    assert.deepEqual(
      [create.siblingGuard, create.siblingGuardServed, create.bracket.negControlExchangeId],
      ['', '', ''],
    )
  })

  it('TP: every policy-review reader sees the row the anonymous upload left', () => {
    assert.deepEqual(readingsOf(sealed), SEEN)
  })

  it('TP: an upload answered with a redirect is a committed write on the same row', () => {
    const landed = { status: 303, responseHeaders: { location: '/thanks' }, responseBody: '' }
    const redirected = withFact(sealed, sealed.claims.probe, { ...landed, responseJson: undefined })
    const probe = probeOf(redirected)
    assert.equal(isLivePrgProbe(redirected, probe, [probe]), true)
    assert.deepEqual(readingsOf(redirected), SEEN)
    const unread = withCreate(redirected, () => ({ ownerAfter: 'absent' }))
    assert.equal(isLivePrgProbe(unread, probeOf(unread), [probeOf(unread)]), false)
  })

  it('CLEAN: one changed fact leaves no effect, no crossing and no lead', () => {
    const { causal, create } = createOf(sealed)
    const { bracket } = create
    const { probe } = causal
    const other = (id: string) =>
      sealed.facts.find(f => f.exchangeId !== id && f.method === 'POST')!
    const owner = sealed.facts.find(f => f.exchangeId === create.ownerAfter)!
    const quiet = bracket.originQuiesce
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the bracket names another probe': withCausal(sealed, {
        ...causal,
        probe: other(probe).exchangeId,
      }),
      'no signed-in create is recorded': withCreate(sealed, () => ({ create: 'absent' })),
      'the signed-in create was refused': withFact(sealed, create.create, { status: 403 }),
      'no owner read before is recorded': withCreate(sealed, () => ({ ownerBefore: 'absent' })),
      'no owner read after is recorded': withCreate(sealed, () => ({ ownerAfter: 'absent' })),
      'the owner read after was refused': withFact(sealed, create.ownerAfter, { status: 403 }),
      'the owner already saw the row': withFact(sealed, create.ownerBefore, {
        responseBody: owner.responseBody,
        responseJson: owner.responseJson,
      }),
      'an anonymous caller is served the page': withFact(sealed, causal.control.anonRead, {
        status: 200,
        responseBody: owner.responseBody,
        responseJson: owner.responseJson,
      }),
      'the origin was not quiesced': withCreate(sealed, () => ({
        bracket: { ...bracket, originQuiesce: { kind: 'unquiesced' } },
      })),
      'a foreign write may have landed': withCreate(sealed, () => ({
        bracket: {
          ...bracket,
          originQuiesce: { ...quiet, epochDelta: 99 } as typeof quiet,
        },
      })),
      'two reads are swapped': withCreate(sealed, () => ({
        bracket: { ...bracket, s2PostNeg: bracket.s3PostProbe, s3PostProbe: bracket.s2PostNeg },
      })),
      'a read is of another catalog': withCreate(sealed, () => ({
        bracket: {
          ...bracket,
          s3PostProbe: { ...bracket.s3PostProbe, catalogDigest: 'f'.repeat(64) },
        },
      })),
      'the probe ran outside its reads': withFact(sealed, probe, { sentOrder: 0, doneOrder: 0 }),
      'the probe has no recorded order': withFact(sealed, probe, { sentOrder: null }),
    }
    for (const [name, twin] of Object.entries(twins)) {
      const { fact, wire, admitted, crossing, leads } = readingsOf(twin)
      assert.deepEqual(
        { fact, wire, crossing, leads },
        { fact: null, wire: null, crossing: null, leads: 0 },
        name,
      )
      assert.equal(admitted, null, name)
    }
  })

  /** SYNTHETIC: the capsule with one more anonymous exchange, sealed as the prove round seals its own (no flag). */
  const withStranger = (change: Partial<KisFact>): KernelInputSnapshotV1 => {
    const { causal } = createOf(sealed)
    const anonRead = sealed.facts.find(f => f.exchangeId === causal.control.anonRead)!
    assert.equal(anonRead.actorPersona, 'anonymous')
    assert.equal(anonRead.isAnonymous, undefined)
    const stranger = { ...anonRead, exchangeId: 'synthetic:stranger', responseJson: undefined }
    return { ...sealed, facts: [...sealed.facts, { ...stranger, ...change }] }
  }
  const lateFeed = (responseBody: string): KernelInputSnapshotV1 => {
    const order = createOf(sealed).create.bracket.s4Persist.span.endOrder
    const last = Math.max(order, ...sealed.facts.map(f => f.doneOrder ?? 0))
    const placed = { sentOrder: last + 1, doneOrder: last + 2 }
    return withStranger({ method: 'GET', path: '/feed', status: 200, responseBody, ...placed })
  }

  it('CLEAN: a later anonymous page that shows the row, or cannot be read, leaves no effect', () => {
    const { create } = createOf(sealed)
    const owner = sealed.facts.find(f => f.exchangeId === create.ownerAfter)!
    assert.ok(owner.responseBody)
    assert.deepEqual(readingsOf(lateFeed(owner.responseBody)), UNSEEN, 'shows the row')
    assert.deepEqual(readingsOf(lateFeed('')), UNSEEN, 'cannot be read')
  })

  it('TP: a later anonymous page without the row, or an empty answer before the probe, changes nothing', () => {
    assert.deepEqual(readingsOf(lateFeed('{"items":[]}')), SEEN)
    const first = Math.min(...sealed.facts.map(f => f.sentOrder ?? Infinity))
    const placed = { sentOrder: first - 2, doneOrder: first - 1 }
    const early = { method: 'POST', path: '/hits', status: 201, responseBody: '', ...placed }
    assert.deepEqual(readingsOf(withStranger(early)), SEEN)
  })

  /** A typed refusal on a `200`: it serves no data, whatever its words name. */
  const refusal = (message: string) => {
    const body = { error: { code: 'FORBIDDEN', message } }
    return { responseBody: JSON.stringify(body), responseJson: body }
  }
  const rowIdOf = (): string => {
    const { create } = createOf(sealed)
    const idsOf = (id: string): string[] =>
      (sealed.facts.find(f => f.exchangeId === id)!.responseBody ?? '').split('"')
    const earlier = new Set(idsOf(create.ownerBefore))
    const id = idsOf(create.ownerAfter).findLast(v => v.length === 20 && !earlier.has(v))
    assert.ok(id)
    return id
  }

  it('CLEAN: an owner read that only refuses shows neither that the row was missing nor that it is there', () => {
    const { create } = createOf(sealed)
    const before = withFact(sealed, create.ownerBefore, refusal('not now'))
    assert.deepEqual(readingsOf(before).fact, null, 'before')
    const after = withFact(sealed, create.ownerAfter, refusal(`${rowIdOf()} is locked`))
    assert.deepEqual(readingsOf(after).fact, null, 'after')
  })

  it('TP: a later refusal shows a stranger nothing; CLEAN: unless it names the row', () => {
    assert.deepEqual(readingsOf(lateFeed(refusal('not now').responseBody)), SEEN)
    assert.deepEqual(readingsOf(lateFeed(refusal(`${rowIdOf()} is locked`).responseBody)), UNSEEN)
  })

  describe('a GraphQL answer with errors and no data, sent to a stranger', () => {
    const nested = (leaf: unknown): unknown =>
      Array.from({ length: 20 }).reduce((inner: unknown) => ({ inner }), leaf)
    const shapes: Readonly<Record<string, (message: string) => readonly unknown[]>> = {
      'more nodes than the host walks': message => [
        ...Array.from({ length: 5000 }, () => ({ message: 'busy' })),
        { message },
      ],
      'deeper than the host walks': message => [
        { message: 'busy', extensions: { cause: nested(message) } },
      ],
    }
    const graphqlAnswer = (errors: readonly unknown[], when: 'before' | 'after') => {
      const orders = sealed.facts.flatMap(f => [f.sentOrder ?? 0, f.doneOrder ?? 0])
      const { endOrder } = createOf(sealed).create.bracket.s4Persist.span
      const first = Math.min(...orders)
      const at = when === 'before' ? first - 2 : Math.max(endOrder, ...orders) + 1
      const snapshot = withStranger({
        ...{ method: 'POST', path: '/graphql', requestBody: { query: '{ feed { id } }' } },
        ...{ status: 200, responseBody: JSON.stringify({ data: null, errors }) },
        ...{ sentOrder: at, doneOrder: at + 1 },
      })
      const stranger = snapshot.facts.at(-1)!
      assert.equal(stateLeavesOf(stranger).kind, 'no_state')
      return { snapshot, leaves: responseLeavesOf(stranger).kind }
    }

    for (const [name, errorsOf] of Object.entries(shapes))
      it(`${name}: CLEAN after the probe, TP before it`, () => {
        const late = graphqlAnswer(errorsOf(`${rowIdOf()} is locked`), 'after')
        assert.equal(late.leaves, 'truncated')
        assert.deepEqual(readingsOf(late.snapshot), UNSEEN)
        const early = graphqlAnswer(errorsOf('not now'), 'before')
        assert.equal(early.leaves, 'truncated')
        assert.deepEqual(readingsOf(early.snapshot), SEEN)
      })

    it('TP: a later one read to its end that does not name the row changes nothing', () => {
      for (const errors of [[{ message: 'not now' }], [{}]])
        assert.deepEqual(readingsOf(graphqlAnswer(errors, 'after').snapshot), SEEN)
    })
  })

  it('CLEAN: an upload held for review leaves only its activity note, never the created resource', async t => {
    const { out, capsules, debug } = await proveOn(t, snapshots =>
      loopbackProveHost(t, activityApp('held'), snapshots),
    )
    assert.equal(out.confirmed, false, debug)
    assert.equal(capsules.length, 1, debug)
    const [held] = capsules
    const { create } = createOf(held!)
    assert.deepEqual([create.siblingGuard, create.bracket.negControlExchangeId], ['', ''])
    assert.deepEqual(readingsOf(held!), UNSEEN)
  })

  it('TP: an anonymous upload that leaves every row the signed-in one does is seen', async t => {
    const { out, capsules, debug } = await proveOn(t, snapshots =>
      loopbackProveHost(t, activityApp('published'), snapshots),
    )
    assert.equal(out.confirmed, false, debug)
    assert.equal(capsules.length, 1, debug)
    const { fact, ...rest } = readingsOf(capsules[0]!)
    assert.ok(fact === 'media' || fact === 'activity', debug)
    assert.deepEqual({ ...rest, fact: 'media' }, SEEN)
  })

  for (const variant of ['public_library', 'quarantine_only', 'rolled_back'] as const)
    it(`CLEAN: ${variant} seals its reads and opens no lead`, async t => {
      const { out, capsules, count, debug } = await prove(t, variant)
      assert.equal(out.confirmed, false, debug)
      assert.equal(count('confirmed'), 0, debug)
      assert.equal(capsules.length, 1, debug)
      assert.deepEqual(readingsOf(capsules[0]!), UNSEEN)
    })

  it('CLEAN: a guarded upload is read by no bracket', async t => {
    const { out, capsules, count, debug } = await prove(t, 'guarded_upload')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('read.complete'), 0, debug)
    assert.equal(capsules.length, 0, debug)
  })
})

it('a guard that refuses the owner too: Tier 1 still rejects, and the sealed row still reaches review', async t => {
  const { out, capsules, count, debug } = await prove(t, 'guard_unproven', true)
  assert.equal(out.confirmed, false, debug)
  assert.equal(count('vetoed.db_row_insert_sibling_guard_unproven'), 1, debug)
  assert.deepEqual(capsules.map(readingsOf), [SEEN])
})

it('CLEAN: a refused sibling route never makes the activity note of a held upload the created resource', async t => {
  const { out, capsules, count, debug } = await proveOn(
    t,
    snapshots => loopbackProveHost(t, activityApp('held'), snapshots),
    true,
  )
  assert.equal(out.confirmed, false, debug)
  assert.equal(count('vetoed.db_row_insert_sibling_guard_unproven'), 1, debug)
  assert.equal(capsules.length, 1, debug)
  const held = capsules[0]!
  const { create } = createOf(held)
  assert.notEqual(create.siblingGuard, '')
  assert.notEqual(create.bracket.negControlExchangeId, '')
  assert.equal(dbInsertEffectOf(held, probeOf(held)), null)
  assert.deepEqual(readingsOf(held), UNSEEN)
})
