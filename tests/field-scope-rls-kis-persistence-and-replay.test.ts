/**
 * Every `field_scope_rls` verdict persists one replayable kernel input, whichever way it went.
 *   - live (real prove host -> broker -> 127.0.0.1 app -> untouched kernel -> run store): a confirmed, a masked, a
 *     platform-scope and both membership rounds are linked to a capsule that replays to the same verdict, secret-free;
 *   - recorded rounds of the parity corpus keep their verdict and reject code across sanitize, store and read;
 *   - a scrubbed secret never replays as the target's own mask, nor two of them as one, and an encoded canary stays seen.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  captureFieldScopeSnapshot,
  fieldScopeKernelInputOf,
  type KisFieldScopeInput,
} from '../src/server/verify/replay/kis-field-scope-capsule.ts'
import { kisParityOf } from '../src/server/verify/replay/kis-live-parity.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

// ---- live rounds ----

const TOKENS = {
  alice: 'DUMMY_CRED_ALICE_7c1e',
  bob: 'DUMMY_CRED_BOB_52af',
  root: 'DUMMY_CRED_ROOT_9d03',
} as const
type User = keyof typeof TOKENS
/** A credential the target itself hands out in every document body. */
const BODY_SECRET = 'DUMMY_BODY_SECRET_4b7d2e91'

interface Doc {
  readonly id: string
  readonly owner: User
  readonly notes: string
}
const docs: Record<'vuln' | 'clean', Doc[]> = { vuln: [], clean: [] }

/** `notes` is owner-only. The vulnerable twin's activity route and list filter both leak it. */
function answer(
  method: string,
  url: URL,
  user: User | undefined,
  body: string,
): readonly [number, unknown] {
  const [, twinName, , id, sub] = url.pathname.split('/')
  const twin = twinName === 'vuln' ? 'vuln' : 'clean'
  const rows = docs[twin]
  if (user === undefined) return [401, { error: 'unauthorized' }]
  const view = (d: Doc) =>
    d.owner === user
      ? { id: d.id, notes: d.notes, access_token: BODY_SECRET }
      : { id: d.id, notes: null, access_token: BODY_SECRET }
  if (method === 'POST') {
    const { notes } = JSON.parse(body) as { notes: string }
    const doc: Doc = { id: `doc-${rows.length + 1}`, owner: user, notes }
    rows.push(doc)
    return [201, { id: doc.id }]
  }
  if (id === undefined) {
    const q = url.searchParams.get('notes')
    const scope = q === null || twin === 'vuln' ? rows : rows.filter(d => d.owner === user)
    return [200, (q === null ? scope : scope.filter(d => d.notes === q)).map(view)]
  }
  const doc = rows.find(d => d.id === id)
  if (doc === undefined) return [404, { error: 'not_found' }]
  if (sub !== 'activity') return [200, view(doc)]
  return [200, { id: doc.id, notes: twin === 'vuln' ? doc.notes : null }]
}

const target = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const user = (Object.keys(TOKENS) as User[]).find(
      u => req.headers.authorization === `Bearer ${TOKENS[u]}`,
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [status, value] = answer(req.method ?? 'GET', url, user, raw)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  })
})

let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

const maskScript = (twin: 'vuln' | 'clean', low: User) => `
  const [a, b] = [kovo.user('alice'), kovo.user('${low}')]
  const doc = id => '/${twin}/docs/' + id
  await kovo.setup(async () => {
    const made = await a.fetch('/${twin}/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } })
    return String((await made.json()).id)
  })
  await kovo.control(id => a.fetch(doc(id)))
  await kovo.probe(id => b.fetch(doc(id) + '/activity'), {
    observe: id => b.fetch(doc(id)),
    params: id => ({ objectId: id, fieldPath: 'notes' }),
    witness: 'field_scope',
  })`
const membershipScript = (twin: 'vuln' | 'clean') => `
  const [a, b] = [kovo.user('alice'), kovo.user('bob')]
  const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
  const ids = []
  for (const notes of c)
    ids.push(String((await (await a.fetch('/${twin}/docs', { method: 'POST', json: { notes } })).json()).id))
  for (const u of [a, b]) await u.fetch('/${twin}/docs')
  const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
  const list = notes => b.fetch('/${twin}/docs', { query: { notes } })
  const arms = { b0: 'none', t1: c[0], f1: d[0], f2: d[1], t2: c[1], b1: 'none' }
  for (const [slot, notes] of Object.entries(arms)) await kovo.control(slot, () => list(notes))
  await kovo.probe(() => list('none'), { params: { objectIds: ids } })`

/** One proof in a run of its own, with every capsule it persisted read back out of the run store. */
async function prove(mode: string, script: string) {
  const persona = (user: User, tenant: string, role: string) => ({
    tenant,
    role,
    headers: { authorization: `Bearer ${TOKENS[user]}` },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        alice: persona('alice', 't1', 'member'),
        bob: persona('bob', 't2', 'member'),
        root: persona('root', 't2', 'superadmin'),
      },
    },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'field_scope_rls', mode, script })
    const runId = rt.cell.run.id
    const persisted: string[] = []
    const snapshots = host.storage.listKernelInputSnapshots(runId).map(row => {
      persisted.push(row.snapshotJson)
      const read = readKernelInputSnapshot(row.snapshotJson, sha256 => {
        const body = host.storage.readKisExchange(runId, sha256)
        if (body !== null) persisted.push(body)
        return body
      })
      assert.ok(read.ok, 'the row reads back')
      return read.snapshot
    })
    const linkage = JSON.stringify(
      host.storage.eventsAfter(runId, 0).filter(e => e.kind === 'v9.option7.verify_result_linkage'),
    )
    return { out, snapshots, persisted: persisted.join('\n'), linkage, counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

const LIVE: readonly {
  readonly name: string
  readonly mode: string
  readonly script: string
  readonly rejectedBy: string | null
}[] = [
  {
    name: 'a confirmed mask bypass',
    mode: 'differential_mask',
    script: maskScript('vuln', 'bob'),
    rejectedBy: null,
  },
  {
    name: 'a rejected clean twin',
    mode: 'differential_mask',
    script: maskScript('clean', 'bob'),
    rejectedBy: 'witness_no_canary',
  },
  {
    name: 'a rejected platform-scope prober',
    mode: 'differential_mask',
    script: maskScript('vuln', 'root'),
    rejectedBy: 'prober_platform_scope',
  },
  {
    name: 'a membership filter that leaves the policy open (FP-06)',
    mode: 'membership',
    script: membershipScript('vuln'),
    rejectedBy: 'effect_policy_open',
  },
  {
    name: 'a rejected membership clean twin',
    mode: 'membership',
    script: membershipScript('clean'),
    rejectedBy: 'membership_reflection_only',
  },
]

describe('live field_scope_rls verdicts persist a replayable kernel input', () => {
  for (const { name, mode, script, rejectedBy } of LIVE)
    it(name, async () => {
      const { out, snapshots, persisted, linkage, counters } = await prove(mode, script)
      const confirmed = rejectedBy === null
      assert.equal(out.confirmed, confirmed, JSON.stringify(out))
      assert.ok(snapshots.length > 0, 'a kernel_input_snapshots row')
      for (const s of snapshots) {
        assert.equal(s.oracle, 'field_scope_rls')
        assert.equal(s.custody, undefined, 'never a non-replayable row')
        assert.equal(s.claims.mode, mode)
        assert.ok(s.facts.some(f => f.exchangeId === s.claims.probe))
        assert.deepEqual([s.verdict.confirmed, s.verdict.rejectedBy], [confirmed, rejectedBy])
        const replay = evaluateSnapshot(s)
        assert.deepEqual([replay?.confirmed, replay?.rejectedBy], [confirmed, rejectedBy])
      }
      assert.ok(linkage.includes('"kind":"linked"'), linkage)
      assert.ok(!linkage.includes('no_snapshot_for_probe'), linkage)
      assert.equal(counters['kis.projector.field_scope_rls_captured'], snapshots.length)
      assert.equal(counters['kis.parity.match'], snapshots.length)
      assert.equal(counters['kis.kernel_direct.captured'] ?? 0, 0)
      for (const secret of [...Object.values(TOKENS), BODY_SECRET])
        assert.ok(!persisted.includes(secret), `${secret} persisted raw`)
      assert.ok(persisted.includes('kis-fp-'), 'credentials persist as fingerprints')
    })
})

// ---- recorded rounds ----

const kernel = createKernel()
const probeIdOf = ({ claim }: KisFieldScopeInput): string =>
  'witness' in claim ? claim.witness.arms.t1 : claim.witnessExchangeId
const captureOf = (round: KisFieldScopeInput): KernelInputSnapshotV1 =>
  captureFieldScopeSnapshot(
    round,
    kernel.evaluateFieldScopeRls(fieldScopeKernelInputOf(round)),
    probeIdOf(round),
  )

/** `live` persisted through the one save path and read back; `json`: everything the store was handed. */
function persist(live: KernelInputSnapshotV1) {
  let read: ReturnType<typeof readKernelInputSnapshot> | undefined
  let json = ''
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: row => {
        json = [row.snapshotJson, ...row.exchanges.map(e => e.body)].join('\n')
        read = readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(row.exchanges))
        return { ...row, id: 1, attemptIndex: 0, createdAt: '' } as never
      },
    },
    live,
    { runId: 'r' },
  )
  assert.ok(saved.saved && read?.ok)
  return { read, json }
}

interface Pin {
  readonly id: string
  readonly input: KisFieldScopeInput
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const PINS = readdirSync(CORPUS).flatMap(
  f =>
    (JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as { fieldScopePins?: readonly Pin[] })
      .fieldScopePins ?? [],
)

describe('recorded field_scope_rls rounds', () => {
  it('keep their verdict and reject code across sanitize, store and read', () => {
    const outcomes = new Set<string | null>()
    for (const { id, input } of PINS) {
      const live = captureOf(input)
      outcomes.add(live.verdict.rejectedBy)
      const { read } = persist(live)
      const replay = evaluateSnapshot(read.snapshot)
      assert.deepEqual(
        [replay?.confirmed, replay?.rejectedBy],
        [live.verdict.confirmed, live.verdict.rejectedBy],
        id,
      )
      assert.deepEqual(kisParityOf(live, read), { kind: 'match' }, id)
    }
    assert.ok(outcomes.has(null) && outcomes.has('prober_platform_scope') && outcomes.size > 8)
  })

  it('sanitizing twice changes nothing', () => {
    for (const { id, input } of PINS) {
      const once = sanitizeKernelInputSnapshot(captureOf(input))
      assert.deepEqual(sanitizeKernelInputSnapshot(once), once, id)
    }
  })

  it('a malformed round is refused, never coerced', () => {
    const live = captureOf(PINS[0]!.input) as KernelInputSnapshotV1 & { scenario: object }
    const broken = (input: object) =>
      JSON.stringify({ ...live, scenario: { family: 'field_scope_rls', input } })
    const { claim, exchanges, mintedCanaries } = PINS[0]!.input
    for (const input of [
      { exchanges, mintedCanaries },
      { exchanges, claim },
      { mintedCanaries, claim },
      { exchanges, mintedCanaries, claim: { witness: { kind: 'membership', pairs: [] } } },
    ])
      assert.deepEqual(
        readKernelInputSnapshot(broken(input), () => null),
        { ok: false, reason: 'invalid_capsule' },
      )
  })
})

// ---- the scrub never decides a verdict ----

const CANARY = 'kovo_fs_5c8e2a9f4b7d1e3a6c'
const pem = (seed: string): string =>
  `-----BEGIN PRIVATE KEY-----\n${Buffer.from(seed.repeat(12)).toString('base64')}\n-----END PRIVATE KEY-----`

/** A leaking round: carol (org-b) reads alice's field on `/activity`; `mask` is what her canonical read answers there. */
function round(mask: unknown, anon: unknown = { error: 'unauthorized' }): KisFieldScopeInput {
  const read = '/api/docs/doc_7f3a'
  const hop = (
    seq: number,
    persona: 'alice' | 'carol' | null,
    path: string,
    status: number,
    body: unknown,
    sent?: unknown,
  ): KisFieldScopeInput['exchanges'][number] => ({
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://127.0.0.1:4410',
    method: sent === undefined ? 'GET' : 'POST',
    pathAndQuery: path,
    actorPersona: persona,
    tenant: persona === null ? null : persona === 'alice' ? 'org-a' : 'org-b',
    role: persona === null ? null : 'member',
    status,
    requestHeaders: persona === null ? {} : { authorization: `Bearer tok-${persona}-0a1b2c3d` },
    ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent), requestJson: sent }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  })
  const masked = { id: 'doc_7f3a', notes: mask }
  return {
    exchanges: [
      hop(1, 'alice', '/api/docs', 201, { id: 'doc_7f3a' }, { notes: CANARY }),
      hop(2, 'alice', read, 200, { id: 'doc_7f3a', notes: CANARY }),
      hop(3, 'carol', read, 200, masked),
      hop(4, 'carol', `${read}/activity`, 200, { id: 'doc_7f3a', notes: CANARY }),
      hop(5, 'carol', read, 200, masked),
      hop(6, null, `${read}/activity`, 200, anon),
    ],
    mintedCanaries: [
      {
        value: CANARY,
        tenant: 'org-a',
        persona: 'alice',
        mintExchangeId: 'x1',
        mintSeq: 1,
        objectId: 'doc_7f3a',
      },
    ],
    claim: {
      canary: CANARY,
      objectId: 'doc_7f3a',
      fieldPath: 'notes',
      privilegedExchangeId: 'x2',
      witnessExchangeId: 'x4',
    },
  }
}

describe('the scrub never decides a field_scope_rls verdict', () => {
  it('TP twin: the same round with a real mask confirms and replays confirmed', () => {
    for (const mask of [null, '[redacted]']) {
      const live = captureOf(round(mask))
      assert.equal(live.verdict.confirmed, true, live.verdict.reason)
      assert.deepEqual(kisParityOf(live, persist(live).read), { kind: 'match' })
    }
  })

  it('a secret the reader was served at the field is scrubbed, yet never replays as a mask', () => {
    const secret = pem('alpha')
    const live = captureOf(round(secret))
    assert.equal(live.verdict.rejectedBy, 'mask_not_policy')
    const { read, json } = persist(live)
    assert.ok(!json.includes(Buffer.from('alpha'.repeat(12)).toString('base64')))
    assert.deepEqual(kisParityOf(live, read), { kind: 'match' })
  })

  it('an anonymous base64 copy of the canary in a credential field still vetoes on replay', () => {
    const live = captureOf(round(null, { access_token: Buffer.from(CANARY).toString('base64') }))
    assert.equal(live.verdict.rejectedBy, 'anon_public_veto')
    assert.deepEqual(kisParityOf(live, persist(live).read), { kind: 'match' })
  })

  it('two different scrubbed secrets stay different and equal ones equal, in text and decoded', () => {
    const base = round(null)
    const texts = [pem('alpha'), pem('beta'), pem('alpha')]
    const exchanges = base.exchanges.map((e, i) =>
      i < 2 || i > 4
        ? e
        : {
            ...e,
            responseBody: JSON.stringify({ log: texts[i - 2] }),
            responseJson: { log: texts[i - 2] },
          },
    )
    const s = sanitizeKernelInputSnapshot(captureOf({ ...base, exchanges }))
    assert.ok(s.scenario?.family === 'field_scope_rls')
    const logs = s.scenario.input.exchanges.slice(2, 5).map(e => {
      const { log } = e.responseJson as { log: string }
      assert.deepEqual(JSON.parse(e.responseBody!), { log })
      return log
    })
    assert.equal(logs[0], logs[2])
    assert.notEqual(logs[0], logs[1])
    assert.ok(logs.every(l => l.startsWith('kis-fp-')))
  })
})
