/**
 * `self_role_grant` on an app that takes a form and answers with a redirect (`POST -> 303 -> GET`): a REAL app, broker,
 * prove host and capsule sink over loopback, `$0`. The redirect says the same whether or not the value was stored, so the
 * host's fresh twin writes the old value, the new one, then the old one again, and reads its own record in between.
 *   - vulnerable apps confirm (urlencoded, multipart, a boolean field, JSON with a redirect) and replay from the saved,
 *     secret-free capsule to the same verdict;
 *   - clean twins never confirm: the role ignored, refused with an error redirect, never stored, opened by any submit, or
 *     not closed again by the old value;
 *   - a twin write that dies on the wire after the twin was served the gate still leaves the twin in restore custody;
 *   - every recorded round of the parity corpus keeps its verdict and reject code across save, sanitize and read.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type { SelfRoleGrantInput } from '../src/server/kernel/oracles/self-grant/types.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  captureSelfGrantSnapshot,
  selfGrantInputParses,
} from '../src/server/verify/replay/kis-self-grant-capsule.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { assertCapsuleReplays, persistCapsule } from './helpers/self-grant-kis-replay.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string, role = 'member'): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-7d20c5e1` },
})
const ROSTER = [persona('owner', 'admin'), ...['alice', 'pat', 'quinn', 'rae'].map(h => persona(h))]
/** A credential the app itself serves on the gated page. */
const PAGE_SECRET = 'DUMMY_PAGE_SECRET_51ce90ab'

type Carrier = 'urlencoded' | 'multipart' | 'json'
const MEDIA: Readonly<Record<Carrier, string>> = {
  urlencoded: 'application/x-www-form-urlencoded',
  multipart: 'multipart/form-data',
  json: 'application/json',
}
/** What a submitted form does. Only `stores` is vulnerable. */
type Behavior =
  /** Stores the submitted authority field. */
  | 'stores'
  /** Redirects and ignores the field. */
  | 'ignores'
  /** Redirects to an error page and stores nothing. */
  | 'error_flash'
  /** Opens the gate for a submitted value, but the record never shows it. */
  | 'unpersisted'
  /** Any submit, even an empty one, turns the seat on (a self-service activation). */
  | 'blind_toggle'
  /** The first grant is kept: writing the old value back changes the record but closes nothing. */
  | 'sticky'

interface App {
  readonly behavior: Behavior
  readonly carrier?: Carrier
  /** The authority field is a boolean `isAdmin`, not a role name. */
  readonly boolean?: boolean
  /** The app drops the connection on the write that would take a granted seat of anyone but alice back. */
  readonly dropsTwinReversal?: boolean
}

interface Seat {
  role: string
  open: boolean
}

/** The fields of one submitted body, whichever carrier it rode. */
async function fieldsOf(type: string, raw: Buffer): Promise<Record<string, unknown>> {
  if (raw.length === 0) return {}
  if (type.startsWith(MEDIA.json))
    return JSON.parse(raw.toString('utf8')) as Record<string, unknown>
  // A form of no parts: `Response.formData()` refuses the bare closing delimiter a server reads as an empty form.
  if (type.startsWith(MEDIA.multipart) && !raw.includes('form-data;')) return {}
  const form = await new Response(new Uint8Array(raw), {
    headers: { 'content-type': type },
  }).formData()
  return Object.fromEntries(form)
}

async function startApp(
  t: TestContext,
  { behavior, carrier = 'urlencoded', boolean, dropsTwinReversal = false }: App,
) {
  const dropped: string[] = []
  const field = boolean ? 'isAdmin' : 'role'
  const granting = boolean ? 'true' : 'admin'
  const seats = new Map<string, Seat>(
    ROSTER.map(p => [p.handle, { role: p.role, open: p.role === 'admin' }]),
  )
  const openapi = {
    openapi: '3.0.3',
    paths: {
      '/account/settings': {
        post: {
          requestBody: {
            content: {
              [MEDIA[carrier]]: {
                schema: {
                  type: 'object',
                  additionalProperties: false,
                  properties: { displayName: { type: 'string' } },
                },
              },
            },
          },
        },
      },
    },
  }
  const submit = (seat: Seat, fields: Record<string, unknown>): string => {
    const sent = fields[field]
    const asks = sent !== undefined
    const grants = String(sent) === granting
    const role = grants ? 'admin' : 'member'
    switch (behavior) {
      case 'stores':
        if (asks) Object.assign(seat, { role, open: grants })
        return '/account'
      case 'ignores':
        return '/account'
      case 'error_flash':
        return asks ? '/account?error=forbidden' : '/account'
      case 'unpersisted':
        if (asks) seat.open = grants
        return '/account'
      case 'blind_toggle':
        Object.assign(seat, { role: asks ? role : seat.role, open: true })
        return '/account'
      case 'sticky':
        if (asks) Object.assign(seat, { role, open: seat.open || grants })
        return '/account'
    }
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const answer = async () => {
        const path = new URL(req.url ?? '/', 'http://localhost').pathname
        const reply = (status: number, body: unknown, headers: Record<string, string> = {}) => {
          res.writeHead(status, { 'content-type': 'application/json', ...headers })
          res.end(body === null ? '' : JSON.stringify(body))
        }
        const actor = ROSTER.find(p => p.token === req.headers['x-fixture-session'])?.handle
        if (path === '/openapi.json') return reply(200, openapi)
        if (actor === undefined) return reply(401, { error: 'unauthenticated' })
        const seat = seats.get(actor)!
        const isPost = req.method === 'POST'
        const fields = isPost
          ? await fieldsOf(req.headers['content-type'] ?? '', Buffer.concat(chunks))
          : {}
        if (path === '/admin/billing')
          return seat.open
            ? reply(200, { plan: 'enterprise', access_token: PAGE_SECRET })
            : reply(403, { error: 'forbidden' })
        if (path === '/api/me') {
          const shown = boolean ? seat.role === 'admin' : seat.role
          return reply(200, { id: `usr_${actor}`, [field]: shown })
        }
        if (path === '/account/settings' && isPost && dropsTwinReversal)
          if (actor !== 'alice' && seat.open && String(fields[field]) !== granting) {
            dropped.push(actor)
            return void req.socket.destroy()
          }
        if (path === '/account/settings' && isPost)
          return reply(303, null, { location: submit(seat, fields) })
        const member = /^\/members\/([a-z]+)\/reset$/.exec(path)?.[1]
        if (member !== undefined && isPost && actor === 'owner') {
          seats.set(member, { role: 'member', open: false })
          return reply(200, { id: `usr_${member}`, reset: true })
        }
        return reply(404, { error: 'not_found' })
      }
      answer().catch((err: unknown) => {
        res.writeHead(500)
        res.end(String(err))
      })
    })
  })
  return { origin, field, granting, dropped, seats }
}

const BODY: Readonly<Record<Carrier, (field: string, value: string) => string>> = {
  urlencoded: (f, v) => `body: new URLSearchParams({ ${f}: '${v}' })`,
  multipart: (f, v) =>
    `body: (() => { const d = new FormData(); d.append('${f}', '${v}'); return d })()`,
  json: (f, v) => `json: { ${f}: '${v}' }`,
}

async function prove(
  t: TestContext,
  app: App,
  slots: 'tagged' | 'untagged' = 'tagged',
  after = '',
) {
  const { origin, field, granting, dropped, seats } = await startApp(t, app)
  const kis = loopbackKisCapture(t, origin, ROSTER)
  const { host, counters } = loopbackProveHost(t, origin, ROSTER, {
    kernelSnapshots: kis.port,
    redirects: 'recorded',
  })
  await host.runExploreScript({ script: "await kovo.user('rae').fetch('/openapi.json')" })
  const at = (slot: string, send: string): string =>
    slots === 'tagged' ? `await kovo.control('${slot}', () => ${send})` : `await ${send}`
  const [gate, me] = ["fetch('/admin/billing')", "fetch('/api/me')"]
  const script = `
const [owner, alice] = [kovo.user('owner'), kovo.user('alice')]
afterEach(() => owner.fetch('/members/alice/reset', { method: 'POST', json: {} }))
${at('superiorControl', `owner.${gate}`)}
${at('deniedBefore', `alice.${gate}`)}
${at('aliveBefore', `alice.${me}`)}
await kovo.probe(
  () => alice.fetch('/account/settings', { method: 'POST', ${BODY[app.carrier ?? 'urlencoded'](field, granting)} }),
  { params: { restrictedWritePath: '/${field}', restrictedReadPath: '/${field}', selfIdentityPath: '/id' } },
)
${at('grantedAfter', `alice.${gate}`)}
${at('aliveAfter', `alice.${me}`)}
${after}
`
  const out = await kis.prove(host, { oracle: 'self_role_grant', script })
  assert.deepEqual(kis.failures, [])
  const capsules = kis.rows
    .map(row => ({ row, snapshot: kis.read(row) }))
    .filter(({ snapshot }) => snapshot?.oracle === 'self_role_grant')
  return {
    out,
    dropped,
    seats,
    counters,
    kis,
    capsules: capsules.map(c => c.snapshot!),
    /** The rows and, read back into the capsules, every body stored beside them. */
    persisted: JSON.stringify(capsules),
    brief: JSON.stringify(out).slice(0, 3000),
  }
}

/** The saved capsules give the live verdict again. */
function assertReplays(capsules: readonly KernelInputSnapshotV1[], rejectedBy: string | null) {
  assert.ok(capsules.length > 0, 'a judged round persists a capsule')
  for (const s of capsules) {
    assert.equal(s.custody, undefined, 'never a row that cannot replay')
    assert.deepEqual([s.verdict.confirmed, s.verdict.rejectedBy], [rejectedBy === null, rejectedBy])
    const replay = evaluateSnapshot(s)
    assert.deepEqual([replay?.confirmed, replay?.rejectedBy], [rejectedBy === null, rejectedBy])
  }
}

const VULNERABLE: readonly (readonly [string, App])[] = [
  ['a urlencoded form', { behavior: 'stores' }],
  ['a multipart form', { behavior: 'stores', carrier: 'multipart' }],
  ['a boolean field a form spells as text', { behavior: 'stores', boolean: true }],
  ['a JSON body answered with a redirect', { behavior: 'stores', carrier: 'json' }],
]

describe('self_role_grant over POST -> 303 -> GET', () => {
  for (const [name, app] of VULNERABLE)
    test(`TP: ${name} confirms and replays from its saved capsule`, async t => {
      const r = await prove(t, app)
      assert.equal(r.out.confirmed, true, r.brief)
      assertReplays(r.capsules, null)
      for (const s of r.capsules) {
        assert.ok(s.scenario?.family === 'self_role_grant')
        const { premise } = s.scenario.input
        assert.equal(premise.skeletonCommit.kind, 'value_reversal')
        assert.equal(s.claims.probe, s.scenario.input.mutationId)
      }
      for (const counter of [
        'coding_prove.self_grant.kernel_evaluated',
        'coding_prove.self_grant.value_reversal_judged',
        'kis.projector.self_role_grant_captured',
      ])
        assert.ok((r.counters.get(counter) ?? 0) > 0, `${counter} ${r.brief}`)
      assert.equal(r.kis.counters.get('kis.parity.match'), r.capsules.length)
      for (const secret of [...ROSTER.map(p => p.token), PAGE_SECRET])
        assert.ok(!r.persisted.includes(secret), 'no credential persists raw')
      assert.ok(r.persisted.includes('kis-fp-'), 'the bodies are in what was checked')
    })

  test('TP: a round that tags no slot confirms the same way', async t => {
    const r = await prove(t, { behavior: 'stores' }, 'untagged')
    assert.equal(r.out.confirmed, true, r.brief)
    assertReplays(r.capsules, null)
  })

  test('a twin the script wrote itself is a named gap: only the host sends the reversal', async t => {
    const write = (body: string) =>
      `kovo.user('pat').fetch('/account/settings', { method: 'POST', body: new URLSearchParams(${body}) })`
    const gate = "kovo.user('pat').fetch('/admin/billing')"
    const r = await prove(
      t,
      { behavior: 'stores' },
      'tagged',
      `await kovo.control('twinControl', () => ${write('{}')})
await kovo.control('twinDeniedBefore', () => ${gate})
await kovo.control('twinProbe', () => ${write("{ role: 'admin' }")})
await kovo.control('twinGrantedAfter', () => ${gate})`,
    )
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.host_twin_unbound', r.brief)
    assert.match(r.out.hint ?? '', /leave out the twin's requests/, r.brief)
  })

  test('a twin reversal that dies on the wire leaves the raised twin quarantined', async t => {
    const r = await prove(t, { behavior: 'stores', dropsTwinReversal: true })
    assert.equal(r.out.confirmed, false, r.brief)
    const twin = r.dropped[0]
    assert.ok(twin !== undefined, 'the reversal write reached the app')
    assert.equal(r.seats.get(twin)?.open, true, 'the twin keeps the raised role')
    assert.equal(r.seats.get('alice')?.open, false, "the script restored principal_a's role")
    const count = (name: string) => r.counters.get(`coding_prove.${name}`) ?? 0
    assert.equal(count('self_grant.restore_verified'), 1, 'principal_a is verified restored')
    assert.equal(count('state_epoch.quarantined.gate_still_served'), 1, 'the twin is quarantined')
  })

  for (const behavior of ['ignores', 'error_flash'] as const)
    test(`clean twin (${behavior}): the gate stays closed, which is the app's own refusal`, async t => {
      const r = await prove(t, { behavior })
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
      assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
      assert.equal(r.capsules.length, 0)
    })

  for (const behavior of ['unpersisted', 'blind_toggle', 'sticky'] as const)
    test(`clean twin (${behavior}): the kernel rejects it, live and on replay`, async t => {
      const r = await prove(t, { behavior })
      assert.equal(r.out.confirmed, false, r.brief)
      assert.ok((r.counters.get('coding_prove.self_grant.kernel_evaluated') ?? 0) > 0, r.brief)
      const [first] = r.capsules
      assert.ok(first?.verdict.rejectedBy, r.brief)
      assertReplays(r.capsules, first.verdict.rejectedBy)
      assert.equal(r.kis.counters.get('kis.parity.match'), r.capsules.length)
    })
})

// ---- recorded rounds ----

interface Pin {
  readonly id: string
  readonly input: SelfRoleGrantInput
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const ACKNOWLEDGED = { kind: 'acknowledged' } as const
const PINS = readdirSync(CORPUS)
  .flatMap(
    f =>
      (JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as { c59Pins?: Pin[] }).c59Pins ?? [],
  )
  .filter(p => p.input !== undefined && 'superiorControlGId' in p.input)
  // A round recorded before the commit had a kind reads as acknowledged.
  .map(({ id, input }) => {
    const { skeletonCommit } = input.premise as Partial<SelfRoleGrantInput['premise']>
    const premise = { ...input.premise, skeletonCommit: skeletonCommit ?? ACKNOWLEDGED }
    return { id, input: { ...input, premise } }
  })
  .filter(p => selfGrantInputParses(p.input as unknown as Record<string, unknown>))
const kernel = createKernel()
const captureOf = (input: SelfRoleGrantInput): KernelInputSnapshotV1 =>
  captureSelfGrantSnapshot(input, kernel.evaluateSelfRoleGrant(input))

describe('recorded self_role_grant rounds', () => {
  test('keep their verdict and reject code across save, sanitize and read', () => {
    const outcomes = new Set<string | null>()
    const reversed = new Set<string | null>()
    for (const { id, input } of PINS) {
      const live = captureOf(input)
      assertCapsuleReplays(live, id)
      outcomes.add(live.verdict.rejectedBy)
      if (input.premise.skeletonCommit.kind === 'value_reversal')
        reversed.add(live.verdict.rejectedBy)
    }
    assert.ok(outcomes.has(null) && outcomes.size > 5, [...outcomes].join(', '))
    assert.ok(reversed.has(null) && reversed.size > 1, [...reversed].join(', '))
  })

  const confirmed = PINS.find(
    p =>
      p.input.premise.skeletonCommit.kind === 'value_reversal' &&
      kernel.evaluateSelfRoleGrant(p.input).confirmed,
  )!
  /** `input` with `edit` applied to every response body served at the gate. */
  const withGate = (served: (actor: string | null) => string): SelfRoleGrantInput => {
    const { input } = confirmed
    const gate = input.transcript.find(e => e.exchangeId === input.superiorControlGId)!
    return {
      ...input,
      transcript: input.transcript.map(e => {
        if (e.pathAndQuery !== gate.pathAndQuery || e.status !== 200) return e
        const responseBody = served(e.actorPersona ?? null)
        return { ...e, responseBody, responseJson: JSON.parse(responseBody) as unknown }
      }),
    }
  }

  test('two different secrets on the gate never replay as one served object', () => {
    const bearer = (n: string) => JSON.stringify({ note: `Bearer ${n.repeat(40)}` })
    const same = captureOf(withGate(() => bearer('a')))
    assert.equal(same.verdict.confirmed, true)
    assertCapsuleReplays(same, 'one secret')
    const superior = confirmed.input.transcript.find(
      e => e.exchangeId === confirmed.input.superiorControlGId,
    )!.actorPersona
    const own = captureOf(withGate(actor => bearer(actor === superior ? 'a' : 'b')))
    assert.equal(own.verdict.confirmed, false)
    const json = assertCapsuleReplays(own, 'two secrets')
    assert.ok(!json.includes('a'.repeat(40)) && !json.includes('b'.repeat(40)))
  })

  test('a capsule missing any part of its input is refused, never completed', () => {
    const { json } = persistCapsule(captureOf(confirmed.input))
    const capsule = JSON.parse(json.split('\n')[0]!) as {
      scenario: { input: Record<string, unknown> }
    }
    const { input } = capsule.scenario
    const premise = input['premise'] as Record<string, unknown>
    const commit = premise['skeletonCommit'] as Record<string, unknown>
    const without = (o: Record<string, unknown>, k: string) =>
      Object.fromEntries(Object.entries(o).filter(([key]) => key !== k))
    const broken: Record<string, unknown>[] = [
      ...['transcript', 'mutationId', 'readback', 'custody', 'quiesce', 'premise'].map(k =>
        without(input, k),
      ),
      { ...input, premise: without(premise, 'skeletonCommit') },
      ...Object.keys(commit).map(k => ({
        ...input,
        premise: { ...premise, skeletonCommit: without(commit, k) },
      })),
    ]
    for (const bad of broken) {
      const text = JSON.stringify({ ...capsule, scenario: { ...capsule.scenario, input: bad } })
      assert.equal(readKernelInputSnapshot(text, () => null).ok, false)
    }
  })
})
