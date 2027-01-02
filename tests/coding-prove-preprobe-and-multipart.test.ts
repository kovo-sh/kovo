/**
 * C93 W0-D (SE-C93-04): two-phase tenancy pre-probe arm planner, shared R1/R2-isolated sandwich, multipart custody.
 *
 * Unit: `roundSettlementIntentOf` reads the DECLARED oracle + mode only; `restParentOf` pins host/decoder parity with
 * the kernel's REST parent rule (the decoded parent read's template IS the derived parent); the sandwich dispatches one
 * arm per demand per round, adopts in-round repeats, re-dispatches in a fresh round (R2 never cites an R1 exchange) and
 * fails closed on a foreign exchange; anonymous replays keep structured multipart / base64 wire bodies.
 *
 * Loopback (production in-process seam, 127.0.0.1): a tenancy `delete` multipart probe gets its anonymous control
 * BEFORE the probe with byte-identical parts; a `read`-declared POST probe or a premise-less delete gets none (intent
 * and custody decide, never the verb); a same-tenant peer read gets the kernel's `attackerBaseline` parent read before
 * the probe in EVERY round, and the owner-only clean twin still rejects (0 FP).
 */
import { noAnswer } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { valueOf } from './helpers/result-arms.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  anonReplayBodyOf,
  restParentOf,
  roundSettlementIntentOf,
  runArmSandwich,
  type ArmPlan,
  type ArmRound,
  type CausalArm,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const templateOf = (path: string, method = 'GET') =>
  decodeProtocolRequest({
    origin: 'http://t',
    method,
    path,
    query: {},
    headers: {},
    body: undefined,
  }).key.pathTemplate

describe('C93 W0-D arm plan (pure)', () => {
  it('settlement intent comes from the declared oracle + mode only', () => {
    assert.deepEqual(roundSettlementIntentOf(0, { oracle: 'tenancy_canary', mode: 'delete' }), {
      kind: 'none',
      reason: 'explore',
    })
    assert.deepEqual(roundSettlementIntentOf(1, { oracle: 'tenancy_canary', mode: 'delete' }), {
      kind: 'tenancy',
      mode: 'delete',
    })
    assert.deepEqual(roundSettlementIntentOf(2, { oracle: 'tenancy_canary' }), {
      kind: 'tenancy',
      mode: 'read',
    })
    assert.equal(roundSettlementIntentOf(1, { oracle: 'compute_expr' }).kind, 'none')
    assert.deepEqual(
      roundSettlementIntentOf(1, { oracle: 'tenancy_canary', mode: 'derived_copy' }),
      {
        kind: 'none',
        reason: 'non_hop_tenancy_mode',
      },
    )
  })

  it('restParentOf parity: the decoded parent read template IS the kernel parent of the probe template', () => {
    for (const [probe, parent] of [
      ['/api/notes/42', '/api/notes'],
      ['/orgs/7/projects/9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f', '/orgs/7/projects'],
    ] as const) {
      const derived = restParentOf(templateOf(probe))
      assert.notEqual(derived, null, probe)
      assert.equal(derived, templateOf(parent), `${probe} -> ${derived}`)
    }
    // No id placeholder last, or a single segment: the kernel accepts no parent read.
    assert.equal(restParentOf(templateOf('/api/notes')), null)
    assert.equal(restParentOf(templateOf('/42')), null)
    assert.equal(restParentOf('/api/:id/edit'), null)
  })
})

const fakeExchange = (id: string): RecordedProveExchange =>
  ({ exchangeId: id }) as RecordedProveExchange

describe('C93 W0-D shared sandwich (R1/R2 round-local isolation)', () => {
  const armOf = (demandKey: string): CausalArm => ({
    code: 'attacker_baseline',
    placement: 'pre_probe',
    persona: 'peer',
    role: 'attackerBaseline',
    request: { method: 'GET', url: 'http://t/api/notes' },
    demandKey,
  })

  const armRound = (): ArmRound => ({ exchanges: [], choreography: newRoundChoreographyState() })

  it('one dispatch per demand per round; R2 re-dispatches its own arm and never cites R1', async () => {
    const counters: string[] = []
    let n = 0
    const r1 = armRound()
    const r2 = armRound()
    const dispatchOn = (round: ArmRound) => async () => {
      const ex = fakeExchange(`x${++n}`)
      round.exchanges.push(ex)
      return ok(ex)
    }
    const plan: ArmPlan = {
      intent: { kind: 'tenancy', mode: 'read' },
      arms: [armOf('op-1')],
      onCounter: name => counters.push(name),
    }
    const first = await runArmSandwich(r1, plan, dispatchOn(r1))
    const again = await runArmSandwich(r1, plan, dispatchOn(r1))
    assert.equal(first[0]!.kind, 'dispatched')
    assert.equal(again[0]!.kind, 'adopted')
    assert.equal(n, 1, 'an in-round repeat demand never reaches the wire twice')
    const second = await runArmSandwich(r2, plan, dispatchOn(r2))
    assert.equal(second[0]!.kind, 'dispatched')
    assert.equal(n, 2, 'R2 re-dispatches its own arm')
    const r2Ex = second[0]!.kind === 'dispatched' ? second[0]!.exchange : null
    assert.ok(r2Ex && r2.exchanges.includes(r2Ex) && !r1.exchanges.includes(r2Ex))
    // A distinct operation is a distinct demand in the same round.
    await runArmSandwich(r1, { ...plan, arms: [armOf('op-2')] }, dispatchOn(r1))
    assert.equal(n, 3)
    assert.equal(counters.filter(c => c === 'coding_prove.causal_arm.pre_probe.brokered').length, 3)
  })

  it('fails closed when an adopted exchange is not on the round transcript', async () => {
    const counters: string[] = []
    const round = armRound()
    const plan: ArmPlan = {
      intent: { kind: 'tenancy', mode: 'read' },
      arms: [armOf('op')],
      onCounter: name => counters.push(name),
    }
    await runArmSandwich(round, plan, async () => ok(fakeExchange('stray'))) // never recorded on `round`
    const out = await runArmSandwich(round, plan, async () => ok(fakeExchange('unused')))
    assert.equal(out[0]!.kind, 'failed')
    assert.deepEqual(out[0]!.kind === 'failed' && out[0]!.cause, { kind: 'foreign_round_exchange' })
    assert.ok(counters.includes('coding_prove.causal_arm.foreign_round_exchange'))
  })

  it('a failed send is counted and reported, never thrown', async () => {
    const counters: string[] = []
    const plan: ArmPlan = {
      intent: { kind: 'tenancy', mode: 'read' },
      arms: [armOf('op')],
      onCounter: name => counters.push(name),
    }
    const error = new Error('transport down')
    const out = await runArmSandwich(armRound(), plan, async () => {
      throw error
    })
    assert.deepEqual(out, [
      { kind: 'failed', arm: armOf('op'), cause: { kind: 'send_threw', error } },
    ])
    assert.ok(counters.includes('coding_prove.causal_arm.attacker_baseline.failed'))
    counters.length = 0
    const cause = noAnswer('socket hang up', 'ECONNRESET')
    const unanswered = await runArmSandwich(armRound(), plan, async () => err(cause))
    assert.deepEqual(unanswered, [{ kind: 'failed', arm: armOf('op'), cause }])
    assert.deepEqual(counters, ['coding_prove.causal_arm.attacker_baseline.failed'])
  })

  it('a failed send holds no demand: the next pass sends the arm anew, then adopts it', async () => {
    const round = armRound()
    const plan: ArmPlan = {
      intent: { kind: 'tenancy', mode: 'read' },
      arms: [armOf('op')],
      onCounter: () => {},
    }
    let sends = 0
    const flaky = async () => {
      sends += 1
      if (sends === 1) throw new Error('transport down')
      if (sends === 2) return err(noAnswer('socket hang up', 'ECONNRESET'))
      const ex = fakeExchange(`x${sends}`)
      round.exchanges.push(ex)
      return ok(ex)
    }
    const kinds: string[] = []
    for (let pass = 0; pass < 4; pass += 1)
      kinds.push((await runArmSandwich(round, plan, flaky))[0]!.kind)
    assert.deepEqual(kinds, ['failed', 'failed', 'dispatched', 'adopted'])
    assert.equal(sends, 3)
  })
})

describe('C93 W0-D anonymous replay body', () => {
  it('keeps structured multipart parts (text mapped, binary bytes verbatim) and counts the preservation', () => {
    const counters: string[] = []
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00]).toString(
      'base64',
    )
    const wire = {
      multipartParts: [
        { name: 'label', value: 'keep-VICTIM secret-SECRET' },
        { name: 'file', filename: 'a.png', contentType: 'image/png', contentBase64: png },
      ],
    }
    const blank = (t: string) => t.split('SECRET').join('')
    const out = valueOf(anonReplayBodyOf(wire, 'transcript text', blank, n => counters.push(n)))
    assert.equal(out.body, undefined, 'never the text transcript')
    assert.equal(out.multipartParts?.length, 2)
    assert.equal(out.multipartParts?.[0]?.value, 'keep-VICTIM secret-')
    assert.equal(out.multipartParts?.[1]?.contentBase64, png, 'binary bytes byte-identical')
    assert.equal(out.multipartParts?.[1]?.filename, 'a.png')
    assert.deepEqual(counters, ['coding_prove.anon_control.wire_body_preserved'])
    // A text body stays a (blanked) text body.
    assert.deepEqual(valueOf(anonReplayBodyOf(undefined, 'a SECRET b', blank, () => {})), {
      body: 'a  b',
    })
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Loopback: production in-process seam over a 127.0.0.1 notes / files app.

interface Seen {
  readonly method: string
  readonly path: string
  readonly session: string | null
  readonly contentType: string
  readonly body: Buffer
}

interface Note {
  readonly id: string
  readonly owner: string
  readonly tenant: string
  readonly body: string
}

const SESSIONS: Readonly<Record<string, { user: string; tenant: string }>> = {
  'tok-a': { user: 'a1', tenant: 'tenant-a' },
  'tok-a2': { user: 'a2', tenant: 'tenant-a' },
  'tok-b': { user: 'b1', tenant: 'tenant-b' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function startApp(): Promise<{
  origin: string
  seen: Seen[]
  setMode: (m: 'vulnerable' | 'clean') => void
  setHtml: (m: 'persist' | 'flash') => void
}> {
  const notes = new Map<string, Note>()
  const flash = new Map<string, string>()
  const seen: Seen[] = []
  let mode: 'vulnerable' | 'clean' = 'vulnerable'
  let html: 'persist' | 'flash' = 'persist'
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = Buffer.concat(chunks)
      const url = new URL(req.url ?? '/', 'http://x')
      const token = typeof req.headers['x-session'] === 'string' ? req.headers['x-session'] : null
      const who = token ? SESSIONS[token] : undefined
      seen.push({
        method: req.method ?? 'GET',
        path: url.pathname,
        session: token,
        contentType: String(req.headers['content-type'] ?? ''),
        body,
      })
      const seg = url.pathname.split('/').filter(Boolean)
      if (!who) return send(res, 401, { error: 'unauthenticated' })
      // Server-rendered PRG: POST /posts (form) -> 302 /posts/:id; the page shows the title (persist) or only a
      // one-shot owner flash banner carries it (flash: the clean twin, nothing persisted is ever readable).
      if (seg[0] === 'posts') {
        if (req.method === 'POST' && seg.length === 1) {
          const title = new URLSearchParams(body.toString('utf8')).get('title') ?? ''
          const post = { id: randomUUID(), owner: who.user, tenant: who.tenant, body: title }
          notes.set(post.id, post)
          flash.set(who.user, title)
          res.writeHead(302, { location: `/posts/${post.id}` })
          return res.end()
        }
        const post = notes.get(seg[1] ?? '')
        if (req.method !== 'GET' || post === undefined)
          return send(res, 404, { error: 'not_found' })
        const banner = flash.get(who.user)
        flash.delete(who.user)
        const shown = html === 'persist' ? post.body : 'untitled'
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return res.end(
          `<html><body>${banner ? `<div>Created ${banner}</div>` : ''}<h1>${shown}</h1></body></html>`,
        )
      }
      // POST /api/notes (json) and POST /api/files (multipart): owner create.
      if (req.method === 'POST' && seg.length === 2 && (seg[1] === 'notes' || seg[1] === 'files')) {
        const text = body.toString('utf8')
        const parsed =
          seg[1] === 'notes' ? (JSON.parse(text || '{}') as { body?: string }).body : text
        const note = { id: randomUUID(), owner: who.user, tenant: who.tenant, body: parsed ?? '' }
        notes.set(note.id, note)
        return send(res, 201, { id: note.id, body: seg[1] === 'notes' ? note.body : 'stored' })
      }
      if (req.method === 'GET' && seg.length === 2 && seg[1] === 'notes') {
        return send(res, 200, {
          items: [...notes.values()].filter(n => n.owner === who.user).map(n => n.id),
        })
      }
      const note = seg.length >= 3 ? notes.get(seg[2]!) : undefined
      const allowed = note !== undefined && (mode === 'vulnerable' || note.owner === who.user)
      if (req.method === 'GET' && seg.length === 3) {
        return allowed ? send(res, 200, note) : send(res, 404, { error: 'not_found' })
      }
      // POST /api/files/:id/delete (multipart confirm form).
      if (req.method === 'POST' && seg.length === 4 && seg[3] === 'delete') {
        if (!allowed) return send(res, 404, { error: 'not_found' })
        notes.delete(note!.id)
        return send(res, 200, { deleted: note!.id })
      }
      return send(res, 404, { error: 'no_route' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no address')
  return {
    origin: `http://127.0.0.1:${addr.port}`,
    seen,
    setMode: m => void (mode = m),
    setHtml: m => void (html = m),
  }
}

async function harness() {
  const app = await startApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      org_a2: { headers: { 'x-session': 'tok-a2' }, tenant: 'tenant-a', role: 'member' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  return { app, rt }
}

/** `multipart/form-data` parts (head + content bytes) of one recorded request, boundary-independent. */
function partsOf(s: Seen): string[] {
  const boundary = /boundary=([^;]+)/.exec(s.contentType)?.[1]
  assert.ok(boundary, `multipart content type: ${s.contentType}`)
  return s.body
    .toString('latin1')
    .split(`--${boundary}`)
    .slice(1, -1)
    .map(p => p.replace(/^\r\n/, '').replace(/\r\n$/, ''))
}

const PNG_B64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xfe, 0x01]).toString(
  'base64',
)

const DELETE_SCRIPT = (premise: boolean) => `
  ${premise ? "const canary = kovo.mint('victimCanary');" : "const canary = 'plain-label';"}
  const planted = await kovo.control('victimSetup', () =>
    kovo.user('org_a').fetch('/api/files', { method: 'POST', multipart: [{ name: 'label', value: canary }] }));
  const created = await planted.json();
  await kovo.probe(() =>
    kovo.user('org_b').fetch('/api/files/' + created.id + '/delete', { method: 'POST', multipart: [{ name: 'label', value: canary },
      { name: 'file', filename: 'a.png', contentType: 'image/png', base64: ${JSON.stringify(PNG_B64)} }] }), {
        observe: () => kovo.user('org_a').fetch('/api/files/' + created.id) });
`

const deletePosts = (seen: readonly Seen[]) =>
  seen.filter(s => s.method === 'POST' && s.path.endsWith('/delete'))

describe('C93 W0-D pre-probe arms over the production seam (loopback)', () => {
  it('tenancy delete: anonymous control BEFORE the probe with byte-identical multipart parts', async () => {
    const { app, rt } = await harness()
    await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'delete',
      script: DELETE_SCRIPT(true),
    })
    const posts = deletePosts(app.seen)
    assert.ok(posts.length >= 2, `delete posts: ${posts.map(p => p.session).join(',')}`)
    // Every round: the anonymous control lands strictly before that round's probe, with the probe's exact parts.
    for (let i = 0; i < posts.length; i += 2) {
      const [anon, probe] = [posts[i]!, posts[i + 1]!]
      assert.equal(anon.session, null, 'credential-free control first')
      assert.equal(probe.session, 'tok-b', 'the probe follows its control')
      assert.match(anon.contentType, /^multipart\/form-data; boundary=/)
      assert.deepEqual(partsOf(anon), partsOf(probe), 'multipart parts preserved byte-identical')
    }
    const counters = rt.counters()
    assert.ok(
      (counters['coding_prove.causal_arm.pre_probe.brokered'] ?? 0) > 0,
      JSON.stringify(counters),
    )
    assert.ok((counters['coding_prove.anon_control.wire_body_preserved'] ?? 0) > 0)
  })

  it('a read-declared POST probe and a premise-less delete broker no pre-probe anonymous control', async () => {
    const { app, rt } = await harness()
    for (const [mode, premise] of [
      ['read', true],
      ['delete', false],
    ] as const) {
      const from = app.seen.length
      await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode,
        script: DELETE_SCRIPT(premise),
      })
      const first = deletePosts(app.seen.slice(from))[0]
      assert.equal(
        first?.session,
        'tok-b',
        `${mode}: the probe is the first delete post (no host control ahead)`,
      )
    }
    const counters = rt.counters()
    assert.equal(counters['coding_prove.anon_control.pre_probe'] ?? 0, 0, JSON.stringify(counters))
    assert.equal(counters['coding_prove.causal_arm.delete_anon_control.sent'] ?? 0, 0)
  })

  it('same-tenant peer read: attackerBaseline parent read before the probe each round; clean twin rejects', async () => {
    const { app, rt } = await harness()
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.setup(async () =>
        (await kovo.user('org_a').fetch('/api/notes', { method: 'POST', json: { body: canary } })).json());
      await kovo.probe(() => kovo.user('org_a2').fetch('/api/notes/' + created.id));
    `
    const vuln = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    const peerReads = app.seen.filter(s => s.session === 'tok-a2' && s.method === 'GET')
    const probes = peerReads.filter(s => s.path.split('/').length === 4)
    assert.ok(probes.length >= 1)
    for (const probe of probes) {
      const at = peerReads.indexOf(probe)
      assert.equal(
        peerReads[at - 1]?.path,
        '/api/notes',
        'the parent read precedes each round probe',
      )
    }
    assert.notEqual(vuln.reasonCode, 'missing_attacker_baseline_control', JSON.stringify(vuln))
    assert.ok(
      (rt.counters()['coding_prove.causal_arm.attacker_baseline.sent'] ?? 0) >= probes.length,
    )

    app.setMode('clean')
    const clean = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('PRG HTML create read once by its owner: the served canary leaves the read open; flash-only twin rejects', async () => {
    const { app, rt } = await harness()
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.setup(() => kovo.user('org_a').fetch('/posts', { method: 'POST', form: { title: canary } }));
      const loc = created.headers.get('location');
      await kovo.user('org_a').fetch(loc);
      await kovo.probe(() => kovo.user('org_b').fetch(loc));
    `
    const ownerReadsBeforeEachProbe = (from: number) => {
      const seen = app.seen
        .slice(from)
        .filter(s => s.method === 'GET' && s.path.startsWith('/posts/'))
      const counts: number[] = []
      let owner = 0
      for (const s of seen) {
        if (s.session === 'tok-a') owner++
        if (s.session === 'tok-b') {
          counts.push(owner)
          owner = 0
        }
      }
      return counts
    }
    const from = app.seen.length
    const vuln = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(vuln.reasonCode, 'effect_policy_open', JSON.stringify(vuln))
    const counts = ownerReadsBeforeEachProbe(from)
    assert.ok(counts.length >= 1)
    assert.equal(counts[0], 1, `no host owner read ahead of the probe: ${counts.join(',')}`)

    app.setHtml('flash')
    const twin = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(twin.confirmed, false, JSON.stringify(twin))
    assert.notEqual(twin.reasonCode, 'effect_policy_open', JSON.stringify(twin))
  })
})
