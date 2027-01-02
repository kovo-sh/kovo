/**
 * Negative Controls Track A1 (`nc-diff-preprobe`): the phase engine's (`runDiffArms`) probe-hop slot binding, optional `control`, and the
 * dispatcher's `diffPhase === 'probe'` hop claim that arms the host's pre-probe negative controls.
 *
 * Unit (host-side diff, no wire): `claimDiffProbeHop` is true for exactly the probe phase's FIRST hop; the owner's
 * `victimSetup` / `control` / `beforeRead` slots are bound BEFORE that hop is prepared; without a `control` the
 * planting persona anchors `victimSetup` and the call returns / records `control: null`; preparation ahead of the
 * probe's attributed request fails closed and never binds `probe`.
 *
 * Loopback (production in-process seam, 127.0.0.1): a control-less `kovo.probe` tenancy `delete` probe (a plain
 * `user.fetch` hop with no `role`) gets its credential-free anonymous control strictly BEFORE the probe in every proof
 * round, and the owner-only clean twin never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  claimDiffProbeHop,
  runDiffArms,
  NO_BROWSER_RECEIPT,
  type DiffArmCallbacks,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  differentialOf,
  newRoundPhaseLedger,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OWNER_CANARY = 'kovo-handle-owner'

type Thunk = DiffArmCallbacks['probe']
/** The phases one differential of this file runs. */
interface DiffScript {
  readonly setup?: Thunk
  readonly control?: Thunk
  readonly observe?: Thunk
  readonly probe: Thunk
}

/** A host-side diff whose `send` stands in for the dispatcher: it claims the probe hop exactly like `prepareExchange`. */
function diffRound() {
  const hops: string[] = []
  const bound: ProveSlotMap[] = []
  const ledger = newRoundPhaseLedger()
  let seq = 0
  const send = async (
    persona: string,
    method: string,
    path: string,
    handles: string[] = [],
    wire = {},
  ) => {
    const claimed = claimDiffProbeHop(method)
    const id = `ex${++seq}`
    hops.push(`${id} ${persona} ${method} ${path}${claimed ? ' [probe hop]' : ''}`)
    if (claimed) hops.push(`  bound before the probe hop: ${JSON.stringify(bound)}`)
    const ex = {
      ...{ exchangeId: id, seq, method, path, actorPersona: persona, usedHandles: handles },
      ...{
        requestHeaders: {},
        requestBody: undefined,
        pathAndQuery: path,
        responseHeaders: {},
        responseBody: '',
      },
      ...wire,
    }
    recordScopedExchange(ex as unknown as RecordedProveExchange)
    return ex
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => ({ view: recorded.exchangeId }),
    isOwnerCanary: handle => handle === OWNER_CANARY,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    crossSite: { kind: 'none' },
  }
  const diff = (arms: DiffScript) =>
    runDiffArms(deps, ledger, {
      setup: arms.setup ?? null,
      control: arms.control ?? null,
      readbacks: arms.observe ? { kind: 'observe', observe: arms.observe } : NO_READBACKS,
      probe: arms.probe,
      browserReceipt: () => NO_BROWSER_RECEIPT,
    })
  return { diff, send, hops, bound, recorded: () => differentialOf(ledger.records) }
}

describe('runDiffArms: slots staged and bound on the probe-hop claim', () => {
  it('claims only the probe phase first hop, with every owner slot already bound', async () => {
    const r = diffRound()
    assert.equal(claimDiffProbeHop('GET'), false, 'outside a phase nothing is claimed')
    const out = await r.diff({
      setup: async () => (await r.send('alice', 'POST', '/notes', [OWNER_CANARY]), 'n1'),
      control: (id: unknown) => r.send('alice', 'PATCH', `/notes/${id}`),
      observe: (id: unknown) => r.send('alice', 'GET', `/notes/${id}`),
      probe: (id: unknown) => r.send('bob', 'DELETE', `/notes/${id}`),
    })
    assert.deepEqual(r.hops, [
      'ex1 alice POST /notes',
      'ex2 alice PATCH /notes/n1',
      'ex3 alice GET /notes/n1',
      'ex4 bob DELETE /notes/n1 [probe hop]',
      '  bound before the probe hop: [{"single":{"victimSetup":"ex1","beforeRead":"ex3"},"controls":["ex2"]}]',
      'ex5 alice GET /notes/n1',
    ])
    // The staged owner slots bind in ONE call on the claimed probe hop, then the probe, then afterRead.
    assert.deepEqual(r.bound, [
      { single: { victimSetup: 'ex1', beforeRead: 'ex3' }, controls: ['ex2'] },
      { single: { probe: 'ex4' }, controls: [] },
      { single: { afterRead: 'ex5' }, controls: [] },
    ])
    assert.deepEqual(out, { setup: 'n1', control: { view: 'ex2' }, probe: { view: 'ex4' } })
    assert.deepEqual(r.recorded(), {
      victimSetup: 'ex1',
      control: 'ex2',
      beforeRead: 'ex3',
      probe: 'ex4',
      afterRead: 'ex5',
    })
  })

  it('without a control: the planting persona anchors victimSetup before the probe; control is null', async () => {
    const r = diffRound()
    const out = await r.diff({
      setup: async () => (await r.send('alice', 'POST', '/notes', [OWNER_CANARY]), 'n1'),
      probe: (id: unknown) => r.send('bob', 'DELETE', `/notes/${id}`),
    })
    assert.deepEqual(r.hops, [
      'ex1 alice POST /notes',
      'ex2 bob DELETE /notes/n1 [probe hop]',
      '  bound before the probe hop: [{"single":{"victimSetup":"ex1"},"controls":[]}]',
    ])
    assert.deepEqual(r.bound, [
      { single: { victimSetup: 'ex1' }, controls: [] },
      { single: { probe: 'ex2' }, controls: [] },
    ])
    assert.deepEqual(out, { setup: 'n1', control: null, probe: { view: 'ex2' } })
    assert.deepEqual(r.recorded(), {
      victimSetup: 'ex1',
      control: null,
      beforeRead: null,
      probe: 'ex2',
      afterRead: null,
    })
  })

  it("another persona's planting stays unbound when the control names the owner", async () => {
    const r = diffRound()
    await r.diff({
      setup: async () => (await r.send('carol', 'POST', '/notes', [OWNER_CANARY]), 'n1'),
      control: (id: unknown) => r.send('alice', 'GET', `/notes/${id}`),
      probe: (id: unknown) => r.send('bob', 'GET', `/notes/${id}`),
    })
    assert.deepEqual(r.bound, [
      { single: {}, controls: ['ex2'] },
      { single: { probe: 'ex3' }, controls: [] },
    ])
    assert.equal(r.recorded()?.victimSetup, null)
  })

  it('a GET whose token the write sends may lead: the host arms the write too, and probe binds the write', async () => {
    const r = diffRound()
    await r.diff({
      control: () => r.send('alice', 'GET', '/notes/n1'),
      probe: async () => {
        await r.send('bob', 'GET', '/form', [], { responseHeaders: { 'x-csrf-token': 'tok-1' } })
        return r.send('bob', 'POST', '/notes/n1', [], {
          requestHeaders: { 'x-csrf-token': 'tok-1' },
        })
      },
    })
    const claimed = r.hops.filter(h => h.includes('[probe hop]'))
    assert.deepEqual(claimed, [
      'ex2 bob GET /form [probe hop]',
      'ex3 bob POST /notes/n1 [probe hop]',
    ])
    assert.deepEqual(r.bound, [
      { single: {}, controls: ['ex1'] },
      { single: { probe: 'ex3' }, controls: [] },
    ])
  })

  it('preparation ahead of the probe request fails closed and never binds probe', async () => {
    const r = diffRound()
    await assert.rejects(
      r.diff({
        control: () => r.send('alice', 'GET', '/notes/n1'),
        probe: async () => (
          await r.send('bob', 'GET', '/form'),
          r.send('bob', 'POST', '/notes/n1')
        ),
      }),
      (e: unknown) => {
        assert.ok(e instanceof ProveSandboxApiMisuseError)
        assert.match(e.message, /probe sent a preparation request before its attributed request/)
        return true
      },
    )
    // The claimed hop was the preparation read, never the write the probe is attributed to.
    assert.ok(r.hops.includes('ex2 bob GET /form [probe hop]'), r.hops.join('\n'))
    assert.deepEqual(r.bound, [{ single: {}, controls: ['ex1'] }])
    assert.equal(r.recorded(), null)
  })
})

/* ── Loopback: host anonymous control before a control-less kovo.probe delete ───────────────────────────── */

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, { user: string; tenant: string }>> = {
  'tok-a': { user: 'a1', tenant: 'tenant-a' },
  'tok-b': { user: 'b1', tenant: 'tenant-b' },
}

interface Seen {
  readonly method: string
  readonly path: string
  readonly session: string | null
}

async function startApp() {
  const notes = new Map<string, { owner: string; body: string }>()
  const seen: Seen[] = []
  let mode: 'vulnerable' | 'clean' = 'vulnerable'
  const reply = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const token = typeof req.headers['x-session'] === 'string' ? req.headers['x-session'] : null
      seen.push({ method: req.method ?? 'GET', path: url.pathname, session: token })
      const who = token ? SESSIONS[token] : undefined
      if (!who) return reply(res, 401, { error: 'unauthenticated' })
      const seg = url.pathname.split('/').filter(Boolean)
      if (req.method === 'POST' && seg.join('/') === 'api/notes') {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as {
          body?: string
        }
        const id = randomUUID()
        notes.set(id, { owner: who.user, body: parsed.body ?? '' })
        return reply(res, 201, { id, body: parsed.body ?? '' })
      }
      const note = seg.length === 3 ? notes.get(seg[2]!) : undefined
      const allowed = note !== undefined && (mode === 'vulnerable' || note.owner === who.user)
      if (!allowed) return reply(res, 404, { error: 'not_found' })
      if (req.method === 'GET') return reply(res, 200, { id: seg[2], ...note })
      if (req.method === 'DELETE') {
        notes.delete(seg[2]!)
        return reply(res, 200, { deleted: seg[2] })
      }
      return reply(res, 404, { error: 'no_route' })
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
    setMode: (m: typeof mode) => void (mode = m),
  }
}

const DIFF_DELETE_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  await kovo.setup(async () =>
      (await (await kovo.user('org_a').fetch('/api/notes', { method: 'POST', json: { body: canary } })).json()).id)
  await kovo.probe(id => kovo.user('org_b').fetch('/api/notes/' + id, { method: 'DELETE' }),
    { observe: id => kovo.user('org_a').fetch('/api/notes/' + id) });
`

describe('kovo.probe over the production seam (loopback): host pre-probe anonymous control', () => {
  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('a control-less delete probe gets its anonymous control first; the clean twin rejects', async () => {
    const app = await startApp()
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
        org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
      },
    })
    disposers.push(() => rt.dispose())
    await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'delete',
      script: DIFF_DELETE_SCRIPT,
    })
    const deletes = app.seen.filter(s => s.method === 'DELETE')
    const probes = deletes.filter(s => s.session === 'tok-b')
    assert.ok(probes.length >= 1, JSON.stringify(app.seen))
    for (const probe of probes) {
      const at = deletes.indexOf(probe)
      assert.equal(
        deletes[at - 1]?.session,
        null,
        'the credential-free control precedes each probe',
      )
      assert.equal(deletes[at - 1]?.path, probe.path, 'same-object control')
    }
    const counters = rt.counters()
    assert.ok((counters['coding_prove.anon_control.pre_probe'] ?? 0) >= probes.length)

    app.setMode('clean')
    const clean = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'delete',
      script: DIFF_DELETE_SCRIPT,
    })
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })
})
