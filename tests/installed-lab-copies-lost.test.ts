/**
 * A run that loses the private copies of its lab (`$0`, unmocked up to the gate): the helper that makes them runs out of its
 * memory, and from then on new proofs are on the lab itself, as in a run that never had a copy. A proof that began on a copy is
 * never ended on the lab, and a race is proved on copies or not at all. The same on a real engine:
 * `installed-lab-copies-lost-gate-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { InstalledLabCopies } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import {
  copyDialError,
  proveAutoForkDialOf,
} from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import { newRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { readScript } from './helpers/authz-core-loopback.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import type { Answer } from './helpers/fake-lab-copy-gate.ts'
import { failureOf } from './helpers/result-arms.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import type { SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Who = 'olga' | 'mia'
const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** The host attests each of them by the subject of its token. */
const headersOf = (who: Who) => ({
  authorization: `Bearer ${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `usr_${who}_41c7` })}.${b64(who)}`,
})
const USERS = new Map(
  (['olga', 'mia'] as const).map(who => [headersOf(who).authorization, who] as const),
)

/** Who asked what of which universe: `null` is the lab itself. */
interface Seen {
  readonly copy: string | null
  readonly method: string
}

/**
 * Reports that only their author may read. `vulnerable` guards the path as it was sent and routes it decoded, so another
 * spelling walks past; `repaired` guards what it routes. Each universe has its own reports.
 */
function reports(app: 'vulnerable' | 'repaired', seen: Seen[]): Answer {
  const held = new Map<string | null, Map<string, { owner: Who; note: string }>>()
  return (req, res, _data, copy) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const sent = req.url ?? '/'
      const routed = decodeURIComponent(sent)
      if (routed === '/') return send(200, { shop: 'open' })
      seen.push({ copy, method: req.method ?? '' })
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      const own = held.get(copy) ?? new Map<string, { owner: Who; note: string }>()
      held.set(copy, own)
      if (req.method === 'POST') {
        const id = `rep_${randomUUID()}`
        own.set(id, { owner: who, note: String((JSON.parse(raw) as { note?: string }).note) })
        return send(201, { id })
      }
      const report = own.get(routed.split('/')[3] ?? '')
      const guarded = (app === 'vulnerable' ? sent : routed).startsWith('/api/reports/')
      if (guarded && report?.owner !== who) return send(403, { error: 'forbidden' })
      return report === undefined ? send(404, { error: 'not_found' }) : send(200, report)
    })
  }
}

const MAKE = `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id`
/** As a proof on a copy of its own shows it: Mia is refused Olga's report, and another spelling of its address opens it. */
const ON_A_COPY = readScript(true)
/**
 * As a proof on the lab itself shows it, which everyone shares: Mia is refused an older report too, which Olga reads again between
 * her new one and Mia's probe.
 */
const ON_THE_LAB = `${MAKE}
const older = await make('olga', 'older')
await kovo.user('mia').fetch('/api/reports/' + older)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
await kovo.user('mia').fetch('/api/reports/' + id)
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id))
await kovo.user('mia').fetch('/api/reports/' + id)`
const RACE = `${MAKE}
const id = await kovo.setup(() => make('olga', 'one'))
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
const change = () => kovo.user('olga').fetch('/api/reports/' + id, { method: 'PATCH', json: {} })
await kovo.probe(() => kovo.sync([change, change]), { observe: read })`

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(() => shared.dispose())

async function run(t: TestContext, app: 'vulnerable' | 'repaired') {
  const dir = mkdtempSync(join(tmpdir(), 'copies-lost-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const copies = new InstalledLabCopies(5_000, dir)
  t.after(() => copies.disposeAll())
  const seen: Seen[] = []
  const gate = await fakeLabCopyGate(t, reports(app, seen))
  const port = copies.portFor('run-a', gate.at)
  const scope = { kind: 'installed_lab', ...gate.at } as const
  const forkUniverse = runForkUniverseBinding(
    { forkPortFor: () => port },
    ...(['run-a', scope, labForkDbSnapshots] as const),
  )
  const personaOf = (who: Who) => ({
    headers: headersOf(who),
    tenant: 'org-a',
    role: who === 'olga' ? 'owner' : 'member',
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: shared },
    {
      ...{ target: gate.at.origin, forkUniverse },
      personas: { olga: personaOf('olga'), mia: personaOf('mia') },
    },
  )
  t.after(() => rt.dispose())
  const prove = async (script: string, oracle = 'intra_tenant_rbac') => {
    const from = seen.length
    const out = await rt.kernel.runProofScript({ oracle, script })
    const since = seen.slice(from)
    const on = new Set(since.map(({ copy }) => (copy === null ? 'the lab' : 'a copy')))
    const counted = Object.entries(rt.counters()).filter(([name]) => /authz|fork/.test(name))
    const dump = JSON.stringify([{ ...out, timeline: [] }, counted, since], null, 1)
    return { out, on: [...on], onLab: since.filter(({ copy }) => copy === null), dump }
  }
  return { gate, port, forkUniverse, prove }
}

test('a run that lost its copies proves a cross-account read on the lab itself, and never of the repaired twin', async t => {
  for (const app of ['vulnerable', 'repaired'] as const) {
    const { gate, prove, port } = await run(t, app)
    const first = await prove(ON_A_COPY)
    assert.deepEqual(
      [first.out.confirmed, first.on],
      [app === 'vulnerable', ['a copy']],
      first.dump,
    )

    gate.dies('copy', 'out_of_memory')
    const next = await prove(ON_THE_LAB)
    assert.deepEqual([next.out.confirmed, next.on], [app === 'vulnerable', ['the lab']], next.dump)
    const reading = await port.forkability(new AbortController().signal)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable')
  }
})

test('a race that began on a copy ends unjudged when the copies are lost, and a later one sends nothing at once to the lab', async t => {
  const { gate, prove } = await run(t, 'vulnerable')
  // The round meets its race on the first copy, and the copies for its twins never come.
  await prove(ON_A_COPY)
  const first = gate.hold('copy')
  const cut = prove(RACE, 'economic_conservation')
  await first.arrived
  first.go()
  const ofTwin = gate.hold('copy')
  await ofTwin.arrived
  gate.dies('copy', 'out_of_memory')
  ofTwin.go()
  const begun = await cut
  assert.deepEqual([begun.out.confirmed, begun.on], [false, ['a copy']], begun.dump)
  assert.match(begun.dump, /fork_unavailable/)

  const later = await prove(RACE, 'economic_conservation')
  assert.equal(later.out.confirmed, false, later.dump)
  assert.match(later.dump, /no private copies of the lab any more/)
  assert.ok(
    later.onLab.length > 0 && later.onLab.every(({ method }) => method !== 'PATCH'),
    later.dump,
  )
})

test('a proof whose first round was on a copy gets no second one on the lab, and a new proof begins there', async t => {
  const { gate, forkUniverse } = await run(t, 'vulnerable')
  assert.ok(forkUniverse.kind === 'bound')
  const core = {
    ...{ forkUniverse, targetOrigin: gate.at.origin, onCounter: () => {} },
    allowedOrigins: new Set([gate.at.origin]),
    statementJournal: { kind: 'unavailable', reason: 'none' } as const,
    oobCustody: { kind: 'unavailable', reason: 'none' } as const,
    forkRoleWitnesses: { kind: 'unavailable', reason: 'none' } as const,
  }
  const round = (earlierRounds: RoundState['earlierRounds']) => ({
    ...{ signal: t.signal, clock: new ProveRoundClock(liveHostRuntime), explore: false },
    ...{ round: 1 as const, mints: new Map(), oobMints: [], exchanges: [], earlierRounds },
    ...{ booleanPairs: [], booleanOperands: [], hostClock: newRoundOrderClock() },
    fork: newRoundForkLedger({ kind: 'fork_on_first_hop' }),
  })
  type Round = Parameters<typeof proveAutoForkDialOf>[1]
  const dialOf = (state: unknown) =>
    proveAutoForkDialOf(core, state as Round, new URL(gate.at.origin).origin)
  const served = (dial: Awaited<ReturnType<typeof dialOf>>) => unwrapOrThrow(dial, copyDialError)
  const first = round([])
  assert.equal(served(await dialOf(first))?.kind, 'fork')

  gate.dies('copy', 'out_of_memory')
  const attempt = { exchanges: [], mints: [] }
  const second = round([{ ...attempt, onFork: true }])
  const refusal = failureOf(await dialOf(second))
  assert.equal(refusal.kind, 'no_copy')
  assert.match(
    copyDialError(refusal).message,
    /fork_unavailable — run_has_no_lab: The fake says out_of_memory/,
  )
  const fresh = round([])
  assert.equal(served(await dialOf(fresh)), null)
  const { plan } = fresh.fork.universe
  assert.ok(plan.kind === 'shared_recon_readonly')
  assert.equal(plan.unforkable?.standingReason, 'run_has_no_lab')
  // Its later rounds stay there.
  assert.equal(served(await dialOf(round([{ ...attempt, onFork: false }]))), null)
})
