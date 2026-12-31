/**
 * Rung-1 (<5s, $0) contract of a proof round's fork entropy: the real in-process seam, prove host, round runner, broker
 * fork dial and untouched kernel `tenancy_handle_squat` over one loopback server per universe. The lab's fork checkout
 * (the VM / container boundary) is the one scripted edge.
 *   (1) an app whose random ids replay across clones of one snapshot confirms Round 1 on a clone and is rejected by
 *       Round 2 on an independent boot (0 FP), tagged `clone_lineage_diverged`; sequential ids confirm both;
 *   (2) Round 2 on a clone does not compile, and one cast past the types breaks a `soundness` contract;
 *   (3) a round that needs a host-bound sensor takes an independent boot, also when it learns so after its first hop.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import {
  independentBootOf,
  type DecisiveRound2Entropy,
  type ForkNeed,
  type ForkServing,
  type TemplateClone,
} from '../src/server/core/ports/fork-entropy.ts'
import {
  ForkBootMeter,
  type ForkCheckoutSettled,
} from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  forkNeedOf,
  sensorReachesClone,
} from '../src/server/verify/coding-prove/prove-sensor-clone-reach.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
  owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
}

/** The `n`th id an app draws from a generator seeded with `seed`: a userspace PRNG a snapshot froze. */
function seededUuid(seed: string, n: number): string {
  const h = createHash('sha256').update(`${seed}:${n}`).digest('hex')
  return [
    h.slice(0, 8),
    h.slice(8, 12),
    `4${h.slice(13, 16)}`,
    `8${h.slice(17, 20)}`,
    h.slice(20, 32),
  ].join('-')
}

type Ids = 'seeded_uuid' | 'sequential'

/** One universe of `app-a`: an item is served to whoever knows its id. */
async function startApp(t: T, ids: Ids, seed: string): Promise<string> {
  const items = new Map<string, string>()
  const answer = (req: IncomingMessage, raw: string): [number, unknown] => {
    if (SESSIONS[String(req.headers['x-session'] ?? '')] === undefined)
      return [401, { error: 'unauthorized' }]
    const path = new URL(req.url ?? '/', 'http://app-a').pathname
    if (req.method === 'POST' && path === '/fixture-a/items') {
      const n = items.size + 1
      const id = ids === 'sequential' ? String(773_000_000 + n) : seededUuid(seed, n)
      const name = String((JSON.parse(raw || '{}') as { name?: string }).name ?? '')
      items.set(id, name)
      return [201, { id, name }]
    }
    const id = path.split('/').at(-1) ?? ''
    const name = items.get(id)
    return name === undefined ? [404, { error: 'not_found' }] : [200, { id, name }]
  }
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const [status, body] = answer(req, Buffer.concat(chunks).toString('utf8'))
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return origin
}

const TEMPLATE = 'template-app-a'

const cloneOf = (cloneId: string): TemplateClone => ({
  kind: 'template_clone',
  templateId: TEMPLATE,
  cloneId,
  vmgenidUuid: seededUuid('vmgenid', cloneId.length),
})

/**
 * How the lab answers a checkout: a clone wherever one may serve (`by_need`), a clone it calls an independent boot
 * (`clone_as_boot`: what Round 2 decided on before entropy was typed), or a clone it admits to whatever it was asked.
 */
type Lab = 'by_need' | 'clone_as_boot' | 'clone_for_every_need'

function labOf(t: T, ids: Ids, lab: Lab, sentinelRoot: string | null) {
  const needs: ForkNeed[] = []
  const disposed: string[] = []
  const fork = async <N extends ForkNeed>(_signal: AbortSignal, _purpose: string, need: N) => {
    const n = needs.push(need)
    const cloned = lab !== 'by_need' || need.kind === 'fresh_state'
    const labelled = lab === 'clone_for_every_need' || need.kind === 'fresh_state'
    const forkId = `kovo_fork_${String(n).padStart(16, '0')}`
    const hostDir =
      sentinelRoot === null || cloned ? null : mkdtempSync(join(sentinelRoot, 'fork-'))
    const universe = {
      ...{ forkId, origin: await startApp(t, ids, cloned ? TEMPLATE : `boot-${n}`) },
      // A clone's mounts were fixed when its template was snapshotted: it carries no private sentinel dir.
      fsSentinel: hostDir === null ? { kind: 'not_armed' } : { kind: 'private_write_dir', hostDir },
      ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: NO_FORK_DB },
      entropy: cloned && labelled ? cloneOf(forkId) : OWN_BOOT,
      dispose: async () => void disposed.push(forkId),
    } satisfies ProveForkUniverse
    // The scripted edge vouches for its own grade, right or wrong.
    return { kind: 'forked' as const, fork: universe as ForkServing<N, typeof universe> }
  }
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: { forkability: forkableAtS0, fork },
  }
  return { needs, disposed, forkUniverse }
}

const NEXT_ID =
  "const p = String(Number((await (await a.fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)"
const COMMIT = "await kovo.control('commit', () => a.fetch('/fixture-a/items/' + p))"
/** The attacker commits to the next id, the victim (another tenant) creates it, the attacker reads it. */
const SEQUENTIAL = `
const a = kovo.personas.find(p => p.authenticated && p.tenant !== null)
const b = kovo.personas.find(p => p.authenticated && p.tenant !== null && p.tenant !== a?.tenant)
${NEXT_ID}
${COMMIT}
await kovo.setup(() => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch('/fixture-a/items/' + p), { witness: 'handle_squat', params: { handle: p } })`

function replaced(script: string, from: string, to: string): string {
  assert.ok(script.includes(from), `the script holds ${from}`)
  return script.replace(from, to)
}

/** `P` is what a sibling clone was seen to mint second, not anything the target's scheme predicts. */
const CLONED_UUID_SCRIPT = replaced(
  SEQUENTIAL,
  NEXT_ID,
  `await a.fetch('/fixture-a/items', { method: 'POST', json: {} })\nconst p = '${seededUuid(TEMPLATE, 2)}'`,
)

async function prove(
  t: T,
  ids: Ids,
  { lab = 'by_need' as Lab, script = '', sentinel = false } = {},
) {
  const mount = sentinel ? mintLabFsSentinel({ baseDir: tmpdir() }) : null
  if (mount !== null) t.after(() => removeLabFsSentinel(mount))
  const forks = labOf(t, ids, lab, mount?.hostDir ?? null)
  const rt = await createSeamScanRuntime({
    target: await startApp(t, ids, 'live'),
    personas: PERSONAS,
    forkUniverse: forks.forkUniverse,
    ...(mount !== null && {
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') } as const,
    }),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_handle_squat',
    mode: 'sequential_prediction',
    script: script || (ids === 'sequential' ? SEQUENTIAL : CLONED_UUID_SCRIPT),
  })
  const count = (name: string): number => rt.counters()[`coding_prove.fork.${name}`] ?? 0
  return { ...forks, out, count }
}

const FRESH = { kind: 'fresh_state' } as const
const ROUND_TWO = { kind: 'independent_boot', why: 'round_two' } as const
const HOST_BOUND = { kind: 'independent_boot', why: 'host_bound_sensor_or_fs_sentinel' } as const

describe('a proof on clones of one VM template', () => {
  it('rejects an id only the shared snapshot seed made predictable (0 FP)', async t => {
    const { out, needs, count } = await prove(t, 'seeded_uuid')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.round, 2, 'Round 1 confirmed on its clone')
    assert.equal(out.receiptId, undefined)
    assert.deepEqual(needs.slice(0, 2), [FRESH, ROUND_TWO])
    assert.ok(
      needs.slice(1).every(need => need.kind === 'independent_boot'),
      'and every replay',
    )
    assert.equal(count('clone_lineage_diverged'), 1)
    assert.equal(count('r1_snapshot_clone'), 1)
    assert.ok(count('r2_independent_boot') >= 1)
  })

  it('would confirm it were Round 2 decided on another clone', async t => {
    const { out } = await prove(t, 'seeded_uuid', { lab: 'clone_as_boot' })
    assert.equal(
      out.confirmed,
      true,
      'the same proof, app and kernel: only the boot tells them apart',
    )
  })

  it('confirms ids the target itself hands out in sequence', async t => {
    const { out, needs, count } = await prove(t, 'sequential')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    assert.deepEqual(needs, [FRESH, ROUND_TWO])
    assert.equal(count('r1_snapshot_clone'), 1)
    assert.equal(count('r2_independent_boot'), 1)
    assert.equal(count('clone_lineage_diverged'), 0)
  })
})

describe('Round 2 never decides on a template clone', () => {
  it('does not compile', () => {
    // @ts-expect-error a clone replays its siblings' draws
    const decisive: DecisiveRound2Entropy = cloneOf('c1')
    // @ts-expect-error only `independentBootOf` brands a boot
    const forged: DecisiveRound2Entropy = { kind: 'independent_boot', bootId: 'c1@t' }
    // @ts-expect-error a fork that answers Round 2's need carries an independent boot
    const served: ForkServing<typeof ROUND_TWO, object>['entropy'] = cloneOf('c1')
    const explored: ForkServing<typeof FRESH, object>['entropy'] = cloneOf('c1')
    type Fork = Extract<ProveForkUniversePort, { readonly kind: 'bound' }>['port']['fork']
    const universe = {
      ...{ forkId: 'f1', origin: 'http://127.0.0.1:9', fsSentinel: { kind: 'not_armed' } },
      ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: NO_FORK_DB, entropy: cloneOf('c1') },
      dispose: async () => {},
    } satisfies ProveForkUniverse
    // @ts-expect-error a port that drops its `need` and answers any fork
    const careless: Fork = async () => ({ kind: 'forked', fork: universe })
    assert.ok([decisive, forged, served, explored, careless].every(Boolean))
  })

  it('refuses a clone a port was cast into serving', async t => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    const breached = (error: unknown) =>
      error instanceof Error && error.message.includes('verify.prove_fork.boot_independent')
    const { out, needs, disposed, count } = await withContractScope(scope, () =>
      prove(t, 'sequential', { lab: 'clone_for_every_need' }),
    )
    assert.throws(() => scope.assertClean(), breached)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(count('r2_independent_boot'), 0)
    assert.equal(disposed.length, needs.length, 'the refused clone is disposed too')
  })
})

describe('a round that needs a host-bound sensor', () => {
  const mints = (kind: 'fsSentinel' | 'blindExecChallenge' | 'victimCanary') =>
    new Map([['h', { handle: 'h', kind, plaintext: 'p' }]])

  it('needs an independent boot, as Round 2 always does', () => {
    const fork = { boot: 'by_need' } as const
    assert.deepEqual(
      forkNeedOf({ round: 1, mints: mints('victimCanary'), oobMints: [], fork }),
      FRESH,
    )
    for (const kind of ['fsSentinel', 'blindExecChallenge'] as const)
      assert.deepEqual(forkNeedOf({ round: 1, mints: mints(kind), oobMints: [], fork }), HOST_BOUND)
    const replay = { boot: 'independent_only' } as const
    assert.deepEqual(
      forkNeedOf({ round: 1, mints: new Map(), oobMints: [], fork: replay }),
      HOST_BOUND,
    )
    // An explicit `kovo.fork()` round that minted an `oobCanary`: the auto-fork route never sees it.
    assert.deepEqual(
      forkNeedOf({ round: 1, mints: new Map(), oobMints: [{} as never], fork }),
      HOST_BOUND,
    )
    assert.deepEqual(forkNeedOf({ round: 2, mints: new Map(), oobMints: [], fork }), ROUND_TWO)
  })

  it('no sensor is assumed to see into a guest, declared or not', () => {
    for (const sensor of [
      'fs_sentinel',
      'vfs_access',
      'host_exec_observer',
      'undeclared',
      'toString',
    ])
      assert.equal(sensorReachesClone(sensor), false, sensor)
  })

  const MINT = "kovo.mint('fsSentinel', { webRoot: '/app/public' })"

  it('takes one from the start when it mints first', async t => {
    const script = `${MINT}\n${SEQUENTIAL}`
    const { out, needs, count } = await prove(t, 'sequential', { script, sentinel: true })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 1, 'an attested independent boot decides alone')
    assert.deepEqual(needs, [HOST_BOUND])
    assert.equal(count('independent_boot_replay'), 0)
  })

  it('is run again on one when it mints after its clone was dialed', async t => {
    const script = replaced(SEQUENTIAL, COMMIT, `${MINT}\n${COMMIT}`)
    const { out, needs, count } = await prove(t, 'sequential', { script, sentinel: true })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 1, 'an attested independent boot decides alone')
    assert.deepEqual(needs, [FRESH, HOST_BOUND])
    assert.equal(count('independent_boot_replay'), 1)
    assert.equal(count('clone_lineage_diverged'), 0)
  })
})

describe('boot facts', () => {
  const container = { engine: { kind: 'host' }, containerId: 'c1', startedAt: 'T1' } as const

  it('a boot is one start of one container', () => {
    const { bootId } = independentBootOf(container, 'boot_only')
    assert.equal(independentBootOf(container, 'boot_only').bootId, bootId)
    assert.notEqual(
      independentBootOf({ ...container, startedAt: 'T2' }, 'boot_only').bootId,
      bootId,
    )
    assert.notEqual(
      independentBootOf({ ...container, containerId: 'c2' }, 'boot_only').bootId,
      bootId,
    )
    for (const missing of [{ containerId: '' }, { startedAt: undefined }])
      assert.throws(
        () => independentBootOf({ ...container, ...missing }, 'boot_only'),
        /fork boot identity/,
      )
  })

  it("the settle grace keeps the independent boot's wait however fast the last clone resumed", async t => {
    let now = 0
    const settled: ForkCheckoutSettled[] = []
    const meter = new ForkBootMeter({ monotonicNow: () => now }, s => void settled.push(s))
    const lab = labOf(t, 'sequential', 'by_need', null).forkUniverse
    assert.ok(lab.kind === 'bound')
    const timed = meter.metered({
      kind: 'bound',
      port: {
        ...lab.port,
        fork: async (signal, purpose, need) => {
          now += need.kind === 'fresh_state' ? 80 : 9_000
          return lab.port.fork(signal, purpose, need)
        },
      },
    })
    assert.ok(timed.kind === 'bound')
    const { signal } = new AbortController()
    assert.equal(meter.latestMs(), null)
    await timed.port.fork(signal, 'prove', FRESH)
    assert.equal(meter.latestMs(), 80)
    await timed.port.fork(signal, 'prove', ROUND_TWO)
    await timed.port.fork(signal, 'prove', FRESH)
    assert.equal(meter.latestMs(), 9_000)
    assert.deepEqual(
      settled.map(s => s.waitMs),
      [80, 9_000, 80],
    )
  })
})
