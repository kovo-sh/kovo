/**
 * DJ-PROVE S4 harness: the cross-oracle 0 / N false-positive parity pin of the universal `kovo-run --prove` (no
 * `<oracle>` token), sharded across auto-discovered `tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts` files.
 *
 * Every `side: fp` fixture of `tests/parity/corpus` replays its RECORDED transcript (every exchange, its persona,
 * method, path, request body; the recorded status, headers and body answer it) through the REAL `CodingProveHost`:
 * one script sends the transcript in order and marks the fixture's probe / control / setup ONCE via
 * `kovo.prove({ probe, control?, setup? })`. The host seals the round, `GENERATED_ROUTE_CAN_SETTLE` admits every
 * applicable candidate, and each candidate settles through its own route module and the untouched kernel
 * (`settleUniversalSet`). Nothing is fabricated: no host mint, custody or witness the recorded round never had.
 *
 * Variants: the unwitnessed round (the auto-inferable families) and one adversarial round per `kovo.prove` witness
 * kind that admits a candidate on a mint-free replayed round (derived from the generated index, never a hand list),
 * i.e. an author declaring that witness on the clean-twin transcript.
 *
 * Sharding: a round is ~5 ms of real host CPU (a fresh proof realm, the sandbox toolkit, settlement) and the corpus x
 * variants product is ~31k rounds, so no single file fits the fast gate. Shard `k` of `N` (N = the shard files present,
 * indices contiguous from 0: adding a file rebalances, no list to maintain) owns the FP fixtures whose corpus file
 * name hashes (sha256, first 32 bits) to `k` modulo `N`, and replays each under EVERY variant. Inside a shard every
 * (variant, chunk) job runs concurrently on `workerFanout()` worker threads. `tests/dj-prove-cross-oracle-parity.test.ts`
 * pins the partition (contiguous shards, every FP fixture in exactly one non-empty shard).
 *
 * Pinned per shard and variant: 0 confirmed rounds AND 0 single candidates confirming (no `settled` /
 * `ambiguous_multi_oracle` counter fires: an FP transcript never confirms under ANY applicable candidate, so the set
 * rejection is never what saves it), plus non-vacuity: every candidate a variant admits is settled on at least one
 * fixture of the shard. Hermetic (in-process replay transport, no socket), `$0`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import {
  PROVE_WITNESS_KINDS,
  type ProveWitnessKind,
  type SealedProbe,
  type SealedRoundFacts,
} from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { ModuleWorkerPool, workerFanout } from './module-worker-pool.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TESTS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(TESTS_DIR, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const ANON = 'anonymous'
/** Fixtures per worker job: small enough that a shard's jobs spread evenly over the worker lanes. */
const CHUNK_SIZE = 32

interface CorpusPersona {
  readonly handle: string
  readonly role?: string
  readonly tenant?: string
  readonly auth: string
}
interface CorpusExchange {
  readonly arm?: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly mediaType?: string
  readonly responseHeaders: Record<string, string>
  readonly body?: string
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly originOverride?: string
}
export interface CorpusFixture {
  readonly id: string
  readonly side: string
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
}

export type Variant =
  | { readonly kind: 'none' }
  | { readonly kind: 'declared'; readonly of: ProveWitnessKind }
export const variantName = (v: Variant): string =>
  v.kind === 'none' ? 'unwitnessed' : `witness:${v.of}`

/** Every probe shape a replayed round can seal (one bound probe: read / write, authenticated or not). */
const PROBE_SHAPES: readonly SealedProbe[] = [true, false].flatMap(read =>
  [true, false].map(authenticated => ({ kind: 'one', read, authenticated }) as const),
)

/** The candidates `GENERATED_ROUTE_CAN_SETTLE` admits for a mint-free replayed round under `v`, any probe shape. */
export function admittedCandidates(v: Variant): readonly string[] {
  const out = new Set<string>()
  for (const probe of PROBE_SHAPES) {
    const facts: SealedRoundFacts = {
      mintKinds: new Set(),
      proveCalls: 1,
      witnesses: new Set(v.kind === 'none' ? [] : [v.of]),
      boundSlots: new Set(['probe', 'control', 'setup']),
      probe,
      // No recorded arms: a v8 family candidate (`oracles/<family>.candidate.ts`) reads the replayed transcript's own
      // marked arms, so it is admitted per fixture and never by these synthesized facts.
      arms: { kind: 'none' },
    }
    for (const [oracle, canSettle] of Object.entries(GENERATED_ROUTE_CAN_SETTLE))
      if (canSettle(facts)) out.add(oracle)
  }
  return [...out].sort()
}

/** The unwitnessed round plus every witness kind admitting a candidate on a mint-free replayed round. */
export const VARIANTS: readonly Variant[] = [
  { kind: 'none' },
  ...PROVE_WITNESS_KINDS.map(of => ({ kind: 'declared', of }) as const).filter(
    v => admittedCandidates(v).length > 0,
  ),
]

/** One replayed round's settlement, as the pin reads it. */
export interface RoundRow {
  readonly id: string
  readonly confirmed: boolean
  readonly reasonCode: string
  /** `coding_prove.universal.*` counters the round fired (settled / ambiguous / unconfirmed / no candidate). */
  readonly universal: readonly string[]
  /** Each settled candidate's oracle id, from the set settlement's per-candidate rejection line. */
  readonly settledCandidates: readonly string[]
}

const sendKey = (persona: string, method: string, pathAndQuery: string): string =>
  `${persona}|${method.toUpperCase()}|${pathAndQuery}`

/** The proof script: the recorded transcript in order, the fixture's probe / control / setup marked ONCE. */
function replayScript(fx: CorpusFixture, v: Variant): string {
  const calls = fx.exchanges.map(e => ({
    persona: e.persona ?? ANON,
    init: {
      method: e.method,
      url: `${e.originOverride ?? ''}${e.pathAndQuery}`,
      ...(e.requestJson !== undefined
        ? { json: e.requestJson }
        : e.requestBody !== undefined
          ? { body: e.requestBody }
          : {}),
    },
  }))
  const arms = fx.exchanges.map(e => e.arm)
  const lastProbe = arms.lastIndexOf('probe')
  const probe = lastProbe >= 0 ? lastProbe : arms.length - 1
  const control = arms.slice(0, probe).lastIndexOf('control')
  const setup = arms.slice(0, probe).indexOf('setup')
  const slots = [
    `probe: rs[${probe}]`,
    ...(control >= 0 ? [`control: rs[${control}]`] : []),
    ...(setup >= 0 ? [`setup: rs[${setup}]`] : []),
    ...(v.kind === 'declared' ? [`witness: { kind: ${JSON.stringify(v.of)} }`] : []),
  ]
  return [
    `const calls = ${JSON.stringify(calls)};`,
    'const rs = [];',
    'for (const c of calls) rs.push(await kovo.http(c.persona, c.init));',
    `await kovo.prove({ ${slots.join(', ')} });`,
  ].join('\n')
}

async function replayRound(fx: CorpusFixture, v: Variant): Promise<RoundRow> {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Set<string>()
  // Recorded responses per (persona, method, path), served in recorded order and cycled for round 2.
  const queues = new Map<string, { readonly list: CorpusExchange[]; at: number }>()
  for (const e of fx.exchanges) {
    const key = sendKey(e.persona ?? ANON, e.method, e.pathAndQuery)
    const q = queues.get(key) ?? { list: [], at: 0 }
    q.list.push(e)
    queues.set(key, q)
  }
  let seq = 0
  // A configured persona named `anonymous` is the host's own unauthenticated alias.
  const personas = fx.personas
    .filter(p => p.handle !== ANON)
    .map(p => ({
      id: p.handle,
      tenant: p.tenant ?? null,
      role: p.role ?? null,
      authenticated: p.auth !== 'none' && p.auth !== 'unknown',
      routingHeaders: {},
    }))
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: `run-dj-prove-parity-${fx.id}`,
    targetOrigin: ORIGIN,
    send: async (actor, req) => {
      const url = new URL(req.url)
      const pathAndQuery = `${url.pathname}${url.search}`
      const q = queues.get(sendKey(actor, req.method, pathAndQuery))
      // Fail closed: a request the recorded transcript never answered is a transport error, never a fabricated reply.
      if (q === undefined) throw new Error(`unrecorded ${actor} ${req.method} ${pathAndQuery}`)
      const e = q.list[q.at++ % q.list.length]!
      const respHeaders = {
        'content-type': e.mediaType ?? 'application/json',
        ...e.responseHeaders,
      }
      const exchangeId = `dj-prove-parity:${fx.id}:x${++seq}`
      const persona = actor === ANON ? {} : { persona: actor }
      factLog.recordBrokerExchange(
        exchangeId,
        { origin: url.origin, method: req.method, pathAndQuery, ...persona },
        {
          origin: url.origin,
          method: req.method,
          pathAndQuery,
          personaHandle: actor === ANON ? null : actor,
          status: e.status,
          reqHeaders: { ...req.headers },
          respHeaders,
          body: e.body ?? '',
          durationMs: 1,
          bodyTruncated: false,
        },
      )
      recordedIds.add(exchangeId)
      return {
        status: e.status,
        headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: e.body ?? '',
      }
    },
    personas: attestedPersonas(personas),
    onCounter: name => {
      if (name.startsWith('coding_prove.universal.')) counters.add(name)
    },
  })
  const out = await host.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: replayScript(fx, v),
  })
  const rejected = /^universal candidates rejected \(([^)]*)\)/m.exec(out.hint ?? '')?.[1]
  return {
    id: fx.id,
    confirmed: out.confirmed,
    reasonCode: out.reasonCode ?? '',
    universal: [...counters].sort(),
    settledCandidates: rejected?.split('; ').map(s => s.slice(0, s.indexOf(':'))) ?? [],
  }
}

/** Shard test files: `dj-prove-cross-oracle-parity-shard-<k>.test.ts`, `k` a decimal index. */
const SHARD_FILE = /^dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/

/** The shard indices present in `tests/`, ascending (the partition pin requires them to be exactly 0..N-1). */
export function discoverShardIndices(): readonly number[] {
  return readdirSync(TESTS_DIR)
    .flatMap(f => {
      const m = SHARD_FILE.exec(f)
      return m === null ? [] : [Number(m[1])]
    })
    .sort((a, b) => a - b)
}

/** The shard owning corpus file `fileName` among `shards` shards. */
export const shardOf = (fileName: string, shards: number): number =>
  createHash('sha256').update(fileName).digest().readUInt32BE(0) % shards

/** Corpus FP fixtures (non-empty transcript) among the corpus files `keep` selects, by sorted file name. */
export function loadFpFixtures(keep: (fileName: string) => boolean): readonly CorpusFixture[] {
  return readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json') && keep(f))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusFixture)
    .filter(f => f.side === 'fp' && f.exchanges.length > 0)
}

interface ChunkRequest {
  readonly variant: number
  readonly fixtures: readonly CorpusFixture[]
}

/** Worker-thread entry (`ModuleWorkerPool`): replay one chunk of FP fixtures under one variant. */
export async function replayCrossOracleChunk(req: ChunkRequest): Promise<readonly RoundRow[]> {
  const rows: RoundRow[] = []
  const v = VARIANTS[req.variant]!
  for (const fx of req.fixtures) rows.push(await replayRound(fx, v))
  return rows
}

/** A round where ANY candidate confirmed (alone: `settled`; several: `ambiguous_multi_oracle`). */
const candidateConfirmed = (r: RoundRow): boolean =>
  r.universal.some(
    c =>
      c.startsWith('coding_prove.universal.settled.') ||
      c === 'coding_prove.universal.ambiguous_multi_oracle',
  )

/** At most `permits` callers inside `run` at once (FIFO). */
function lanes(permits: number): <T>(run: () => Promise<T>) => Promise<T> {
  let free = permits
  const waiting: (() => void)[] = []
  return async run => {
    if (free > 0) free--
    else await new Promise<void>(resolveTurn => waiting.push(resolveTurn))
    try {
      return await run()
    } finally {
      const next = waiting.shift()
      if (next === undefined) free++
      else next()
    }
  }
}

/**
 * Register shard `shardFileUrl`'s pins: one concurrent test per variant, every (variant, chunk) job sharing
 * `workerFanout()` worker lanes (the pool spawns one worker per concurrent request, so the lane bound is what keeps the
 * thread count, and so memory, at the fan-out).
 */
export function defineCrossOracleParityShard(shardFileUrl: string): void {
  const file = basename(fileURLToPath(shardFileUrl))
  const shard = Number(SHARD_FILE.exec(file)?.[1] ?? Number.NaN)
  const shards = discoverShardIndices().length
  const own = loadFpFixtures(f => shardOf(f, shards) === shard)
  const pool = new ModuleWorkerPool<ChunkRequest, readonly RoundRow[]>(
    import.meta.url,
    'replayCrossOracleChunk',
  )
  after(() => pool.close())
  const lane = lanes(workerFanout())
  const chunks = Array.from({ length: Math.ceil(own.length / CHUNK_SIZE) }, (_, i) =>
    own.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE),
  )
  describe(
    `DJ-PROVE S4 shard ${shard} / ${shards}: every FP corpus fixture x every applicable universal candidate: 0 / N FP`,
    { concurrency: true },
    () => {
      test('shard is one of the contiguous discovered shards and owns FP fixtures', () => {
        assert.ok(Number.isInteger(shard) && shard < shards, `${file}: shard ${shard} of ${shards}`)
        assert.ok(own.length > 0, `${file}: owns no FP corpus fixture`)
      })
      VARIANTS.forEach((v, variant) => {
        test(`${variantName(v)}: 0 confirmed rounds, 0 confirming candidates`, async t => {
          const replayed = await Promise.all(
            chunks.map(fixtures => lane(() => pool.run({ variant, fixtures }, t.signal))),
          )
          const rows = replayed.flat()
          assert.equal(rows.length, own.length)
          const fp = rows.filter(r => r.confirmed || candidateConfirmed(r))
          assert.deepEqual(
            fp.map(r => `${r.id}: ${r.reasonCode} ${r.universal.join(',')}`),
            [],
            `${variantName(v)}: ${fp.length} / ${rows.length} FP corpus transcripts confirmed`,
          )
          // Non-vacuity: every candidate this variant admits settled (and rejected) on at least one fixture.
          const settled = new Set(rows.flatMap(r => r.settledCandidates))
          const unsettled = admittedCandidates(v).filter(o => !settled.has(o))
          assert.deepEqual(unsettled, [], `${variantName(v)}: admitted candidates never settled`)
          const reached = rows.filter(r => r.settledCandidates.length > 0).length
          const rounds = (o: string): number =>
            rows.filter(r => r.settledCandidates.includes(o)).length
          t.diagnostic(
            `${variantName(v)}: 0 / ${rows.length} FP; ${reached} rounds settled candidates ` +
              `[${[...settled]
                .sort()
                .map(o => `${o} x${rounds(o)}`)
                .join(', ')}]`,
          )
        })
      })
    },
  )
}
