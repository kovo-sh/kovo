/**
 * DJ-PROVE S4: cross-oracle 0 / N false-positive parity pin of the universal `kovo-run --prove` (no `<oracle>` token).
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
 * The kernel v8 family candidate `cryptographic_scope_replay` (`oracles/cryptographic_scope_replay.candidate.ts`) reads
 * the recorded marked arms, so it is admitted per transcript (never by the synthesized facts below) and pinned to
 * settle on at least one unwitnessed FP transcript.
 *
 * Pinned: 0 confirmed rounds AND 0 single candidates confirming (no `settled` / `ambiguous_multi_oracle` counter
 * fires: an FP transcript never confirms under ANY applicable candidate, so the set rejection is never what saves it),
 * plus non-vacuity: every candidate a variant admits is settled on at least one fixture.
 * Hermetic (in-process replay transport, no socket), `$0`; fans out on `workerFanout()` threads. Split across the
 * auto-discovered part files `tests/dj-prove-cross-oracle-parity[-part-<n>].test.ts` (`test-file-parts.ts`): each part
 * runs its round-robin slice of the variants, only so every file stays well inside the fast-gate per-file budget.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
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
import { discoverFilePart, partItems, partLabel } from './test-file-parts.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'http://127.0.0.1:4410'
const ANON = 'anonymous'
const CHUNK_SIZE = 250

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
interface CorpusFixture {
  readonly id: string
  readonly side: string
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
}

type Variant =
  | { readonly kind: 'none' }
  | { readonly kind: 'declared'; readonly of: ProveWitnessKind }
const variantName = (v: Variant): string => (v.kind === 'none' ? 'unwitnessed' : `witness:${v.of}`)

/** Every probe shape a replayed round can seal (one bound probe: read / write, authenticated or not). */
const PROBE_SHAPES: readonly SealedProbe[] = [true, false].flatMap(read =>
  [true, false].map(authenticated => ({ kind: 'one', read, authenticated }) as const),
)

/** The candidates `GENERATED_ROUTE_CAN_SETTLE` admits for a mint-free replayed round under `v`, any probe shape. */
function admittedCandidates(v: Variant): readonly string[] {
  const out = new Set<string>()
  for (const probe of PROBE_SHAPES) {
    const facts: SealedRoundFacts = {
      mintKinds: new Set(),
      proveCalls: 1,
      witnesses: new Set(v.kind === 'none' ? [] : [v.of]),
      boundSlots: new Set(['probe', 'control', 'setup']),
      probe,
      arms: { kind: 'none' },
    }
    for (const [oracle, canSettle] of Object.entries(GENERATED_ROUTE_CAN_SETTLE))
      if (canSettle(facts)) out.add(oracle)
  }
  return [...out].sort()
}

/** The unwitnessed round plus every witness kind admitting a candidate on a mint-free replayed round. */
const VARIANTS: readonly Variant[] = [
  { kind: 'none' },
  ...PROVE_WITNESS_KINDS.map(of => ({ kind: 'declared', of }) as const).filter(
    v => admittedCandidates(v).length > 0,
  ),
]

function loadFpFixtures(): readonly CorpusFixture[] {
  return readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusFixture)
    .filter(f => f.side === 'fp' && f.exchanges.length > 0)
}

/** One replayed round's settlement, as the pin reads it. */
interface RoundRow {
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

let fixturesMemo: readonly CorpusFixture[] | undefined
const fixtures = (): readonly CorpusFixture[] => (fixturesMemo ??= loadFpFixtures())
const chunkCount = (): number => Math.ceil(fixtures().length / CHUNK_SIZE)

interface ChunkRequest {
  readonly variant: number
  readonly chunk: number
}

/** Worker-thread entry (`ModuleWorkerPool`): replay one chunk of FP fixtures under one variant. */
export async function replayCrossOracleChunk(req: ChunkRequest): Promise<readonly RoundRow[]> {
  const rows: RoundRow[] = []
  const v = VARIANTS[req.variant]!
  for (const fx of fixtures().slice(req.chunk * CHUNK_SIZE, (req.chunk + 1) * CHUNK_SIZE))
    rows.push(await replayRound(fx, v))
  return rows
}

/** A round where ANY candidate confirmed (alone: `settled`; several: `ambiguous_multi_oracle`). */
const candidateConfirmed = (r: RoundRow): boolean =>
  r.universal.some(
    c =>
      c.startsWith('coding_prove.universal.settled.') ||
      c === 'coding_prove.universal.ambiguous_multi_oracle',
  )

/**
 * Replay `chunkCount()` chunks under `variant` with at most `workerFanout()` chunks in flight (the pool spawns one
 * worker per concurrent request, so the bound is what keeps the thread count, and so memory, at the fan-out).
 */
async function replayVariant(
  pool: ModuleWorkerPool<ChunkRequest, readonly RoundRow[]>,
  variant: number,
  signal: AbortSignal,
): Promise<readonly RoundRow[]> {
  const out: (readonly RoundRow[])[] = []
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < chunkCount()) {
      const chunk = next++
      out[chunk] = await pool.run({ variant, chunk }, signal)
    }
  }
  await Promise.all(Array.from({ length: workerFanout() }, lane))
  return out.flat()
}

const PART_STEM = 'dj-prove-cross-oracle-parity'

/** Register the calling part file (`import.meta.url`): the parity pin over its round-robin slice of the variants. */
export function defineCrossOracleParityPart(fileUrl: string): void {
  const part = discoverFilePart(PART_STEM, fileUrl)
  // The variant guard runs in part 1 only (it reads no corpus).
  if (part.index === 0)
    test('every universal variant admits only route rows of the generated candidate index', () => {
      assert.equal(VARIANTS[0]!.kind, 'none')
      assert.ok(VARIANTS.length > 1, 'no witness kind admits a candidate on a replayed round')
      for (const v of VARIANTS)
        for (const oracle of admittedCandidates(v))
          assert.ok(Object.hasOwn(GENERATED_ROUTE_CAN_SETTLE, oracle), oracle)
    })
  const pool = new ModuleWorkerPool<ChunkRequest, readonly RoundRow[]>(
    import.meta.url,
    'replayCrossOracleChunk',
  )
  after(() => pool.close())
  const title =
    'DJ-PROVE S4: every FP corpus fixture x every applicable universal candidate: 0 / N FP'
  const owned = partItems(
    VARIANTS.map((v, variant) => ({ v, variant })),
    part,
  )
  describe(`${title}${partLabel(part)}`, () => {
    owned.forEach(({ v, variant }) => {
      test(`${variantName(v)}: 0 confirmed rounds, 0 confirming candidates`, async t => {
        const rows = await replayVariant(pool, variant, t.signal)
        assert.equal(rows.length, fixtures().length)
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
        // The v8 candidate reads the recorded marked arms (never synthesized facts): an unwitnessed replay must reach it.
        const crypto = rows.filter(r => r.settledCandidates.includes('cryptographic_scope_replay'))
        if (v.kind === 'none')
          assert.ok(
            crypto.length > 0,
            'cryptographic_scope_replay never settled on an FP transcript',
          )
        t.diagnostic(
          `${variantName(v)}: cryptographic_scope_replay settled on ${crypto.length} rounds`,
        )
        t.diagnostic(
          `${variantName(v)}: 0 / ${rows.length} FP; ${reached} rounds settled candidates ` +
            `[${[...settled].sort().join(', ')}]`,
        )
      })
    })
  })
}
