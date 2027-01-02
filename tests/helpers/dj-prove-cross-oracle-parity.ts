/**
 * DJ-PROVE S4 harness: the cross-oracle 0 / N false-positive parity pin of the universal `kovo-run --prove` (no
 * `<oracle>` token), sharded across auto-discovered `tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts` files.
 *
 * Every `side: fp` fixture of `tests/parity/corpus` replays its RECORDED transcript (every exchange, its persona,
 * method, path, request body; the recorded status, headers and body answer it) through the REAL `CodingProveHost`:
 * one script sends the transcript in order and marks the fixture's probe / control / setup ONCE, each
 * sent by its own `kovo.probe` / `kovo.control` / `kovo.setup` block. The host seals the round, `GENERATED_ROUTE_CAN_SETTLE` admits every
 * applicable candidate, and each candidate settles through its own route module and the untouched kernel
 * (`settleUniversalSet`). Nothing is fabricated: no host mint, custody or witness the recorded round never had.
 *
 * Variants: the unwitnessed round (the auto-inferable families) and one adversarial round per `kovo.probe` witness
 * kind that admits a candidate on a mint-free replayed round (derived from the generated index, never a hand list),
 * i.e. an author declaring that witness on the clean-twin transcript.
 *
 * Sharding: the corpus x variants product is ~60k rounds, so no single file fits the fast gate. The FP fixtures split into
 * `CELL_COUNT` cells (sha256 of the corpus file name, first 32 bits, modulo `CELL_COUNT`), each one suite with its own
 * pins; shard file `k` of `N` (`SHARD_COUNT`) runs the cells congruent to `k` modulo `N`, every fixture under EVERY
 * variant. `N` divides `CELL_COUNT`, so shard `k` owns exactly the fixtures whose name hashes to `k` modulo `N`: the
 * formula the test selector uses (`parityShardOf`). A file holds several cells because each process pays seconds before
 * its first cheap round (module load, a cold type checker, cold JIT code, one script check per persona set); a cell is
 * the unit of non-vacuity, so fuller files never loosen "every admitted candidate settles" to a larger fixture set.
 * A shard replays in-process (no per-shard worker threads): the fast-test scheduler already runs the shard
 * files in parallel, so a per-shard fan-out would oversubscribe the host N x. `tests/dj-prove-cross-oracle-parity.test.ts`
 * pins the partition (the shard files present are exactly 0..N-1, every FP fixture in exactly one non-empty cell of
 * exactly one shard).
 *
 * Why `N` is a literal, not a listing of `tests/`: the gate's test selector ties a suite to every path below a
 * directory it lists, so a shard listing `tests/` re-ran all shards on ANY test-file change. Only the cheap partition
 * pin lists `tests/` (adding / deleting a shard file selects it, and it fails until `SHARD_COUNT` matches); the shards
 * observe exactly their static import closure and `tests/parity/corpus`.
 *
 * Pinned per cell and variant: 0 confirmed rounds AND 0 single candidates confirming (no `settled` /
 * `premise_conflict` counter fires: an FP transcript never confirms under ANY applicable candidate, so the set
 * rejection is never what saves it), plus non-vacuity: every candidate a variant admits is settled on at least one
 * fixture of the cell. Hermetic (in-process replay transport, no socket), `$0`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type Context, type RunningCodeOptions, Script } from 'node:vm'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from '../../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import {
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  PROVE_WITNESS_KINDS,
  type ProveWitnessKind,
  type SealedProbe,
  type SealedRoundFacts,
} from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { mayJudgeRound } from '../../src/server/verify/coding-prove/choreography/universal-set.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'

const TESTS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(TESTS_DIR, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const ANON = 'anonymous'
/** The replay's host clock epoch (any fixed past instant: only the strict send order of the stamps is read). */
const REPLAY_CLOCK_EPOCH_MS = Date.UTC(2026, 0, 1)

interface CorpusPersona {
  readonly handle: string
  readonly role?: string
  readonly tenant?: string
  readonly auth: string
}
interface CorpusExchange {
  readonly id?: string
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
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly originOverride?: string
}
export interface CorpusFixture {
  readonly id: string
  readonly side: string
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  /** The kernel v8 family input a family fixture pins: its role fields name the transcript's exchange ids. */
  readonly composite?: {
    readonly v8OracleInput?: {
      readonly family: string
      readonly rawInput: Readonly<Record<string, unknown>>
    }
  }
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
      ...NO_CLAIM_FACTS,
      sensors: SILENT_HOST_SENSORS,
      exchanges: [],
      mintKinds: new Set(),
      exclusiveNonAuthzMint: false,
      mints: new Map(),
      proveCalls: 1,
      witnesses: new Set(v.kind === 'none' ? [] : [v.of]),
      boundSlots: new Set(['probe', 'control', 'setup']),
      probe,
      // No recorded arms: a v8 family candidate (`oracles/<family>.candidate.ts`) reads the replayed transcript's own
      // marked arms, so it is admitted per fixture (`v8CandidateArms`) and never by these synthesized facts.
      arms: { kind: 'none' },
      // Unknown tenancy: the tenant-gated candidates stay admitted, settled per fixture on its own personas.
      tenancy: 'unknown',
      settleSeries: [],
      queuedExport: false,
      // No twin run and no burst: the twin-routed candidates stay out of a replayed fixture.
      twinKind: 'none',
      serialFirstRace: false,
      readbackSerialRace: false,
      burstReleases: 0,
      // A replayed fixture carries no CDP recording: the cross-site browser routes stay out of it.
      crossSite: NO_CROSS_SITE_SURFACE,
    }
    for (const [oracle, canSettle] of Object.entries(GENERATED_ROUTE_CAN_SETTLE))
      if (mayJudgeRound(facts, oracle) && canSettle(facts)) out.add(oracle)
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
  /** Each settled candidate's own rejection reason, keyed by its oracle id (`<oracle> (<mode>)` when judged in several). */
  readonly candidateReasons: Readonly<Record<string, string>>
}

const sendKey = (persona: string, method: string, pathAndQuery: string): string =>
  `${persona}|${method.toUpperCase()}|${pathAndQuery}`

/** A marked arm's transcript index (`-1`: not marked). */
interface MarkedArms {
  readonly setup: number
  readonly control: number
  readonly probe: number
}

/**
 * The arms of a kernel v8 family fixture whose family has a universal candidate: each kernel role field of its
 * `v8OracleInput.rawInput` names one transcript exchange id, and the generated candidate role-slot map
 * (`GENERATED_CANDIDATE_ROLE_SLOTS`, marked arm -> role field) places it on its phase block. `null`: no such
 * family input, or a role field naming no transcript exchange (the fixture then marks its `arm` tags).
 */
export function v8CandidateArms(fx: CorpusFixture): MarkedArms | null {
  const input = fx.composite?.v8OracleInput
  if (input === undefined || !Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, input.family))
    return null
  const slots = GENERATED_CANDIDATE_ROLE_SLOTS[input.family]!
  const at = (arm: keyof MarkedArms): number => {
    const id = input.rawInput[slots[arm]]
    return typeof id === 'string' ? fx.exchanges.findIndex(e => e.id === id) : -1
  }
  const arms = { setup: at('setup'), control: at('control'), probe: at('probe') }
  return Object.values(arms).every(i => i >= 0) ? arms : null
}

/** The fixture's corpus `arm` tags: its last probe, then the last control and the first setup before it. */
function taggedArms(fx: CorpusFixture): MarkedArms {
  const arms = fx.exchanges.map(e => e.arm)
  const lastProbe = arms.lastIndexOf('probe')
  const probe = lastProbe >= 0 ? lastProbe : arms.length - 1
  return {
    setup: arms.slice(0, probe).indexOf('setup'),
    control: arms.slice(0, probe).lastIndexOf('control'),
    probe,
  }
}

/**
 * The ONE proof script of every fixture and variant: it sends the recorded transcript of `kovo.args.replay` in order and
 * marks the fixture's probe / control / setup ONCE. The transcript is data (`replayArgs`), never script text, so the
 * host's static preflight type-checks this script once per persona set instead of once per fixture.
 */
const REPLAY_SCRIPT = [
  'const { calls, marks, order } = kovo.args.replay;',
  'for (const i of order) {',
  '  const { persona, url, init } = calls[i];',
  '  const send = () => kovo.user(persona).fetch(url, init);',
  '  if (i === marks.setup) await kovo.setup(send);',
  '  else if (i === marks.control) await kovo.control(send);',
  '  else if (i === marks.probe) await kovo.probe(send, kovo.args.probe);',
  '  else await send();',
  '}',
].join('\n')

/**
 * The proof call's `args`: the fixture's transcript, and the `kovo.probe` options declaring the variant's witness. A v8
 * family fixture's arms are its `rawInput` role fields and its kernel judges their recorded request headers (control
 * legitimacy: a control-only cookie is self-sabotage), so its replay sends them; a tag-marked fixture replays its
 * method, path and body.
 */
function replayArgs(fx: CorpusFixture, v: Variant): Record<string, unknown> {
  const v8 = v8CandidateArms(fx)
  const calls = fx.exchanges.map(e => ({
    persona: e.persona ?? ANON,
    url: `${e.originOverride ?? ''}${e.pathAndQuery}`,
    init: {
      method: e.method,
      ...(v8 !== null && e.requestHeaders !== undefined ? { headers: e.requestHeaders } : {}),
      ...(e.requestJson !== undefined
        ? { json: e.requestJson }
        : e.requestBody !== undefined
          ? { body: e.requestBody }
          : {}),
    },
  }))
  const marks = v8 ?? taggedArms(fx)
  const { setup, control } = marks
  // The blocks run `setup < control`: a transcript that sent its control read first has the setup read hoisted ahead of it.
  const order = calls.map((_, i) => i).filter(i => i !== setup)
  if (setup >= 0) order.splice(control >= 0 ? Math.min(setup, control) : setup, 0, setup)
  return {
    replay: { calls, marks, order },
    probe: v.kind === 'declared' ? { witness: { kind: v.of } } : {},
  }
}

export async function replayRound(fx: CorpusFixture, v: Variant): Promise<RoundRow> {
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
      if (q === undefined) {
        const unrecorded = new Error(`unrecorded ${actor} ${req.method} ${pathAndQuery}`)
        throw Object.assign(unrecorded, { code: 'ECONNREFUSED' })
      }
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
        // The host clock stamp every live hop carries (`broker-prove-hop.ts`): strictly increasing in send order, so
        // a kernel v8 family judges the replayed causal order instead of failing closed as `host_clock_unplaced`.
        { startedAt: REPLAY_CLOCK_EPOCH_MS + seq },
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
    script: REPLAY_SCRIPT,
    args: replayArgs(fx, v),
  })
  // The whole line: a candidate judged in several modes is labelled `<oracle> (<mode>)`, so the list nests parentheses.
  const rejected = /^universal candidates rejected \((.*)\)$/m.exec(out.hint ?? '')?.[1]
  const lines =
    rejected?.split('; ').map(l => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 2)]) ?? []
  return {
    id: fx.id,
    confirmed: out.confirmed,
    reasonCode: out.reasonCode ?? '',
    universal: [...counters].sort(),
    settledCandidates: [...new Set(lines.map(([label]) => label!.split(' (')[0]!))],
    candidateReasons: Object.fromEntries(lines),
  }
}

/** Shard test files: `dj-prove-cross-oracle-parity-shard-<k>.test.ts`, `k` a decimal index. */
const SHARD_FILE = /^dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/

/**
 * Shard count `N`: the partition pin requires the shard files present to be exactly 0..N-1 (adding one bumps it). The
 * largest file takes ~18 CPU s on a free core (~22 s with 18 files, ~13 s with 36). When corpus growth or a new variant
 * takes a file past 22 s, use the next divisor of `CELL_COUNT`; each further file costs ~3 CPU s of process start.
 */
export const SHARD_COUNT = 24

/**
 * Suites the FP corpus splits into, each non-vacuous on its own; a multiple of `SHARD_COUNT` (partition pin). The suite
 * titles count cells (`shard <cell> / 72`), so a case keeps its name however many files run them.
 */
export const CELL_COUNT = 72

/** The shard indices present in `tests/`, ascending (the partition pin requires them to be exactly 0..N-1). */
export function discoverShardIndices(): readonly number[] {
  return readdirSync(TESTS_DIR)
    .flatMap(f => {
      const m = SHARD_FILE.exec(f)
      return m === null ? [] : [Number(m[1])]
    })
    .sort((a, b) => a - b)
}

const nameHash = (fileName: string): number =>
  createHash('sha256').update(fileName).digest().readUInt32BE(0)

/** The shard owning corpus file `fileName` among `shards` shards. */
export const shardOf = (fileName: string, shards: number): number => nameHash(fileName) % shards

/** One FP corpus fixture and the hash of its file name, which places it in its shard and cell. */
export interface FpFixtureFile {
  readonly hash: number
  readonly fixture: CorpusFixture
}

/** Corpus FP fixtures (non-empty transcript) of the corpus files whose name hash `keep` selects, by sorted file name. */
export function loadFpFixtures(keep: (hash: number) => boolean): readonly FpFixtureFile[] {
  return readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => ({ f, hash: nameHash(f) }))
    .filter(({ hash }) => keep(hash))
    .map(({ f, hash }) => ({
      hash,
      fixture: JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusFixture,
    }))
    .filter(({ fixture }) => fixture.side === 'fp' && fixture.exchanges.length > 0)
}

/** One cell of a shard and the FP fixtures it replays. */
export interface ShardCell {
  readonly cell: number
  readonly own: readonly CorpusFixture[]
}

/**
 * The cells shard `shard` runs over the loaded `files`: the one assignment both the shard files and the partition pin
 * read. A cell owning no fixture is still listed, so its suite fails instead of vanishing.
 */
export const shardCells = (shard: number, files: readonly FpFixtureFile[]): readonly ShardCell[] =>
  Array.from({ length: CELL_COUNT }, (_, cell) => cell)
    .filter(cell => cell % SHARD_COUNT === shard)
    .map(cell => ({
      cell,
      own: files
        .filter(f => f.hash % SHARD_COUNT === shard && f.hash % CELL_COUNT === cell)
        .map(f => f.fixture),
    }))

/** A round where ANY candidate confirmed (alone: `settled`; contradicting: `premise_conflict`). */
const candidateConfirmed = (r: RoundRow): boolean =>
  r.universal.some(
    c =>
      c.startsWith('coding_prove.universal.settled.') ||
      c === 'coding_prove.universal.premise_conflict',
  )

/**
 * Evaluate without the V8 watchdog while the enclosing suite runs. `node:vm` starts and joins one OS thread per
 * evaluation with a `timeout` (~14 a round), each a wait on the host's run queue: about a fifth of a
 * shard's wall time on a quiet host and up to a third on a loaded one, against the runner's file deadline. The replay
 * scripts are finite loops this harness generates ({@link replayScript}); the round clock stays armed, and a hang still
 * fails at the runner's deadline. `tests/esa-sandbox-microtask-and-quiesce.test.ts` pins the watchdog itself.
 */
function withoutVmWatchdogThreads(): void {
  const original = Script.prototype.runInContext
  before(() => {
    Script.prototype.runInContext = function (
      this: Script,
      realm: Context,
      options: RunningCodeOptions = {},
    ): unknown {
      const { timeout: _watchdog, ...rest } = options
      return original.call(this, realm, rest)
    }
  })
  after(() => {
    Script.prototype.runInContext = original
  })
}

/** Register every cell of shard `shardFileUrl`, in-process and in sequence. */
export function defineCrossOracleParityShard(shardFileUrl: string): void {
  const file = basename(fileURLToPath(shardFileUrl))
  const shard = Number(SHARD_FILE.exec(file)?.[1] ?? Number.NaN)
  const cells = shardCells(
    shard,
    loadFpFixtures(hash => hash % SHARD_COUNT === shard),
  )
  // A misnamed or out-of-range file owns no cell: it must fail, never pass with nothing to run.
  assert.ok(cells.length > 0, `${file}: shard ${shard} of ${SHARD_COUNT} owns no cell`)
  for (const cell of cells) defineCell(file, shard, cell)
}

/**
 * Register one cell's pins: one replay test per FP fixture, then one test per variant over the replayed
 * rows, all in-process and in sequence (rounds are CPU-bound; interleaving them on one thread only stretches each round
 * against its round clock). The replay is never one hook or test: the runner's per-test timeout then bounds one
 * fixture (and names it), not the whole cell. A fixture whose replay fails or times out fails its own test and adds no
 * partial rows.
 */
function defineCell(file: string, shard: number, { cell, own }: ShardCell): void {
  describe(`DJ-PROVE S4 shard ${cell} / ${CELL_COUNT}: every FP corpus fixture x every applicable universal candidate: 0 / N FP`, () => {
    withoutVmWatchdogThreads()
    test('shard is one of the contiguous discovered shards and owns FP fixtures', () => {
      assert.ok(
        Number.isInteger(shard) && shard < SHARD_COUNT && cell % SHARD_COUNT === shard,
        `${file}: cell ${cell} of shard ${shard} of ${SHARD_COUNT}`,
      )
      assert.ok(own.length > 0, `${file}: cell ${cell} owns no FP corpus fixture`)
    })
    const rowsOf = new Map<Variant, RoundRow[]>(VARIANTS.map(v => [v, []]))
    for (const fx of own)
      test(`replay ${fx.id}: every variant`, async () => {
        const replayed: RoundRow[] = []
        for (const v of VARIANTS) replayed.push(await replayRound(fx, v))
        VARIANTS.forEach((v, i) => rowsOf.get(v)!.push(replayed[i]!))
      })
    for (const [v, rows] of rowsOf)
      test(`${variantName(v)}: 0 confirmed rounds, 0 confirming candidates`, t => {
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
}
