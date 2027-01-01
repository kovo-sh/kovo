/**
 * TP-invariance + mirror-decoy fuzzer (`scripts/kernel-tp-invariance-fuzzer.mts`; transforms in
 * `scripts/lib/tp-invariance-transforms.mts`, engine in `scripts/lib/tp-invariance-engine.mts`,
 * shrink-only baseline in `scripts/lib/tp-invariance-baseline.mts`).
 *
 * - Registry: >= 40 single transforms over all 6 axes + the 26 empirical `T01`-`T26`, unique ids, a deterministic
 *   cross-axis pairwise matrix and the top-10 empirical stacks.
 * - Empirical transforms: each `Tnn` rewrites a rich synthetic case with its documented wire shape; every rewritten body
 *   gets its `Content-Length` recomputed (dropped when chunked) and host order is never permuted (fail closed).
 * - Real process: the CLI replays the auto-discovered parity corpus through the untouched kernel (exit 0, zero new
 *   mirror-decoy FP, zero baseline regressions, < 5s) and prints the ranked FN death-map; usage errors exit 2.
 * - Fail closed: a synthetic evaluator that confirms a transformed clean twin yields a mirror-decoy FP (clean twins are
 *   never baselined); a TP cell recorded as surviving that drops is a regression the baseline refuses to record.
 * - FP identity miss: an untransformed clean twin that confirms is reported whatever its transformed replays do, and the
 *   real CLI exits 1 on it.
 * - `--update-baseline` fails closed: the real CLI over a small checkout never touches the baseline on a clean-twin
 *   confirmation, a regression (exit 1), or an incomplete gate draw or exhaustive lane (exit 2).
 * - Shared entry builder: broker wire facts reach the kernel verbatim and the replay reproduces the parity pin signatures.
 * - `--cassettes`: the CLI fuzzes a real-process Proof-GT cassette pair (confirmed RBAC TP + rejecting clean twin) through
 *   the write-back view at `mirrorDecoyFp === 0`; unreadable cassettes / `--update-baseline` exit 2.
 *
 * One run per exit code is a process of its own (`runCli`): the whole corpus on the worker pool (0), an identity miss (1) and
 * a usage error (2). Every other CLI run calls the same `main` here; the small checkouts share one pool thread.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { tenancySnapshot } from './helpers/tenancy-kis-fixture.ts'
import {
  applyStack,
  applyToFixture,
  discoverFixtures,
  kernelEvaluate,
  runFuzz,
  type Evaluate,
  type Fixture,
  type FuzzRun,
} from '../scripts/lib/tp-invariance-engine.mts'
import {
  BASELINE_SCHEMA,
  diffBaseline,
  GATE_SEED,
  nextBaseline,
  parseBaseline,
  SAMPLER,
  type TpInvarianceBaseline,
} from '../scripts/lib/tp-invariance-baseline.mts'
import {
  buildReport,
  renderDeathMap,
  type TpInvarianceReport,
} from '../scripts/lib/tp-invariance-report.mts'
import { proofReceiptEntries } from '../scripts/lib/corpus-entry-builder.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
  type CorpusExchange,
} from '../scripts/lib/tp-invariance-replay.mts'
import { STACK_MIN_EFFECTIVE, TOP_STACKS } from '../scripts/lib/tp-invariance-stacks.mts'
import {
  empiricalTransform,
  EMPIRICAL_TRANSFORMS,
} from '../scripts/lib/tp-invariance-transforms-empirical.mts'
import {
  pairwiseCombos,
  TRANSFORM_AXES,
  WIRE_TRANSFORMS,
  type WireTransform,
} from '../scripts/lib/tp-invariance-transforms.mts'
import { createCleanTwinPool } from '../scripts/lib/clean-twin-worker-pool.mts'
import { main } from '../scripts/kernel-tp-invariance-fuzzer.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  corpusCase,
  miniCheckout,
  REPLAY_TP,
  SEALER_CASE,
} from './helpers/tp-invariance-checkout.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts')
const BASELINE = join(ROOT, 'scripts/tp-invariance-baseline.json')
const tmp = mkdtempSync(join(tmpdir(), 'tp-invariance-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

/** The benign background-traffic transforms (added exchanges only). */
const NOISE_TAGS = ['T23', 'T24', 'T25', 'T26'] as const

/** The CLI as a process of its own. */
const runCli = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: ROOT, timeout: 30_000 })
/** The pool of the runs in this process; none of them submits a job, so it starts no thread. */
const pool = createCleanTwinPool(1)
after(() => pool.close())
/** The CLI's `main` in this process. */
const runHere = (args: readonly string[]) =>
  runCliInProcess(argv => main(argv, pool), args, { cwd: ROOT })

/** The parity corpus, walked once for both entry-builder tests (which only read it; edits go through a clone). */
const corpus = loadCorpus(ROOT)

test('registry: >= 40 unique single transforms across all 6 axes; the pairwise matrix is deterministic and cross-axis', () => {
  assert.ok(WIRE_TRANSFORMS.length >= 68, `only ${WIRE_TRANSFORMS.length} transforms registered`)
  const tags = EMPIRICAL_TRANSFORMS.map(t => t.id.split('.')[1]!.slice(0, 3))
  assert.deepEqual(
    tags,
    Array.from({ length: 26 }, (_, i) => `T${String(i + 1).padStart(2, '0')}`),
  )
  for (const t of EMPIRICAL_TRANSFORMS)
    assert.ok(WIRE_TRANSFORMS.includes(t), `${t.id} unregistered`)
  assert.equal(TOP_STACKS.length, 10)
  assert.equal(new Set(TOP_STACKS.map(s => s.id)).size, 10, 'duplicate stack id')
  for (const st of TOP_STACKS) assert.ok(st.steps.length >= STACK_MIN_EFFECTIVE, st.id)
  assert.equal(
    new Set(WIRE_TRANSFORMS.map(t => t.id)).size,
    WIRE_TRANSFORMS.length,
    'duplicate transform id',
  )
  for (const axis of TRANSFORM_AXES)
    assert.ok(
      WIRE_TRANSFORMS.filter(t => t.axis === axis).length >= 5,
      `axis ${axis} has < 5 transforms`,
    )
  const a = pairwiseCombos(WIRE_TRANSFORMS, SAMPLER.combos)
  const b = pairwiseCombos(WIRE_TRANSFORMS, SAMPLER.combos)
  assert.deepEqual(
    a.map(p => p.id),
    b.map(p => p.id),
  )
  assert.ok(a.length >= 400 && a.length <= 600, `combo matrix size ${a.length} outside 400..600`)
  assert.equal(new Set(a.map(p => p.id)).size, a.length)
  for (const p of a)
    assert.notEqual(p.transforms[0].axis, p.transforms[1].axis, `${p.id} pairs one axis`)
})

test('real process: corpus replay exits 0 with zero new mirror-decoy FP, zero regressions, < 5s, and a death-map', async t => {
  const json = join(tmp, 'report.json')
  const md = join(tmp, 'death-map.md')
  const res = await runCli(t, ['--json', json, '--death-map', md])
  assert.equal(res.status, 0, res.stderr)
  assert.match(
    res.stderr,
    /mirrorDecoyFp=0 regressions=0 healed=0 unbaselined=0 fpIdentityMisses=0 /,
  )
  const report = JSON.parse(readFileSync(json, 'utf8')) as TpInvarianceReport & {
    elapsedMs: number
    cpuMs: number
  }
  assert.equal(report.mirrorDecoyFp, 0, JSON.stringify(report.mirrorDecoyCounterexamples))
  assert.equal(
    report.single.mirrorDecoyFp + report.combo.mirrorDecoyFp + report.stack.mirrorDecoyFp,
    0,
  )
  assert.deepEqual(report.identityMisses, [], 'every fixture replays to its corpus label')
  assert.equal(report.fpIdentityMisses, 0)
  assert.deepEqual(report.baseline.regressions, [])
  // `<5s` compute budget: whole-process CPU time, pool threads included; asserted only in the perf lane.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'tp-invariance-replay-cpu',
    ms: report.cpuMs,
    budgetMs: 5000,
  })
  assert.ok(report.fixtures.tp > 0 && report.fixtures.fp > 0, 'vacuous fixture discovery')
  assert.ok(
    report.single.tpEvaluated > 0 && report.single.fpEvaluated > 0 && report.combo.tpEvaluated > 0,
    'vacuous run',
  )
  assert.equal(report.stacks, 10)
  assert.ok(report.stack.tpEvaluated > 0 && report.stack.fpEvaluated > 0, 'vacuous stack run')
  assert.equal(report.stack.mirrorDecoyFp, 0)
  for (const tr of EMPIRICAL_TRANSFORMS.filter(x => x.id.includes('T01-') || x.id.includes('T16-')))
    assert.ok(
      report.cells.some(c => c.transformKey === tr.id),
      `${tr.id} never ran on the corpus`,
    )
  for (const tag of NOISE_TAGS)
    for (const side of ['tp', 'fp'])
      assert.ok(
        report.cells.some(
          c =>
            c.kind === 'single' && c.side === side && c.transformKey === empiricalTransform(tag).id,
        ),
        `${tag} never ran on a ${side} fixture`,
      )
  const baseline = parseBaseline(JSON.parse(readFileSync(BASELINE, 'utf8')) as unknown)
  assert.match(res.stdout, /# TP-Invariance FN Death-Map/)
  assert.equal(readFileSync(md, 'utf8').trim(), res.stdout.trim())
  // Ratchet against the real run: re-recording a dropped TP cell as surviving must surface as a refused regression.
  const drop = report.cells.find(c => c.side === 'tp' && !c.confirmed)
  if (drop !== undefined) {
    const run: FuzzRun = { ...report, cells: report.cells }
    const forged: TpInvarianceBaseline = {
      ...baseline,
      fn: baseline.fn.filter(k => k !== drop.cell),
      ok: [...baseline.ok, drop.cell],
    }
    const diff = diffBaseline(run, forged)
    assert.deepEqual(
      diff.regressions.map(c => c.cell),
      [drop.cell],
    )
    assert.throws(() => nextBaseline(run, diff), /TP regression/)
  }
})

test('real process: usage errors and a missing baseline fail closed with exit 2', async t => {
  const [bogus, exhaustiveUpdate, missing] = await Promise.all([
    runCli(t, ['--bogus']),
    runHere(['--exhaustive', '--update-baseline']),
    runHere(['--baseline', join(tmp, 'absent.json')]),
  ])
  assert.equal(bogus.status, 2)
  assert.equal(exhaustiveUpdate.status, 2)
  assert.equal(missing.status, 2)
  assert.match(missing.stderr, /baseline .* is missing/)
})

// ---------------------------------------------------------------- synthetic FP injection (fail closed)
const syntheticCase = (id: string, side: 'tp' | 'fp'): CorpusCase => ({
  id,
  side,
  archetype: 'synthetic-archetype',
  canonicalLabel: {},
  paths: { composite: true },
  expected: { confirmed: side === 'tp' },
  personas: [
    {
      handle: 'a',
      roleLabel: 'member',
      role: 'member',
      tenant: 't1',
      auth: 'bearer',
      headerName: 'Authorization',
      headerValue: 'Bearer x',
    },
  ],
  exchanges: [
    {
      id: 'prb',
      arm: 'probe',
      method: 'GET',
      pathAndQuery: '/items/4242',
      persona: 'a',
      status: 200,
      mediaType: 'application/json',
      responseHeaders: { 'content-type': 'application/json' },
      body: '{"id":4242,"tenant":"t2"}',
    },
  ],
  composite: { chainId: id, terminalVulnClass: 'bola', claimedDelta: 'synthetic', singleHop: true },
})
const fixtureOf = (c: CorpusCase): Fixture => ({
  id: c.id,
  side: c.side === 'tp' ? 'tp' : 'fp',
  family: 'bola',
  json: JSON.stringify(c),
  source: c,
})

test('synthetic FP injection: a confirming transformed clean twin fails closed as a mirror-decoy FP', () => {
  const tp = syntheticCase('synthetic-tp', 'tp')
  const fp = syntheticCase('synthetic-fp', 'fp')
  const original = JSON.stringify(fp)
  // Mutated-kernel stand-in: rejects the untransformed clean twin, confirms every transformed one.
  const broken: Evaluate = c => ({
    confirmed: c.side === 'tp' || JSON.stringify(c) !== original,
    reason: 'synthetic',
  })
  const run = runFuzz([fixtureOf(tp), fixtureOf(fp)], broken, {
    combos: true,
    exhaustive: false,
    seed: GATE_SEED,
  })
  const empty: TpInvarianceBaseline = { schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok: [] }
  const report = buildReport(run, diffBaseline(run, empty))
  assert.ok(report.mirrorDecoyFp > 0, 'injected FP not detected')
  assert.equal(
    report.single.mirrorDecoyFp + report.combo.mirrorDecoyFp + report.stack.mirrorDecoyFp,
    report.mirrorDecoyFp,
  )
  assert.ok(
    report.mirrorDecoyCounterexamples.every(c => c.fixtureId === 'synthetic-fp' && c.confirmed),
  )
  assert.match(
    renderDeathMap(report, 15),
    new RegExp(`mirrorDecoyFp = ${report.mirrorDecoyFp}\\*\\*`),
  )
  // A sound evaluator over the same fixtures has zero FP, and the untransformed identity gate stays silent.
  const sound: Evaluate = c => ({
    confirmed: c.side === 'tp',
    reason: c.side === 'tp' ? 'confirmed' : 'synthetic/reject',
  })
  const clean = runFuzz([fixtureOf(tp), fixtureOf(fp)], sound, {
    combos: true,
    exhaustive: false,
    seed: GATE_SEED,
  })
  assert.equal(buildReport(clean, diffBaseline(clean, empty)).mirrorDecoyFp, 0)
  assert.deepEqual(clean.identityMisses, [])
})

// ---------------------------------------------------------------- FP identity misses (fail closed)
test('FP identity miss: a confirming untransformed clean twin is reported even when every transformed replay rejects', () => {
  const tp = syntheticCase('synthetic-tp', 'tp')
  const fp = syntheticCase('synthetic-fp', 'fp')
  const original = JSON.stringify(fp)
  const run = runFuzz(
    [fixtureOf(tp), fixtureOf(fp)],
    c => ({ confirmed: c.side === 'tp' || JSON.stringify(c) === original, reason: 'synthetic' }),
    { combos: false, exhaustive: false, seed: GATE_SEED },
  )
  assert.deepEqual(run.identityMisses, [
    { id: 'synthetic-fp', side: 'fp', confirmed: true, reason: 'synthetic' },
  ])
  assert.ok(run.cells.length > 0 && run.cells.every(c => c.side === 'tp'), 'a miss is never fuzzed')
  const report = buildReport(run, diffBaseline(run, null))
  assert.deepEqual([report.fpIdentityMisses, report.mirrorDecoyFp], [1, 0])
})

/** A recorded cross-tenant read as a cassette: `served` confirms, `refused` is its clean twin (the prober got a `403`). */
const cassette = (caseId: string, isDecoy: boolean, probe: 'served' | 'refused') => ({
  ...{ schema: 'proof_gt_cassette_v1', caseId, app: 'app-alpha', findingId: 'finding-1', isDecoy },
  ...{ vulnClass: 'bola', oracleId: 'tenancy_canary' },
  snapshot: sanitizeKernelInputSnapshot(
    tenancySnapshot(probe === 'served' ? {} : { probeStatus: 403 }),
  ),
})

test('real process: a confirming untransformed clean twin exits 1 with FP_IDENTITY_MISS', async t => {
  const path = join(tmp, 'identity-miss.jsonl')
  const lonePath = join(tmp, 'identity-miss-lone.jsonl')
  const records = [
    cassette('read-tp', false, 'served'),
    cassette('read-twin', true, 'refused'),
    cassette('read-confirming-twin', true, 'served'),
  ]
  writeFileSync(path, `${records.map(r => JSON.stringify(r)).join('\n')}\n`)
  writeFileSync(lonePath, `${JSON.stringify(records[2])}\n`)
  const [res, lone] = await Promise.all([
    runCli(t, ['--cassettes', path, '--no-combos']),
    runHere(['--cassettes', lonePath, '--no-combos']),
  ])
  assert.equal(res.status, 1, res.stderr)
  // A cassette's case id names its recorded app: stderr carries only the hashed alias.
  assert.match(res.stderr, /^FP_IDENTITY_MISS .*"cassette-[0-9a-f]{12}"/m)
  assert.doesNotMatch(res.stderr, /read-confirming-twin/)
  assert.match(res.stderr, / mirrorDecoyFp=0 .* fpIdentityMisses=1 /)
  // With no other fixture the run is also vacuous: the false positive still decides the exit code.
  assert.equal(lone.status, 1)
})

// ---------------------------------------------------------------- --update-baseline fails closed
const HUM = 'return { applied: true, mutated: subject }'
const NOT_A_CAPSULE = `{ applied: true, mutated: { kind: 'oracle_input', oracle: 'x', input: {} } }`

test('real process: --update-baseline writes a complete run, then refuses a regression against it', async () => {
  const mini = miniCheckout(tmp, 'update-ok', HUM)
  const wrote = await mini.update()
  assert.equal(wrote.status, 0, wrote.stderr)
  const { fn, ok } = parseBaseline(JSON.parse(readFileSync(mini.baseline, 'utf8')) as unknown)
  assert.ok(ok.some(c => c.startsWith(`noise.hum::${SEALER_CASE}#`)))
  assert.ok(fn.length > 0, 'the fixture has a dropped cell to forge as surviving')
  const refused = await mini.update([...ok, fn[0]!])
  assert.equal(refused.status, 1, refused.stderr)
  assert.match(refused.stderr, /baseline not written: refusing to record 1 TP regression/)
  assert.ok(refused.unchanged)
})

test('real process: --update-baseline refuses an INCOMPLETE or idle noise lane with exit 2', async () => {
  const cases = [
    ['unjudged', `return ${NOT_A_CAPSULE}`, /^INCOMPLETE \{"cell":"noise\.hum::/m],
    // The gate draws one capsule per side (two calls): only the exhaustive lane meets the broken mutants.
    [
      'unjudged-exhaustive',
      `return calls > 2 ? ${NOT_A_CAPSULE} : { applied: true, mutated: subject }`,
      /^INCOMPLETE \{"cell":"noise\.hum::/m,
    ],
    [
      'idle',
      `return { applied: false, reason: 'never' }`,
      /VACUOUS noise mutator\(s\) \[hum\] realized no capsule/,
    ],
  ] as const
  await Promise.all(
    cases.map(async ([name, mutate, shown]) => {
      const res = await miniCheckout(tmp, name, mutate).update()
      assert.equal(res.status, 2, `${name}: ${res.stderr}`)
      assert.match(res.stderr, shown, name)
      assert.match(res.stderr, /baseline not written: incomplete run: \d+ noise mut/, name)
      assert.ok(res.unchanged, name)
      const gateUnjudged = / noise_unjudged=(\d+) /.exec(res.stderr)?.[1]
      assert.equal(gateUnjudged === '0', name !== 'unjudged', name)
    }),
  )
})

test('real process: --update-baseline refuses a confirming clean twin with exit 1, even under --fail-on-fp=false', async () => {
  const relabeled: CorpusCase = {
    ...corpusCase(REPLAY_TP),
    id: 'confirming-twin',
    side: 'fp',
    expected: { confirmed: false },
  }
  const identity = miniCheckout(tmp, 'identity-fp', HUM, [relabeled])
  // Every mutant is the first drawn capsule (the confirming one), so a clean twin's mutant confirms.
  const decoy = miniCheckout(tmp, 'decoy-fp', 'return { applied: true, mutated: first }')
  const downgraded = miniCheckout(
    tmp,
    'decoy-fp-downgraded',
    'return { applied: true, mutated: first }',
  )
  const [miss, mirror, reported] = await Promise.all([
    identity.update(),
    decoy.update(),
    downgraded.update([], ['--fail-on-fp=false']),
  ])
  assert.match(miss.stderr, /^FP_IDENTITY_MISS .*"confirming-twin"/m)
  assert.match(miss.stderr, /baseline not written: .*confirming untransformed clean twin/)
  for (const res of [mirror, reported]) {
    assert.match(res.stderr, /^MIRROR_DECOY_FP .*noise\.hum::/m)
    assert.match(res.stderr, /baseline not written: .*mirror-decoy FP/)
  }
  for (const res of [miss, mirror, reported]) {
    assert.equal(res.status, 1, res.stderr)
    assert.ok(res.unchanged)
  }
})

// ---------------------------------------------------------------- shared corpus entry builder
const WIRE_FACTS = ['wireAuthCustody', 'csrfWireBinding', 'binaryUploadCanariesCarried'] as const

test('entry builder: broker wire facts reach the kernel verbatim and replay reproduces the pinned signatures', () => {
  const carriers = corpus.filter(
    c =>
      replayRoute(c) === 'proof_receipt' &&
      c.side !== 'retest' &&
      c.exchanges.some(ex => WIRE_FACTS.some(k => ex[k] !== undefined)),
  )
  const seen = new Set<string>()
  let pinned = 0
  for (const c of carriers) {
    for (const [i, entry] of proofReceiptEntries(c).entries()) {
      const ex = c.exchanges[i]!
      for (const k of WIRE_FACTS) {
        assert.deepEqual(entry[k], ex[k], `${c.id}/${ex.id}: ${k}`)
        if (ex[k] !== undefined) seen.add(k)
      }
      if (ex.wireAuthCustody)
        assert.deepEqual(entry.step.requestHeaders, ex.requestHeaders ?? {}, `${c.id}/${ex.id}`)
    }
    const v = replayCase(c)
    assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.reason}`)
    if (c.side !== 'fp') continue
    const pin = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/pin-signatures', `${c.id}.json`), 'utf8'),
    ) as { signature: string }
    // A case the parity pin replays through a specialized oracle table is pinned to that oracle's signature.
    if (!pin.signature.startsWith('proof_receipt/')) continue
    assert.equal(v.reason, pin.signature, c.id)
    pinned++
  }
  assert.ok(pinned > 0, 'no pinned signature compared')
  assert.deepEqual([...seen].sort(), [...WIRE_FACTS].sort(), 'a wire fact no replayed case carries')
})

test('entry builder: dropping broker custody turns a rejecting corpus twin into a detected FP identity miss', () => {
  const twin = discoverFixtures(corpus).find(
    f => f.id === 'r305-abn-r8-live-atoms-only-no-setcookie-fp',
  )!
  const opts = { combos: false, exhaustive: false, seed: GATE_SEED }
  assert.deepEqual(runFuzz([twin], kernelEvaluate, opts).identityMisses, [])
  const stripped = structuredClone(twin.source)
  for (const ex of stripped.exchanges) delete ex.wireAuthCustody
  assert.deepEqual(runFuzz([fixtureOf(stripped)], kernelEvaluate, opts).identityMisses, [
    { id: twin.id, side: 'fp', confirmed: true, reason: 'confirmed' },
  ])
})

// ---------------------------------------------------------------- empirical transforms on a rich synthetic case
const CANARY = 'kovo_tc_canary0001'
const json = (body: string, extra: Record<string, string> = {}) => ({
  'content-type': 'application/json',
  'content-length': String(Buffer.byteLength(body)),
  ...extra,
})
const rx = (o: Partial<CorpusExchange> & Pick<CorpusExchange, 'id' | 'arm'>): CorpusExchange => ({
  method: 'GET',
  pathAndQuery: '/items/4242',
  persona: 'a',
  status: 200,
  responseHeaders: {},
  ...o,
})
function richCase(): CorpusCase {
  const created = `{"id":4242,"title":"${CANARY}"}`
  const page = `<html><body><p>${CANARY}</p></body></html>`
  const base = syntheticCase('rich-tp', 'tp')
  return {
    ...base,
    canaryValues: [CANARY],
    exchanges: [
      rx({
        id: 'anchor',
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/items',
        status: 201,
        requestJson: { title: CANARY, ownerId: 7 },
        responseHeaders: json(created),
        body: created,
      }),
      rx({
        id: 'anon_read',
        arm: 'control',
        pathAndQuery: '/items/4242?owner_id=7',
        persona: null,
        status: 401,
        responseHeaders: json('{"error":"unauthorized"}'),
        body: '{"error":"unauthorized"}',
      }),
      rx({
        id: 'anon_write',
        arm: 'control',
        method: 'PATCH',
        persona: null,
        status: 403,
        requestJson: 'title=x',
        requestHeaders: { 'Content-Length': '7' },
        responseHeaders: json('{"error":"forbidden"}', { 'transfer-encoding': 'chunked' }),
        body: '{"error":"forbidden"}',
      }),
      rx({
        id: 'prb',
        arm: 'probe',
        responseHeaders: { 'content-type': 'text/html', 'content-length': String(page.length) },
        body: page,
      }),
      rx({
        id: 'prb_redirect',
        arm: 'probe',
        pathAndQuery: '/go',
        status: 302,
        responseHeaders: { location: 'https://evil.example/landing' },
        body: '',
      }),
    ],
  }
}
const apply = (tr: WireTransform): CorpusCase => {
  const out = applyToFixture(fixtureOf(richCase()), [tr])
  assert.ok(out !== null, `${tr.id} rewrote nothing`)
  return out
}
const exOf = (c: CorpusCase, id: string): CorpusExchange => c.exchanges.find(e => e.id === id)!
const header = (h: Record<string, string> | undefined, name: string): string | undefined =>
  Object.entries(h ?? {}).find(([k]) => k.toLowerCase() === name)?.[1]

test('empirical transforms: every T01-T26 rewrites the rich case and keeps recorded host order', () => {
  const ids = richCase().exchanges.map(e => e.id)
  for (const tr of EMPIRICAL_TRANSFORMS) {
    const out = apply(tr)
    assert.deepEqual(
      out.exchanges.map(e => e.id).filter(id => ids.includes(id)),
      ids,
      `${tr.id} reordered recorded exchanges`,
    )
  }
})

test('empirical transforms: documented wire shapes (denial grammars, slashless Location, multipart, CT lie)', () => {
  const t01 = exOf(apply(empiricalTransform('T01')), 'anon_read')
  assert.equal(t01.status, 302)
  assert.equal(
    header(t01.responseHeaders, 'location'),
    '/login/?next=%2Fitems%2F4242%3Fowner_id%3D7',
  )
  assert.equal(t01.body, '')
  const t03 = apply(empiricalTransform('T03'))
  const hop = t03.exchanges.at(-1)!
  assert.deepEqual(
    [hop.method, hop.pathAndQuery, hop.persona, hop.arm, hop.status],
    ['GET', '/login/', null, 'control', 200],
  )
  assert.match(hop.body ?? '', /type="password"/)
  assert.ok(!(hop.body ?? '').includes(CANARY), 'the login hop never carries the canary')
  const t05 = apply(empiricalTransform('T05'))
  assert.equal(exOf(t05, 'anon_read').body, '{"success":false,"message":"Access Denied"}')
  assert.equal(exOf(t05, 'anon_write').status, 403, 'T05 rewrites read controls only')
  const t06 = exOf(apply(empiricalTransform('T06')), 'anon_read')
  assert.equal(header(t06.responseHeaders, 'content-type'), undefined)
  const loc = header(
    exOf(apply(empiricalTransform('T07')), 'prb_redirect').responseHeaders,
    'location',
  )
  assert.ok(
    loc === 'https:evil.example/landing' || loc === 'https:/evil.example/landing',
    String(loc),
  )
  const t08 = exOf(apply(empiricalTransform('T08')), 'anchor')
  assert.equal(t08.requestJson, `--part name="title"\r\n${CANARY}\r\n--part name="ownerId"\r\n7`)
  assert.equal(header(t08.requestHeaders, 'content-type'), undefined)
  const t09 = JSON.parse(exOf(apply(empiricalTransform('T09')), 'anchor').body!) as unknown
  assert.deepEqual(t09, { data: { type: 'items', id: '4242', attributes: { title: CANARY } } })
  assert.match(exOf(apply(empiricalTransform('T10')), 'anchor').body!, /"id":"4242"/)
  assert.match(
    exOf(apply(empiricalTransform('T11')), 'anchor').body!,
    new RegExp(`"Restricted notes ${CANARY}"`),
  )
  const t12 = exOf(apply(empiricalTransform('T12')), 'prb')
  assert.ok(t12.body!.startsWith('$("#r").html(') && t12.body!.includes('<\\/p>'), String(t12.body))
  assert.equal(header(t12.responseHeaders, 'content-type'), 'text/javascript')
  const t17 = exOf(apply(empiricalTransform('T17')), 'anon_write')
  assert.deepEqual([t17.method, t17.requestJson], ['POST', '_method=PATCH&title=x'])
  const t18 = apply(empiricalTransform('T18'))
  assert.equal(exOf(t18, 'anon_write').requestJson, 'model%5Btitle%5D=x')
  assert.equal(exOf(t18, 'anon_read').pathAndQuery, '/items/4242?filter%5Bowner_id%5D=7')
  const t22 = exOf(apply(empiricalTransform('T22')), 'prb')
  assert.equal(header(t22.responseHeaders, 'content-type'), 'image/webp')
  assert.equal(t22.body, exOf(richCase(), 'prb').body, 'T22 keeps the body bytes')
})

test('T17 method override: a target follows the request it names, so a verb kept by a JSON probe is kept in the target', () => {
  const { composite, ...rest } = syntheticCase('override', 'tp')
  const write = (id: string, arm: CorpusExchange['arm'], requestJson: unknown): CorpusExchange =>
    rx({ id, arm, method: 'PATCH', requestJson })
  const target = { targetMethod: 'PATCH', targetPathAndQuery: '/items/4242' }
  const receipt = (probeBody: unknown): CorpusCase => ({
    ...rest,
    paths: { proofReceipt: true },
    proofReceipt: { ...target },
    exchanges: [write('ctl', 'control', 'title=x'), write('prb', 'probe', probeBody)],
  })
  const t17 = empiricalTransform('T17')
  const json = applyToFixture(fixtureOf(receipt({ title: 'x' })), [t17])!
  assert.deepEqual([exOf(json, 'ctl').method, exOf(json, 'prb').method], ['POST', 'PATCH'])
  assert.deepEqual(json.proofReceipt, target)
  const form = applyToFixture(fixtureOf(receipt('title=x')), [t17])!
  assert.deepEqual(form.proofReceipt, { ...target, targetMethod: 'POST' })
  const hop: CorpusCase = {
    ...receipt('title=x'),
    composite: { ...composite!, hop1TargetOverride: { method: 'PATCH' } },
  }
  const out = applyToFixture(fixtureOf(hop), [t17])!
  assert.equal(out.composite!.hop1TargetOverride!.method, 'POST')
})

test('noise transforms T23-T26 add exactly one canary-free exchange and leave every recorded exchange untouched', () => {
  const recorded = richCase().exchanges
  const added = (tag: string) => {
    const out = apply(empiricalTransform(tag))
    const extra = out.exchanges.filter(e => !recorded.some(r => r.id === e.id))
    assert.equal(extra.length, 1, tag)
    assert.deepEqual(
      out.exchanges.filter(e => e !== extra[0]),
      recorded,
      `${tag} rewrote a recorded exchange`,
    )
    const ex = extra[0]!
    assert.equal(ex.arm, 'setup', `${tag}: noise is never a control or the probe`)
    assert.ok(!JSON.stringify(ex).includes(CANARY), `${tag} carries the canary`)
    assert.ok(!JSON.stringify(ex).includes('4242'), `${tag} names the probed object`)
    assert.equal(ex.emittedCapabilities ?? ex.consumedCapabilities, undefined, tag)
    // An implicit "last exchange" claim keeps naming the recorded terminal, never the noise.
    assert.equal(out.composite!.terminalExchangeId, tag === 'T23' ? undefined : 'prb_redirect')
    return { ex, at: out.exchanges.indexOf(ex) }
  }
  const meta = added('T23')
  assert.equal(meta.at, 0, 'the metadata read precedes the recorded transcript')
  assert.deepEqual(
    [meta.ex.method, meta.ex.pathAndQuery, meta.ex.persona, meta.ex.status],
    ['GET', '/api/v1/roles/3/permissions', 'a', 200],
  )
  const lost = added('T24')
  assert.deepEqual([lost.at, lost.ex.status, lost.ex.persona], [recorded.length, 404, null])
  assert.match(header(lost.ex.responseHeaders, 'content-type') ?? '', /^text\/html/)
  assert.ok(header(lost.ex.responseHeaders, 'set-cookie'))
  const write = added('T25')
  assert.deepEqual([write.at, write.ex.method, write.ex.status], [recorded.length, 'POST', 200])
  const sibling = added('T26')
  assert.deepEqual(
    [sibling.at, sibling.ex.method, sibling.ex.status],
    [recorded.length, 'GET', 200],
  )
  assert.match(sibling.ex.pathAndQuery, /^\/items\/\d+$/)
})

test('noise transforms stamp host order around the recorded stamps and pin an implicit proof target', () => {
  const stamped = richCase()
  stamped.exchanges = stamped.exchanges.map((e, i) => ({
    ...e,
    hostSeq: 10 + i,
    startedAtOffsetMs: 100 * i,
    endedAtOffsetMs: 100 * i + 40,
  }))
  for (const tag of NOISE_TAGS) {
    const out = applyToFixture(fixtureOf(stamped), [empiricalTransform(tag)])!
    for (const f of ['hostSeq', 'startedAtOffsetMs', 'endedAtOffsetMs'] as const) {
      const stamps = out.exchanges.map(e => e[f]!)
      assert.deepEqual(
        stamps,
        [...new Set(stamps)].sort((a, b) => a - b),
        `${tag} ${f}`,
      )
    }
  }
  const { composite: _composite, ...rest } = richCase()
  const receipt: CorpusCase = {
    ...rest,
    paths: { proofReceipt: true },
    proofReceipt: {},
    exchanges: [exOf(richCase(), 'anchor')],
  }
  const out = applyToFixture(fixtureOf(receipt), [empiricalTransform('T25')])!
  assert.deepEqual(out.proofReceipt, { targetMethod: 'POST', targetPathAndQuery: '/items' })
})

test('Content-Length conservation: rewritten bodies are recomputed, chunked ones dropped, untouched ones kept', () => {
  const t12 = apply(empiricalTransform('T12'))
  const prb = exOf(t12, 'prb')
  assert.equal(header(prb.responseHeaders, 'content-length'), String(Buffer.byteLength(prb.body!)))
  assert.equal(
    header(exOf(t12, 'anchor').responseHeaders, 'content-length'),
    header(exOf(richCase(), 'anchor').responseHeaders, 'content-length'),
  )
  const t06 = apply(empiricalTransform('T06'))
  const read = exOf(t06, 'anon_read')
  assert.equal(
    header(read.responseHeaders, 'content-length'),
    String(Buffer.byteLength(read.body!)),
  )
  assert.equal(header(exOf(t06, 'anon_write').responseHeaders, 'content-length'), undefined)
  const t19 = exOf(apply(empiricalTransform('T19')), 'anon_write')
  assert.equal(
    header(t19.requestHeaders, 'content-length'),
    String(Buffer.byteLength('[redacted]&title=x')),
  )
})

test('host order: a transform that permutes recorded exchanges fails closed', () => {
  const permute: WireTransform = {
    id: 'path_routing.permute',
    axis: 'path_routing',
    rewrite: c => void c.exchanges.reverse(),
  }
  assert.throws(
    () => applyToFixture(fixtureOf(richCase()), [permute]),
    /permuted the recorded host order/,
  )
})

test('top-10 stacks: lenient chains apply when >= 2 layers rewrite; a single-layer hit is not applicable', () => {
  const f = fixtureOf(richCase())
  const applied = TOP_STACKS.filter(st => applyStack(f, st) !== null).map(st => st.id)
  assert.ok(applied.length >= 8, `only ${applied.join(', ')} applied`)
  const lone = { id: 'stack.lone', steps: [empiricalTransform('T22'), empiricalTransform('T07')] }
  const bare = fixtureOf({ ...richCase(), exchanges: [exOf(richCase(), 'prb')] })
  assert.equal(applyStack(bare, lone), null)
})

// ---------------------------------------------------------------- --cassettes real process
test('real process: --cassettes fuzzes a confirmed TP + rejecting clean twin through the write-back view', async () => {
  const path = join(tmp, 'pair.jsonl')
  const records = [cassette('read-tp', false, 'served'), cassette('read-twin', true, 'refused')]
  writeFileSync(path, `${records.map(r => JSON.stringify(r)).join('\n')}\n`)
  const json = join(tmp, 'cassette-report.json')
  const [res, update, absent] = await Promise.all([
    runHere(['--cassettes', path, '--json', json]),
    runHere(['--cassettes', path, '--update-baseline']),
    runHere(['--cassettes', join(tmp, 'absent.jsonl')]),
  ])
  assert.equal(res.status, 0, res.stderr)
  const report = JSON.parse(readFileSync(json, 'utf8')) as TpInvarianceReport
  assert.deepEqual(report.fixtures, { tp: 1, fp: 1 })
  assert.equal(report.mirrorDecoyFp, 0, JSON.stringify(report.mirrorDecoyCounterexamples))
  assert.ok(report.single.tpEvaluated > 0 && report.single.fpEvaluated > 0, 'vacuous cassette run')
  assert.ok(report.cells.every(c => c.family === 'tenancy_canary'))
  // A routing transform rewrites the whole round alike, so the recorded read still confirms.
  for (const key of [
    'path_routing.locale-prefix',
    'path_routing.api-version-prefix',
    'path_routing.mixed-case-static-segments',
  ]) {
    const cell = report.cells.find(
      c => c.kind === 'single' && c.transformKey === key && c.side === 'tp',
    )
    assert.equal(cell?.reason, 'confirmed', key)
  }
  assert.equal(update.status, 2)
  assert.equal(absent.status, 2)
})

// ---------------------------------------------------------------- transform symmetry (TP survival stream 2)
const transformById = (id: string): WireTransform => WIRE_TRANSFORMS.find(t => t.id === id)!

test('routing transforms rewrite host-bound route refs with the wire (premise keeps naming the transformed route)', () => {
  const c: CorpusCase = {
    ...syntheticCase('route-refs', 'tp'),
    routeRefs: {
      opId: 'PATCH /items/:id',
      'policyPremise.pathPattern': '/items/:id',
      'policyPremise.operationRef': 'POST /rpc#gql:op',
      'policyPremise.operationKey': 'not-a-route',
    },
  }
  const out = applyToFixture(fixtureOf(c), [transformById('path_routing.locale-prefix')])!
  assert.equal(exOf(out, 'prb').pathAndQuery, '/zh-CN/items/4242')
  assert.deepEqual(out.routeRefs, {
    opId: 'PATCH /zh-CN/items/:id',
    'policyPremise.pathPattern': '/zh-CN/items/:id',
    'policyPremise.operationRef': 'POST /zh-CN/rpc#gql:op',
    'policyPremise.operationKey': 'not-a-route',
  })
})

test('multi-cookie-header extends a recorded cookie line and never invents one on a scrubbed custody plane', () => {
  const persona = (handle: string, headerValue: string): CorpusCase['personas'][number] => ({
    handle,
    roleLabel: 'member',
    role: 'member',
    tenant: 't1',
    auth: 'cookie',
    headerName: 'cookie',
    headerValue,
  })
  const ex = (id: string, who: string, requestHeaders: Record<string, string>): CorpusExchange => ({
    id,
    arm: id === 'prb' ? 'probe' : 'setup',
    method: 'GET',
    pathAndQuery: '/items/4242',
    persona: who,
    status: 200,
    responseHeaders: {},
    requestHeaders,
  })
  const scrubbed: CorpusCase = {
    ...syntheticCase('scrubbed-custody', 'tp'),
    personas: [persona('a', ''), persona('b', '')],
    exchanges: [ex('own', 'b', {}), ex('prb', 'a', {})],
  }
  assert.equal(
    applyToFixture(fixtureOf(scrubbed), [transformById('session_status.multi-cookie-header')]),
    null,
  )
  // Broker custody scrubs the persona line per exchange, even when the vault value is known.
  const held: CorpusCase = {
    ...scrubbed,
    personas: [persona('a', 'sid=a1'), persona('b', 'sid=b2')],
    exchanges: scrubbed.exchanges.map(e => ({
      ...e,
      wireAuthCustody: {
        wireCredentialAtoms: [],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'unbound' },
      },
    })),
  }
  assert.equal(
    applyToFixture(fixtureOf(held), [transformById('session_status.multi-cookie-header')]),
    null,
  )
  const recorded: CorpusCase = {
    ...scrubbed,
    personas: [persona('a', 'sid=a1'), persona('b', '')],
    exchanges: [ex('own', 'b', { Cookie: 'sid=b2' }), ex('prb', 'a', {})],
  }
  const out = applyToFixture(fixtureOf(recorded), [
    transformById('session_status.multi-cookie-header'),
  ])!
  assert.equal(
    header(exOf(out, 'own').requestHeaders, 'cookie'),
    'csrftoken=c5rf; sid=b2; theme=dark',
  )
  assert.equal(
    header(exOf(out, 'prb').requestHeaders, 'cookie'),
    'csrftoken=c5rf; sid=a1; theme=dark',
  )
})
