#!/usr/bin/env node
/**
 * warm-farm-cassette-replay: `$0`-LLM multi-app warm-farm cassette pack promoter + parallel replay harness.
 *
 *   node scripts/warm-farm-cassette-replay.mjs promote --runs-dir <dir> --pack-dir <dir>
 *        [--targets a,b,...] [--force] [--dry-run]
 *   node scripts/warm-farm-cassette-replay.mjs replay --pack-dir <dir> --farm-dir <dir> [--foundry-dir <dir>]
 *        [--kovo-repo <dir>] [--targets a,b,...] [--concurrency 4] [--out-dir <dir>]
 *        [--out <json>] [--no-reset] [--dry-run]
 *
 * `promote` flattens valid V9 `.jsonl` cassettes into `<pack-dir>/<app>/<rel__path>.jsonl` after
 * the production `hasSecretLeak` scan. `manifest.json` records the source SHA, promotion time,
 * cassette sizes/counts, and read-only `recall-death-map` baselines. Each requested target needs
 * cassettes. `--force` allows replacing an existing pack identified by its manifest.
 *
 * `replay` re-runs every pinned target in parallel (bounded by `--concurrency`) through the warm farm:
 *   `bash <foundry>/scripts/warm-oss-farm.sh scan [--reset] --target <app> [--variant clean]
 *        --farm-dir <dir> [--kovo-repo <dir>] --data-dir <out-dir>/llm/<target> --out-dir <out-dir>/scans/<target>
 *        --env KOVO_ALLOW_LOCAL_MODEL=1`
 *   (`<app>-twin` / `<app>-clean` scan the clean variant of `<app>`; the cassette is one exact file:
 *   `cassettes__<app>.jsonl`, else `<app>.jsonl`, else the target's only file). The cassette is served over
 *   the real `/v1/responses` SSE wire by a per-target Synth-LLM `replayCassettePolicy` listener on
 *   `127.0.0.1:0` (`scripts/lib/warm-farm-llm-replay.ts`): the farm's `scan --dry-run` plan supplies the
 *   `<origin:0>` binding, `--data-dir` is a throwaway `$0` profile source pointing at that listener (no
 *   real key; the retired `KOVO_LLM_CASSETTE_PLAYBACK` is never set), and the listener + data dir are torn
 *   down in `finally`. Zero served turns (`replay_llm_unserved`) or any divergence (`replay_llm_diverged`) fails. The
 *   scan's `kovo.sqlite` is copied to `<out-dir>/<app>/` and measured by `recall-death-map`.
 *   The baseline comparison goes to stdout (Markdown) and `--out` (JSON). `--dry-run` prints the redacted plan.
 *
 * Placement: replay scans run on this machine; each step carries the pool node its lease is held on (null off the
 * topology). On a pool node every replay scan holds a renewable `warm-farm` peak-RSS lease sized by its target's
 * empirical peak RSS (scripts/lib/warm-farm-placement.mjs `withFarmPeakRssLease`, which records the observed peak)
 * and runs with KOVO_DOCKER_VERIFY_CONCURRENCY <= 4.
 * Exit: 0 pass, 1 regression (clean-twin FP > 0 or unknown, confirmed drop, scan failure, missing
 * replay DB; the scan's last stderr line is reported per target), 2 usage, 3 infra (warm-farm script
 * missing). Output holds counts, codes, and `~`-relative paths. Scratch defaults to `resolveKovoTmpDir()`.
 *
 * Modules (this file stays the CLI, the replay lane and the one import surface; it re-exports their public symbols):
 *   lib/warm-farm-replay-args.mts (usage, argv, paths), lib/warm-farm-replay-promote.mts (discovery, pack, manifest),
 *   lib/warm-farm-replay-score.mts (death-map metrics, baseline comparison, Markdown report).
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { hasSecretLeak } from '../src/server/engine/cassette.ts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { mapBounded, parseFarmPlanOrigin, REPLAY_SCAN_ENV } from './lib/warm-farm-llm-replay.ts'
import { replayDivergenceDetail, spawnBounded, startReplayLlm } from './lib/warm-farm-llm-replay.ts'
import { SQLITE_NAME } from './recall-death-map.mjs'
import { UsageError as DeathMapUsageError } from './recall-death-map.mjs'
import { loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'
import { localPoolNode, scanEnvPairs, withFarmPeakRssLease } from './lib/warm-farm-placement.mjs'
import {
  absDir,
  EXIT,
  expandHome,
  InfraError,
  isCleanTwin,
  isDir,
  parseCli,
  redactPath,
  REPO_ROOT,
  TWIN_SUFFIX_RE,
  USAGE,
  UsageError,
} from './lib/warm-farm-replay-args.mts'
import {
  flatName,
  MANIFEST_NAME,
  PACK_SCHEMA,
  runPromote,
} from './lib/warm-farm-replay-promote.mts'
import { deathMapMetrics, renderDeltaMarkdown, scoreDelta } from './lib/warm-farm-replay-score.mts'

export {
  DEFAULT_CONCURRENCY,
  EXIT,
  InfraError,
  isCleanTwin,
  isCleanTwinTarget,
  MAX_CONCURRENCY,
  parseCli,
  redactPath,
  REPO_ROOT,
  USAGE,
  UsageError,
} from './lib/warm-farm-replay-args.mts'
export {
  discoverCassettes,
  MANIFEST_NAME,
  MAX_CASSETTE_BYTES,
  MAX_CASSETTES_PER_TARGET,
  MAX_WALK_DEPTH,
  PACK_SCHEMA,
  planPromote,
  runPromote,
} from './lib/warm-farm-replay-promote.mts'
export { deathMapMetrics, renderDeltaMarkdown, scoreDelta } from './lib/warm-farm-replay-score.mts'

export const SELF = fileURLToPath(import.meta.url)
export const REPLAY_SCHEMA = 'kovo.warm-farm-cassette-replay/v1'
export const FARM_SCRIPT_REL = join('scripts', 'warm-oss-farm.sh')
/** Finite ceilings (OOM / DoS guards); exceeding one fails loudly, never silently truncates. */
export const SCAN_TIMEOUT_MS = 15 * 60_000 // kovo-cap: physical:WARM_FARM_REPLAY_SCAN_WALL_CLOCK
export const STDOUT_CAP_BYTES = 4 * 1024 * 1024 // kovo-cap: physical:WARM_FARM_REPLAY_STDOUT_BYTES
export const STDERR_TAIL_BYTES = 64 * 1024 // kovo-cap: physical:WARM_FARM_REPLAY_STDERR_TAIL_BYTES

export function readManifest(packDir) {
  const p = join(packDir, MANIFEST_NAME)
  if (!existsSync(p)) throw new UsageError('pack_manifest_missing: run promote first')
  const m = JSON.parse(readFileSync(p, 'utf8'))
  if (m?.schema !== PACK_SCHEMA || !m.targets || typeof m.targets !== 'object')
    throw new UsageError(`pack_manifest_schema_mismatch: expected ${PACK_SCHEMA}`)
  return m
}

/** First existing warm-farm script: --foundry-dir, $KOVO_WARM_FARM_SCRIPT, <repo>/foundry, ~/foundry. */
export function resolveFarmScript(opts, env = process.env) {
  const candidates = opts.foundryDir
    ? [join(opts.foundryDir, FARM_SCRIPT_REL)]
    : [
        ...(env.KOVO_WARM_FARM_SCRIPT ? [absDir(env.KOVO_WARM_FARM_SCRIPT)] : []),
        join(REPO_ROOT, 'foundry', FARM_SCRIPT_REL),
        join(homedir(), 'foundry', FARM_SCRIPT_REL),
      ]
  return { script: candidates.find(c => existsSync(c)) ?? null, candidates }
}

/**
 * The one cassette file Synth-LLM replays for a pinned target (`replayCassettePolicy` takes a single
 * file): `cassettes__<app>.jsonl` (promoted `--record-cassettes` output), else `<app>.jsonl`, else the
 * target's only file.
 */
export function resolvePackCassette(packDir, target, files) {
  const app = target.replace(TWIN_SUFFIX_RE, '')
  const list = Array.isArray(files) ? files : []
  const pick =
    [`cassettes__${app}.jsonl`, `${app}.jsonl`].find(f => list.includes(f)) ??
    (list.length === 1 ? list[0] : null)
  if (!pick) throw new UsageError(`pack_cassette_ambiguous: ${target} (${list.length} files)`)
  const file = join(packDir, target, pick)
  if (!existsSync(file)) throw new UsageError(`pack_cassette_missing: ${target}/${flatName(pick)}`)
  return file
}

/**
 * Exact warm-farm scan argv (only flags `warm-oss-farm.sh scan` accepts; `<app>-twin` -> `--variant clean`).
 * `dataDir` is the throwaway Synth-LLM replay profile source; never `--playback-cassettes`.
 */
export function buildScanArgv(step) {
  const { farmScript, farmDir, kovoRepo, dataDir, scanOutDir, target, reset } = step
  const twin = isCleanTwin(target)
  return [
    'bash',
    farmScript,
    'scan',
    ...(reset ? ['--reset'] : []),
    '--target',
    target.replace(TWIN_SUFFIX_RE, ''),
    ...(twin ? ['--variant', 'clean'] : []),
    '--farm-dir',
    farmDir,
    ...(kovoRepo ? ['--kovo-repo', kovoRepo] : []),
    '--data-dir',
    dataDir,
    '--out-dir',
    scanOutDir,
    ...[...REPLAY_SCAN_ENV, ...(step.envPairs ?? [])].flatMap(kv => ['--env', kv]),
  ]
}

export function planReplay(opts, deps = {}) {
  const env = deps.env ?? process.env
  const manifest = readManifest(opts.packDir)
  const pinned = Object.keys(manifest.targets).sort()
  const targets = opts.targets ?? pinned
  for (const t of targets) {
    if (!pinned.includes(t)) throw new UsageError(`target_not_in_pack: ${t}`)
    if (!isDir(join(opts.packDir, t))) throw new UsageError(`pack_target_dir_missing: ${t}`)
  }
  const outDir =
    opts.outDir ??
    join(
      resolveKovoTmpDir(env, opts.dryRun ? { mkdir: () => {} } : {}),
      'warm-farm-cassette-replay',
      (deps.now ?? (() => new Date()))().toISOString().replace(/[:.]/g, '-'),
    )
  const { script, candidates } = resolveFarmScript(opts, env)
  const farmScript = script ?? candidates[0]
  const [topology, envPairs] = [deps.topology ?? loadWarmFarmTopology({ env }), scanEnvPairs(env)]
  // Replay scans run on THIS machine: each step's node is the pool node its lease is held on (null = unleased).
  const node = localPoolNode(topology, env)
  const steps = targets.map(target => {
    const scanOutDir = join(outDir, 'scans', target)
    const cassette = resolvePackCassette(opts.packDir, target, manifest.targets[target]?.files)
    const dataDir = join(outDir, 'llm', target)
    const argv = buildScanArgv({ ...opts, farmScript, scanOutDir, dataDir, target, envPairs })
    const kind = isCleanTwin(target) ? 'clean_twin' : 'vuln'
    const runDir = join(outDir, target)
    const fallbackDb = join(scanOutDir, 'data', SQLITE_NAME)
    return { target, kind, node, argv, cassette, dataDir, runDir, fallbackDb }
  })
  return {
    manifest,
    farmScript,
    farmScriptFound: script !== null,
    outDir,
    out: opts.out ?? join(outDir, 'replay-delta.json'),
    cwd: opts.kovoRepo ?? REPO_ROOT,
    concurrency: Math.min(opts.concurrency, steps.length),
    topology,
    steps,
  }
}

const DEATH_MAP_ARGV = Object.freeze(['node', 'scripts/recall-death-map.mjs', '--runs-dir'])
/** Secret-free, `~`-relative JSON view of a replay plan (dry-run output). */
export function redactPlan(plan, opts) {
  const r = p => redactPath(p)
  return {
    command: 'replay',
    dryRun: true,
    packDir: r(opts.packDir),
    farmScript: r(plan.farmScript),
    farmScriptFound: plan.farmScriptFound,
    reset: opts.reset,
    concurrency: plan.concurrency,
    cwd: r(plan.cwd),
    outDir: r(plan.outDir),
    out: r(plan.out),
    deathMap: plan.steps.map(s => [...DEATH_MAP_ARGV, r(s.runDir), '--json']),
    steps: plan.steps.map(s => ({
      target: s.target,
      kind: s.kind,
      node: s.node,
      argv: s.argv.map(r),
      llm: { policy: 'replayCassettePolicy', wire: '/v1/responses SSE', cassette: r(s.cassette) },
      runDir: r(s.runDir),
      fallbackDb: r(s.fallbackDb),
      baselineConfirmed: plan.manifest.targets[s.target]?.baseline?.confirmed ?? null,
    })),
  }
}

/** Bounded detached child runner (group SIGKILL on timeout); the caps above stay authoritative here. */
export const defaultExec = (cmd, args, { cwd, env, timeoutMs } = {}) =>
  spawnBounded(cmd, args, {
    cwd,
    env,
    timeoutMs: timeoutMs ?? SCAN_TIMEOUT_MS,
    stdoutCapBytes: STDOUT_CAP_BYTES,
    stderrTailBytes: STDERR_TAIL_BYTES,
  })

const safeAbs = p =>
  typeof p === 'string' && p && !p.split('/').includes('..') ? expandHome(p) : null

/**
 * Last JSON object line of the farm scan's stdout (bare or `WARM_FARM_SCAN {...}`), whitelisted to the
 * replay DB path only: `db`, else `<out_dir>/data/kovo.sqlite`.
 */
export function parseScanDb(stdout) {
  for (const raw of String(stdout ?? '')
    .trim()
    .split('\n')
    .reverse()) {
    const line = raw.trim().replace(/^WARM_FARM_SCAN\s+/, '')
    if (!line.startsWith('{')) continue
    try {
      const j = JSON.parse(line)
      if (!j || typeof j !== 'object' || Array.isArray(j)) continue
      const out = safeAbs(j.out_dir)
      return safeAbs(j.db) ?? (out ? join(out, 'data', SQLITE_NAME) : null)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
    }
  }
  return null
}

/** Last non-empty stderr line, `~`-redacted; dropped (never echoed) when it trips the secret scanner. */
export function lastStderrLine(stderr) {
  const line = String(stderr ?? '')
    .trim()
    .split('\n')
    .pop()
    ?.trim()
  if (!line || hasSecretLeak(line)) return null
  return line.split(homedir()).join('~').slice(0, 240) // kovo-cap: render:lane=stderr-diagnostic
}

/** Farm dry-run (origin) -> Synth-LLM replay listener + `$0` profile source -> scan; listener torn down in `finally`. */
async function replayOne(step, plan, exec, env, startLlm) {
  const execOpts = { cwd: plan.cwd, env, timeoutMs: SCAN_TIMEOUT_MS }
  const fail = (failure, stderr) => ({
    target: step.target,
    failure,
    stderr: lastStderrLine(stderr),
  })
  const dry = await exec(step.argv[0], [...step.argv.slice(1), '--dry-run'], execOpts)
  const origin = dry.code === 0 && !dry.timedOut ? parseFarmPlanOrigin(dry.stdout) : null
  if (!origin) return fail('scan_origin_unresolved', dry.stderr)
  let llm
  try {
    llm = await startLlm({
      cassette: step.cassette,
      origins: [origin],
      dataDir: step.dataDir,
      secrets: [], // the farm script owns the personas: this process never holds their credentials
    })
  } catch (error) {
    return fail('replay_llm_start_failed', String(error?.message ?? error))
  }
  try {
    for (const s of ['', '-wal', '-shm']) rmSync(`${step.fallbackDb}${s}`, { force: true }) // reused --out-dir
    const r = await exec(step.argv[0], step.argv.slice(1), execOpts)
    if (r.timedOut) return fail('scan_timeout', r.stderr)
    if (r.code !== 0) return fail(`scan_exit_${Number(r.code) || 1}`, r.stderr)
    const wire = llm.telemetry()
    if (wire.secretLeaksDetected > 0) return fail('replay_llm_secret_leak', null)
    if (wire.served === 0) return fail('replay_llm_unserved', r.stderr)
    const diverged = replayDivergenceDetail(wire)
    if (diverged) return { ...fail('replay_llm_diverged', diverged), wire }
    const db = [parseScanDb(r.stdout), step.fallbackDb].find(p => p && existsSync(p))
    if (!db) return { target: step.target, failure: 'replay_db_missing', wire }
    mkdirSync(step.runDir, { recursive: true, mode: 0o700 })
    copyFileSync(db, join(step.runDir, SQLITE_NAME))
    return { target: step.target, failure: null, wire }
  } finally {
    await llm.close()
  }
}

export async function runReplay(opts, deps = {}) {
  const write = deps.write ?? (s => process.stdout.write(s))
  const env = deps.env ?? process.env
  const plan = planReplay(opts, deps)
  if (opts.dryRun) {
    write(`${JSON.stringify(redactPlan(plan, opts), null, 2)}\n`)
    return EXIT.PASS
  }
  if (!plan.farmScriptFound)
    throw new InfraError(
      `warm_farm_script_missing: pass --foundry-dir <dir> containing ${FARM_SCRIPT_REL}`,
    )
  mkdirSync(plan.outDir, { recursive: true, mode: 0o700 })
  const exec = deps.exec ?? defaultExec
  const lease = { topology: plan.topology, env, waitMs: SCAN_TIMEOUT_MS, leaseOpts: deps.leaseOpts }
  const results = await mapBounded(plan.steps, plan.concurrency, async step => {
    const run = () => replayOne(step, plan, exec, env, deps.startReplayLlm ?? startReplayLlm)
    // `app` sizes the lease by the target's empirical peak RSS and records the observed peak before release.
    const r = await withFarmPeakRssLease({ ...lease, app: step.target, ...deps.lease }, run)
    return r.placed ? r.value : { target: step.target, failure: `slot_${r.reason}`, stderr: null }
  })
  const llmWire = Object.fromEntries(results.filter(r => r.wire).map(r => [r.target, r.wire]))
  const failed = results.filter(r => r.failure)
  const scanFailures = Object.fromEntries(failed.map(r => [r.target, r.failure]))
  const scanStderr = Object.fromEntries(failed.map(r => [r.target, r.stderr]))
  const after = {}
  for (const step of plan.steps)
    after[step.target] = scanFailures[step.target]
      ? null
      : await (deps.deathMap ?? deathMapMetrics)(step.runDir)
  const score = scoreDelta(plan.manifest, after, scanFailures, scanStderr)
  const report = {
    schema: REPLAY_SCHEMA,
    packSchema: plan.manifest.schema,
    packSourceSha: plan.manifest.sourceSha ?? null,
    replayedAt: (deps.now ?? (() => new Date()))().toISOString(),
    reset: opts.reset,
    concurrency: plan.concurrency,
    llmWire,
    ...score,
  }
  mkdirSync(dirname(plan.out), { recursive: true })
  writeFileSync(plan.out, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
  write(`${renderDeltaMarkdown(score)}\n- json: ${redactPath(plan.out)}\n`)
  return score.exitCode
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const err = deps.stderr ?? (s => process.stderr.write(s))
  try {
    const opts = parseCli(argv)
    return opts.command === 'promote' ? await runPromote(opts, deps) : await runReplay(opts, deps)
  } catch (error) {
    const msg = String(error?.message ?? error).slice(0, 240) // kovo-cap: render:lane=stderr-diagnostic
    if (
      error instanceof UsageError ||
      error instanceof DeathMapUsageError ||
      String(error?.code ?? '').startsWith('ERR_PARSE_ARGS')
    ) {
      err(`warm-farm-cassette-replay: ${msg}\n${USAGE}\n`)
      return EXIT.USAGE
    }
    if (error instanceof InfraError) {
      err(`warm-farm-cassette-replay: ${msg}\n`)
      return EXIT.INFRA
    }
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main().then(code => {
    process.exitCode = code
  })
}
