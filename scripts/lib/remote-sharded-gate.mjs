/**
 * remote-sharded-gate: pure sharding primitives behind the merge-gate K-node sharded remote gate
 * (`remote-sharded-gate.mts`, the one sharded-gate transport):
 *   - `planGateShards`: the authoritative fast-test inventory (`run-fast-tests.sh --check-only --json --shard k/N`)
 *     for 1/1 and every k/N shard, with `verifyExactCover` proving the shard lists an exact disjoint cover;
 *   - `aggregateGateShards` / `parseGateShardOutput`: fail-closed per-shard verdict / marker / file-count merge
 *     (every shard must exit 0, print `worker-gate: PASS`, carry its shard marker and run exactly its planned
 *     file count with 0 unlisted failures / 0 stale quarantine).
 */
import { spawnSync } from 'node:child_process'

const VERDICT_RE = /^worker-gate: (PASS|FAIL) \(\d+s\)\s*$/gm
const SHARD_MARK_RE = /^worker-gate shard: ((?:0|[1-9][0-9]*)\/[1-9][0-9]*)\b/m
/** worker-gate.sh `phase_summary` lines: FAILED_PHASES= (real FAILs) + ABORTED_PHASES= / INFRA_PHASES= (collateral). */
const PHASE_LINES_RE = /^worker-gate: ((?:FAILED|ABORTED|INFRA)_PHASES=.*\S)\s*$/gm
const SUMMARY_RE =
  /Fast-test summary[^:\n]*: (\d+)\/(\d+) files passed, (\d+) failed \((\d+)\/(\d+) cases passed, (\d+) unlisted fail, (\d+) quarantined fail/g
const STALE_RE = /^Stale quarantine entries \((\d+)/gm

/** Exact disjoint cover check: union(shards) == all and every file lands in exactly one shard. */
export function verifyExactCover(allFiles, shardLists) {
  const all = new Set(allFiles)
  const seen = new Map()
  for (const list of shardLists) for (const f of list) seen.set(f, (seen.get(f) ?? 0) + 1)
  const missing = [...all].filter(f => !seen.has(f)).sort()
  const duplicated = [...seen]
    .filter(([, n]) => n > 1)
    .map(([f]) => f)
    .sort()
  const extraneous = [...seen.keys()].filter(f => !all.has(f)).sort()
  const ok = missing.length === 0 && duplicated.length === 0 && extraneous.length === 0
  return { ok, total: all.size, missing, duplicated, extraneous }
}

function runCapture(cmd, args, { cwd, env }) {
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  return {
    code: typeof r.status === 'number' ? r.status : 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
  }
}

/** Authoritative inventory (+ quarantine/orphan validation) for 1/1 and every k/total shard. */
export function planGateShards({ root, total, env = process.env, exec = runCapture }) {
  const inventory = spec => {
    const args = ['scripts/run-fast-tests.sh', '--check-only', '--json', '--shard', spec]
    const r = exec('bash', [...args, '--quarantine', 'tests/QUARANTINE.json'], { cwd: root, env })
    let j = null
    try {
      j = JSON.parse(r.stdout)
    } catch (err) {
      return { error: `inventory ${spec}: unparseable JSON (${err?.message ?? err})` }
    }
    if (r.code !== 0 || j?.ok !== true || !Array.isArray(j.shardFiles)) {
      return { error: `inventory ${spec}: exit ${r.code} ok=${j?.ok}` }
    }
    return { files: j.shardFiles }
  }
  const whole = inventory('1/1')
  if (whole.error) return { ok: false, reason: whole.error }
  const shards = []
  for (let k = 1; k <= total; k++) {
    const s = inventory(`${k}/${total}`)
    if (s.error) return { ok: false, reason: s.error }
    shards.push(s.files)
  }
  return { ok: true, all: whole.files, shards, cover: verifyExactCover(whole.files, shards) }
}

/** Parse one shard child's combined worker-gate output into structured counts. */
export function parseGateShardOutput(text) {
  const out = String(text ?? '')
  const verdicts = [...out.matchAll(VERDICT_RE)]
  const fast = {
    files: 0,
    passedFiles: 0,
    failedFiles: 0,
    cases: 0,
    unlistedFail: 0,
    quarantinedFail: 0,
  }
  let summaries = 0
  for (const m of out.matchAll(SUMMARY_RE)) {
    summaries += 1
    fast.passedFiles += Number(m[1])
    fast.files += Number(m[2])
    fast.failedFiles += Number(m[3])
    fast.cases += Number(m[5])
    fast.unlistedFail += Number(m[6])
    fast.quarantinedFail += Number(m[7])
  }
  let staleQuarantine = 0
  for (const m of out.matchAll(STALE_RE)) staleQuarantine += Number(m[1])
  return {
    verdict: verdicts.length > 0 ? verdicts[verdicts.length - 1][1] : null,
    shard: SHARD_MARK_RE.exec(out)?.[1] ?? null,
    // Non-empty phase lines, e.g. `FAILED_PHASES=typecheck INFRA_PHASES=fast behavioral suites` ('' when none).
    failedPhases: [...out.matchAll(PHASE_LINES_RE)]
      .map(m => m[1])
      .filter(l => !l.endsWith('='))
      .join(' '),
    summaries,
    fast,
    staleQuarantine,
  }
}

/**
 * Fail-closed merge of shard results `{ shard: 'k/N', node, exitCode, output }` against the planned
 * per-shard file counts `expected: { 'k/N': n }`.
 */
export function aggregateGateShards(results, { expected }) {
  const errors = []
  const totals = { files: 0, plannedFiles: 0, failedFiles: 0, unlistedFail: 0, quarantinedFail: 0 }
  totals.staleQuarantine = 0
  const specs = Object.keys(expected ?? {})
  if (results.length !== specs.length || specs.length === 0) {
    errors.push(`ran ${results.length} shard(s), planned ${specs.length}`)
  }
  const shards = results.map(r => {
    const p = parseGateShardOutput(r.output)
    const tag = `shard ${r.shard}@${r.node}`
    const want = expected?.[r.shard]
    if (want === undefined) errors.push(`${tag}: not in the shard plan`)
    if (r.exitCode !== 0) errors.push(`${tag}: exit ${r.exitCode}`)
    if (p.verdict !== 'PASS') errors.push(`${tag}: verdict ${p.verdict ?? 'missing'}`)
    if (p.shard !== r.shard) errors.push(`${tag}: shard marker ${p.shard ?? 'missing'}`)
    if (p.failedPhases) errors.push(`${tag}: ${p.failedPhases}`)
    if (want !== undefined && p.fast.files !== want) {
      errors.push(`${tag}: ran ${p.fast.files} of ${want} planned fast-test file(s)`)
    }
    if (p.fast.failedFiles > 0 || p.fast.unlistedFail > 0) {
      errors.push(
        `${tag}: ${p.fast.failedFiles} failed file(s), ${p.fast.unlistedFail} unlisted fail`,
      )
    }
    if (p.staleQuarantine > 0)
      errors.push(`${tag}: ${p.staleQuarantine} stale quarantine entr(y/ies)`)
    totals.files += p.fast.files
    totals.plannedFiles += want ?? 0
    totals.failedFiles += p.fast.failedFiles
    totals.unlistedFail += p.fast.unlistedFail
    totals.quarantinedFail += p.fast.quarantinedFail
    totals.staleQuarantine += p.staleQuarantine
    return { ...r, parsed: p }
  })
  for (const spec of specs) {
    if (!results.some(r => r.shard === spec)) errors.push(`shard ${spec}: no result`)
  }
  return { ok: errors.length === 0, errors, totals, shards }
}
