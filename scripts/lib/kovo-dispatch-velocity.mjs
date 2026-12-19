/**
 * kovo-dispatch velocity primitives (all fail closed):
 *   1. `withSeamContractPreamble` — appends the 9 Golden Architecture tenets, the 8-Rule Opus seam-gate checklist
 *      (rendered from the shared `SEAM_RULES_CONTRACT`), and the validate-locally / never-loop-merge-gates rule to
 *      `implement` briefs
 *      (idempotent via SEAM_CONTRACT_SENTINEL; omitted cleanly when it would exceed the prompt cap).
 *   2. Structured `BLOCKED_OPUS_REVIEW` findings (`extractOpusFindings` / `parseOpusFindingsText`) and the
 *      one-shot repair brief `buildOpusReviewRepairPrompt` consumed by `--auto-repair`.
 *   3. Summary-time exit-42 salvage: `isCleanWorkerCommit` + `verifySalvagedCommit` (tsc + sim-gate run
 *      CONCURRENTLY in a detached scratch worktree; on a pool remote when `local` is disabled, job-done-offload.mts)
 *      -> `salvageSummaryHandoff`. Any doubt keeps the normal 42 handoff; a
 *      salvaged branch still runs EVERY normal pre-merge gate (R3-05, oxfmt, merge-batch / merge-stream).
 * No imports from the other kovo-dispatch-* modules (they import this one; helpers reuse `withScratchWorktree`).
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, join } from 'node:path'
import { HANDOFF_FILENAME } from '../dispatch-worker.mjs'
import { parseHandoffRecord } from './dispatch-outcome.mts'
import {
  NO_IN_SESSION_PREFLIGHT_RULE,
  NO_POLL_LOOP_RULE,
  WORKER_SELF_CHECK_COMMAND,
  WORKER_SELF_CHECK_SCOPE,
} from './worker-self-check-contract.mts'
import {
  citedSeamRuleIds,
  renderSeamReviewerRules,
  renderSeamWorkerRules,
  SEAM_RULE_IDS,
  wrapContractLine,
} from './seam-rules-contract.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { withScratchWorktree } from './with-scratch-worktree.mts'

// --- 1. seam-contract preamble ------------------------------------------------------------------

export const SEAM_CONTRACT_SENTINEL = '<!-- kovo:seam-contract -->'
/**
 * The 9 Golden Architecture tenets (`GOLDEN-ARCH-ENFORCE: b + c`): ONE list rendered into BOTH the implement-worker
 * seam preamble (G-bullets) and the Opus pre-merge reviewer prompt (`GOLDEN_ARCH_REVIEWER_TEXT`), so a worker is never
 * briefed on one architecture and reviewed against another. `ruleId` is the seam rule a breach reports under (the
 * reviewer verdict schema admits only R1-R8); an unknown ID throws at load instead of being dropped.
 */
export const GOLDEN_ARCH_TENETS = Object.freeze(
  [
    {
      title: 'Mission',
      ruleId: 'R6',
      text: '0% false positives with high Critical/High recall; never buy recall with an unattested finding.',
    },
    {
      title: 'Bitter lesson',
      ruleId: 'R2',
      text:
        'universal host primitives + LLM reasoning; no framework-specific workarounds, wordlists, regex extractors, ' +
        'or heuristic tables.',
    },
    {
      title: 'Static type safety & ADTs',
      ruleId: 'R6',
      text:
        'required seam members or discriminated unions with `assertNever`; no optional `?` port/control fields ' +
        'with silent fallbacks.',
    },
    {
      title: 'Wire proof is first-class proof',
      ruleId: 'R6',
      text: 'verdicts rest on recorded wire evidence; fail closed on ambiguity or truncation, never guess.',
    },
    {
      title: 'Host proves, LLM reasons',
      ruleId: 'R5',
      text:
        'the host owns auth custody, wire codecs, prove-host, and the kernel; the LLM owns navigation, ' +
        'ID resolution, and differential input synthesis.',
    },
    {
      title: 'One path, zero cages',
      ruleId: 'R5',
      text:
        'one authoritative path per capability: no dual paths, invented caps, or turn/phase gating ' +
        '(Harness Design Laws).',
    },
    {
      title: 'Pure replayable kernel',
      ruleId: 'R6',
      text: 'the kernel is a pure, deterministic function of recorded evidence: no I/O, clock, randomness, or env reads.',
    },
    {
      title: 'Zero-contention registries',
      ruleId: 'R8',
      text:
        'auto-discover per-item fixtures/pins; registries stay shrink-only or generated, never a hand-edited ' +
        'JSON/switch hub that serializes unrelated lanes (`scripts/check-zero-contention-registries.ts`).',
    },
    {
      title: 'Agent-native, empirically proven DX',
      ruleId: 'R5',
      text:
        'build LLM-facing surfaces (SDK, CLI, rejections, prompts, intake, repo views) on standard training-data ' +
        'idioms (Web Platform, Playwright, POSIX, HAR 1.2) with zero hidden magic on standard APIs; inspect ' +
        'verbatim context windows and blind-test on the target model before shipping.',
    },
  ].map(t => {
    if (!SEAM_RULE_IDS.includes(t.ruleId))
      throw new Error(`golden tenet ${t.title} maps to unknown seam rule ${t.ruleId}`)
    return Object.freeze(t)
  }),
)
const goldenLines = (bullet, indent) =>
  GOLDEN_ARCH_TENETS.flatMap((t, i) =>
    wrapContractLine(bullet(i, t), `${t.title}: ${t.text}`, { indent }),
  )
/**
 * Reviewer block (appended to the Opus rule list): each breach reports under its mapped seam ruleId, and P0
 * stays reserved for concrete breaches the diff introduces so routine refactors are never false-blocked.
 */
export const GOLDEN_ARCH_REVIEWER_TEXT = [
  'GOLDEN ARCHITECTURE TENETS (report a breach under the seam ruleId in brackets; no new rule IDs):',
  ...goldenLines((i, t) => `  G${i + 1} [${t.ruleId}] `, '    '),
  '  Tenet calibration: P0 only for a concrete breach the diff itself introduces and you verified: an unattested',
  '  claim promoted to proof, a new dual path, a heuristic/wordlist regression, kernel I/O or nondeterminism, or an',
  '  optional seam field with a silent fallback. Behavior-preserving refactors, renames, moves, docs, and added',
  '  tests are never tenet findings; a doubtful tenet concern is P1 or nothing.',
].join('\n')
/** Full merge-time gates an implement worker must NOT loop inside its own coding session. */
const SEAM_MERGE_ONLY_GATES = Object.freeze([
  'bash scripts/worker-gate.sh',
  'node scripts/opus-diff-review.mjs',
])
/** Rendered from the ONE shared `SEAM_RULES_CONTRACT` (rule text never lives here; see seam-rules-contract.mts). */
export const SEAM_CONTRACT_PREAMBLE = [
  SEAM_CONTRACT_SENTINEL,
  '## Golden Architecture (9 tenets; the Opus reviewer checks every diff against them)',
  ...goldenLines(i => `- G${i + 1} `, '  '),
  '## Seam contract (8-Rule Opus seam gate) — satisfy it up front to avoid merge bounces',
  ...renderSeamWorkerRules(),
  '## Validate locally, then hand off (never loop the merge gates)',
  `- Do NOT loop the full \`${SEAM_MERGE_ONLY_GATES[0]}\` or \`${SEAM_MERGE_ONLY_GATES[1]}\` inside your coding`,
  '  session: the merge train runs both once on the merged tree. Validate with',
  `  \`${WORKER_SELF_CHECK_COMMAND}\` + \`bash scripts/sim-gate.sh\`, then commit and hand off`,
  `  (self-check = ${WORKER_SELF_CHECK_SCOPE}).`,
  ...wrapContractLine('- ', NO_IN_SESSION_PREFLIGHT_RULE),
  ...wrapContractLine('- ', NO_POLL_LOOP_RULE),
].join('\n')

/** Structured stderr line when the seam preamble is dropped near `MAX_PROMPT_BYTES` (sizes only, never prompt text). */
const SEAM_PREAMBLE_OMITTED = 'SEAM_PREAMBLE_OMITTED'

/**
 * -> `{ prompt, applied, reason }`. Applies only to `mode === 'implement'`, unless `disabled`
 * (`--no-seam-preamble`) or the brief already carries the sentinel. When appending would push a brief that
 * fits `maxBytes` over it, the preamble is omitted (`reason: 'max-prompt-bytes'`) instead of failing, and a
 * `[kovo-dispatch] SEAM_PREAMBLE_OMITTED` warning (byte counts only) goes to `warn` (default: stderr).
 */
export function withSeamContractPreamble(
  prompt,
  {
    mode,
    disabled = false,
    maxBytes = Infinity,
    warn = line => process.stderr.write(`${line}\n`),
  } = {},
) {
  const text = String(prompt ?? '')
  if (mode !== 'implement') return { prompt: text, applied: false, reason: 'mode' }
  if (disabled) return { prompt: text, applied: false, reason: 'disabled' }
  if (text.includes(SEAM_CONTRACT_SENTINEL))
    return { prompt: text, applied: false, reason: 'present' }
  const next = `${text.replace(/\n*$/, '')}\n\n${SEAM_CONTRACT_PREAMBLE}\n`
  const nextBytes = Buffer.byteLength(next, 'utf8')
  if (nextBytes > maxBytes) {
    const briefBytes = Buffer.byteLength(text, 'utf8')
    warn(
      `[kovo-dispatch] ${SEAM_PREAMBLE_OMITTED} reason=max-prompt-bytes brief_bytes=${briefBytes} ` +
        `with_preamble_bytes=${nextBytes} max_bytes=${maxBytes}`,
    )
    return { prompt: text, applied: false, reason: 'max-prompt-bytes' }
  }
  return { prompt: next, applied: true, reason: null }
}

// --- 2. structured opus-review findings + one-shot repair brief ---------------------------------

export const OPUS_REVIEW_REASON = 'opus-review'
/** `--auto-repair` re-dispatches an opus-review bounce at most this many times per row. */
export const MAX_OPUS_REVIEW_REPAIRS = 2
export const OPUS_FINDINGS_LINE = 'opus-review P0 findings: '
export const OPUS_FINDINGS_DIRNAME = 'kovo-opus-findings'
/**
 * Retention of `kovo-opus-findings/*.json` (one file per BLOCKED_OPUS_REVIEW bounce): after every save the oldest
 * files beyond this count are deleted, so the operator-approved disk bound (BL-R3-SCRIPTS-B) holds across runs.
 * Bounds an on-disk log of past bounces only; the row that triggered the save keeps its findings in memory.
 */
// kovo-cap: physical:OPUS_FINDINGS_DIR_RETAINED_FILES
export const MAX_RETAINED_OPUS_FINDINGS_FILES = 64

/** -> `{ severity, ruleId, file, line, proof, edge }`, or null when severity / ruleId are missing. */
export function normalizeOpusFinding(f) {
  if (!f || typeof f !== 'object') return null
  const severity = typeof f.severity === 'string' ? f.severity.trim() : ''
  const ruleId = typeof f.ruleId === 'string' ? f.ruleId.trim() : ''
  if (!severity || !ruleId) return null
  const line = Number.isInteger(f.line) && f.line > 0 ? f.line : null
  const str = v => (typeof v === 'string' ? v : v == null ? '' : JSON.stringify(v))
  return { severity, ruleId, file: str(f.file), line, proof: str(f.proof), edge: str(f.edge) }
}

/** Findings for `branch` from a merge-batch `--json` summary (`opusFindings: [{ branch, sha, findings }]`). */
export function extractOpusFindings(summary, branch) {
  const sets = Array.isArray(summary?.opusFindings) ? summary.opusFindings : []
  return sets
    .filter(s => s?.branch === branch && Array.isArray(s.findings))
    .flatMap(s => s.findings.map(normalizeOpusFinding))
    .filter(Boolean)
}

/** Same, from merge output text (`merge-batch: opus-review P0 findings: <json>`, last occurrence wins). */
export function parseOpusFindingsText(text, branch) {
  const line = String(text ?? '')
    .split('\n')
    .findLast(l => l.includes(OPUS_FINDINGS_LINE))
  if (!line) return []
  try {
    return extractOpusFindings(
      {
        opusFindings: JSON.parse(
          line.slice(line.indexOf(OPUS_FINDINGS_LINE) + OPUS_FINDINGS_LINE.length),
        ),
      },
      branch,
    )
  } catch {
    return [] // unparseable findings line == no structured findings: the repair path fails closed
  }
}

export const p0Findings = list =>
  Array.isArray(list) ? list.filter(f => f?.severity === 'P0') : []

/** Structured findings attached to a row (`row.opusFindings`, else its merge outcome's). */
export function opusFindingsOf(row) {
  const own = Array.isArray(row?.opusFindings) ? row.opusFindings : []
  return own.length ? own : Array.isArray(row?.merge?.opusFindings) ? row.merge.opusFindings : []
}

/** Compact JSON copy under the Kovo tmp dir -> path, or null (with a say() note) when it cannot be written. */
export function saveOpusFindings(
  branch,
  findings,
  { env = process.env, say = () => {}, now = Date.now } = {},
) {
  try {
    const dir = join(resolveKovoTmpDir(env), OPUS_FINDINGS_DIRNAME)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const path = join(dir, `${String(branch).replace(/[^A-Za-z0-9._-]/g, '_')}-${now()}.json`)
    writeFileSync(path, `${JSON.stringify({ branch, findings })}\n`, { mode: 0o600 })
    pruneOpusFindingsDir(dir, path, say)
    return path
  } catch (err) {
    say(
      `[kovo-dispatch] OPUS_FINDINGS_SAVE_FAILED branch=${branch} error=${err?.code ?? err?.message ?? err}`,
    )
    return null
  }
}

/**
 * Delete the oldest `*.json` files beyond MAX_RETAINED_OPUS_FINDINGS_FILES (mtime, then name; `keep` always
 * survives) and log the truncation. A prune failure is logged and never fails the save that just succeeded.
 */
function pruneOpusFindingsDir(dir, keep, say) {
  try {
    const files = readdirSync(dir)
      .filter(name => name.endsWith('.json'))
      .map(name => join(dir, name))
      .filter(p => p !== keep)
      .map(p => ({ p, mtime: statSync(p, { throwIfNoEntry: false })?.mtimeMs ?? 0 }))
      .sort((a, b) => b.mtime - a.mtime || (a.p < b.p ? 1 : a.p > b.p ? -1 : 0))
    const stale = files.slice(MAX_RETAINED_OPUS_FINDINGS_FILES - 1)
    for (const { p } of stale) rmSync(p, { force: true })
    if (stale.length)
      say(
        `[kovo-dispatch] OPUS_FINDINGS_PRUNED dir=${dir} removed=${stale.length} retained=${files.length - stale.length + 1} max=${MAX_RETAINED_OPUS_FINDINGS_FILES}`,
      )
  } catch (err) {
    say(
      `[kovo-dispatch] OPUS_FINDINGS_PRUNE_FAILED dir=${dir} error=${err?.code ?? err?.message ?? err}`,
    )
  }
}

/** Focused repair brief: every P0 `ruleId`, `file:line`, `proof`, and `edge` verbatim. */
export function buildOpusReviewRepairPrompt(branch, findings, { stream, rebaseNote } = {}) {
  const p0 = p0Findings(findings)
  const lines = [
    `# Auto-repair: Opus seam review blocked \`${branch}\`${stream ? ` (stream ${stream})` : ''}`,
    '',
    `The merge train returned BLOCKED_OPUS_REVIEW with ${p0.length} P0 finding(s). Fix EVERY P0 below`,
    'structurally (real wiring / schema-backed classification / registered budgets / fail-closed paths),',
    "keeping the original stream's intent and file lease. Defensive formal security-contract verification framing; follow AGENTS.md.",
    '',
  ]
  if (rebaseNote) lines.push(`Branch state: ${rebaseNote}`, '')
  p0.forEach((f, i) => {
    lines.push(
      `## P0 ${i + 1}: ${f.ruleId} \`${f.line ? `${f.file}:${f.line}` : f.file || '(unattributed)'}\``,
    )
    lines.push('Proof:', '```', f.proof || '(none)', '```')
    if (f.edge) lines.push('Edge:', '```', f.edge, '```')
    lines.push('')
  })
  const cited = citedSeamRuleIds(p0)
  if (cited.length)
    lines.push('## Cited seam rules (shared contract)', renderSeamReviewerRules({ ids: cited }), '')
  lines.push(
    '## Rules',
    '- NEVER circumvent the review: no `--no-opus-review`, no blanket `Review-override` trailers, no reviewer edits.',
    '- NEVER touch the R3-05 kernel review lane (no `Reviewed-by` / `Kernel-cosmetic` / `Post-review` trailers).',
    '',
    '## Then',
    '1. `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`',
    '2. `node --test` on the test files you touched, then `bash scripts/sim-gate.sh`',
    `3. Commit cleanly on \`${branch}\` (never push / merge / touch main). Exit non-zero if you cannot fix it.`,
    '',
  )
  return lines.join('\n')
}

// --- 3. summary-time exit-42 salvage -----------------------------------------------------------

/** The exact subject `kovo-dispatch worker-exec` gives the commit rescuing a failed remote worktree. */
export const rescueWipSubject = (stream, exitCode) =>
  `wip(${stream}): preserve remote worktree after worker exit ${exitCode} (kovo-dispatch rescue)`
export const RESCUE_WIP_SUBJECT_RE =
  /^wip\([^)]*\): preserve remote worktree after worker exit -?\d+ \(kovo-dispatch rescue\)/

/** Partial checkpoint commits (`wip: ...`, `wip(s): ...`, `[WIP] ...`, `WIP: ...`) are never salvage tips. */
export const WIP_CHECKPOINT_SUBJECT_RE = /^(?:wip\b|\[wip\]|\[?wip\]?\s*[:(])/i

export const SALVAGE_TSC_TIMEOUT_MS = 20 * 60 * 1000
export const SALVAGE_SIM_GATE_TIMEOUT_MS = 15 * 60 * 1000

export function defaultSalvageGit(cwd, args) {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

/** Tip of `refs/heads/<branch>` right before the run (null when absent): the salvage base for resumes. */
export function branchStartTip(repoRoot, branch, git = defaultSalvageGit) {
  if (!branch) return null
  const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
  return r.code === 0 && r.stdout ? r.stdout : null
}

/**
 * -> `{ ok, why, sha? }`: `branch` has >= 1 commit past `baseSha`, its tip is NOT the automated rescue WIP
 * commit nor a partial `wip` checkpoint, no commit in range adds the handoff record, and (when given and present) `worktree` is clean.
 */
export function isCleanWorkerCommit(
  repoRoot,
  baseSha,
  branch,
  { git = defaultSalvageGit, worktree = null, exists = existsSync } = {},
) {
  if (!baseSha || !branch) return { ok: false, why: 'no-base-or-branch' }
  const count = git(repoRoot, ['rev-list', '--count', `${baseSha}..refs/heads/${branch}`])
  if (count.code !== 0 || !/^\d+$/.test(count.stdout)) return { ok: false, why: 'rev-list-failed' }
  if (Number(count.stdout) < 1) return { ok: false, why: 'no-commits-ahead' }
  const tip = git(repoRoot, ['log', '-1', '--format=%H%x00%s', `refs/heads/${branch}`])
  const [sha, subject = ''] = tip.code === 0 ? tip.stdout.split('\0') : []
  if (!sha) return { ok: false, why: 'tip-unreadable' }
  if (RESCUE_WIP_SUBJECT_RE.test(subject)) return { ok: false, why: 'rescue-wip-tip', sha }
  if (WIP_CHECKPOINT_SUBJECT_RE.test(subject.trim()))
    return { ok: false, why: 'wip-checkpoint-tip', sha }
  const names = git(repoRoot, ['diff', '--name-only', baseSha, sha])
  if (names.code !== 0) return { ok: false, why: 'diff-unavailable', sha }
  if (names.stdout.split('\n').some(n => basename(n) === HANDOFF_FILENAME))
    return { ok: false, why: 'handoff-record-committed', sha }
  if (worktree && exists(worktree)) {
    const st = git(worktree, ['status', '--porcelain', '--untracked-files=all'])
    if (st.code !== 0) return { ok: false, why: 'worktree-status-failed', sha }
    const dirty = st.stdout.split('\n').filter(l => l && !l.endsWith(` ${HANDOFF_FILENAME}`))
    if (dirty.length) return { ok: false, why: `dirty-worktree:${dirty.length}`, sha }
  }
  return { ok: true, why: 'clean-commit', sha }
}

/**
 * Fail-closed read of the exit-42 handoff record -> `{ ok, why, stop? }` via the v2 `stopKind` union. Salvage
 * is allowed ONLY for a genuine `safety_stop` with zero model mismatches (`salvageEligible`); a downgrade,
 * transient `<synthetic>` frame, CLI error, legacy v1, or corrupt record always stays a handoff.
 */
export function readSalvageHandoff(path) {
  if (!path) return { ok: false, why: 'handoff-missing' }
  let raw
  try {
    raw = readFileSync(path, 'utf8')
  } catch {
    return { ok: false, why: 'handoff-unreadable' }
  }
  const parsed = parseHandoffRecord(raw)
  if (!parsed.ok) return { ok: false, why: parsed.why }
  if (!parsed.salvageEligible)
    return { ok: false, why: `handoff-not-salvageable:${parsed.stopKind}`, stop: parsed.stopKind }
  return { ok: true, why: 'handoff-ok', stop: parsed.stopKind }
}

/** Salvage heap: ships inside the check spec, so a remote fork-join (job-done-offload) runs tsc with it too. */
const SALVAGE_NODE_OPTIONS = '--max-old-space-size=8192'
/** Salvage checks, run CONCURRENTLY inside the detached scratch worktree; a failure is reported in this order. */
export const SALVAGE_CHECKS = Object.freeze([
  Object.freeze({
    name: 'tsc',
    cmd: './node_modules/.bin/tsc',
    args: ['--noEmit'],
    timeout: SALVAGE_TSC_TIMEOUT_MS,
    nodeOptions: SALVAGE_NODE_OPTIONS,
  }),
  Object.freeze({
    name: 'sim-gate',
    cmd: 'bash',
    args: ['scripts/sim-gate.sh'],
    timeout: SALVAGE_SIM_GATE_TIMEOUT_MS,
    nodeOptions: SALVAGE_NODE_OPTIONS,
  }),
])

/** Backstop past the slowest check's own timeout before the fork-join runner itself is killed. */
export const CONCURRENT_CHECKS_GRACE_MS = 30 * 1000
/** The fork-join verdict line; read from stdout AND stderr (a remote run's stdout arrives on stderr). */
const CONCURRENT_CHECKS_MARKER = 'KOVO_CONCURRENT_CHECKS '
/**
 * Fork-join runner (one child node process): every check spawns at once (its `nodeOptions` appended to
 * NODE_OPTIONS), `Promise.all` awaits them, and one marker line `[{ name, status }]` is printed. Callers stay
 * synchronous (the job-done salvage seam is sync).
 */
const CONCURRENT_CHECKS_RUNNER = `const { spawn } = require('node:child_process')
const checks = JSON.parse(process.argv[1])
const envOf = c => {
  const opts = [process.env.NODE_OPTIONS, c.nodeOptions].filter(Boolean).join(' ')
  return opts ? { ...process.env, NODE_OPTIONS: opts } : process.env
}
const run = c => new Promise(done => {
  const p = spawn(c.cmd, c.args, { stdio: 'ignore', timeout: c.timeout, env: envOf(c) })
  p.on('error', () => done({ name: c.name, status: null }))
  p.on('close', code => done({ name: c.name, status: code }))
})
const marker = ${JSON.stringify(CONCURRENT_CHECKS_MARKER)}
Promise.all(checks.map(run)).then(r => process.stdout.write(marker + JSON.stringify(r) + '\\n'))`

/**
 * Run `checks` (`{ name, cmd, args, timeout, nodeOptions? }`) concurrently in `cwd` -> `{ ok }` or `{ ok: false,
 * failed }` (`failed` = first failing check in `checks` order, or `runner` when the fork-join verdict is unreadable
 * or the run was never placed). The fork-join runs through the REQUIRED `runHeavy` port (job-done-offload.mts
 * `jobDoneHeavyRunner`, injected by the job-done caller: no static import, this module stays free of top-level await):
 * a pool remote when the registry parks `local` (never this host), else here under the host-wide `salvage-checks` lock.
 */
export function runConcurrentChecks(
  checks,
  {
    cwd,
    env = process.env,
    spawnSync = nodeSpawnSync,
    runHeavy,
    say = line => void process.stderr.write(`${line}\n`),
  },
) {
  if (typeof runHeavy !== 'function')
    throw new Error('runConcurrentChecks: runHeavy port is required')
  const spec = checks.map(({ name, cmd, args, timeout, nodeOptions }) => ({
    name,
    cmd,
    args,
    timeout,
    ...(nodeOptions ? { nodeOptions } : {}),
  }))
  const timeoutMs = Math.max(...spec.map(c => c.timeout)) + CONCURRENT_CHECKS_GRACE_MS
  const argv = [
    process.execPath,
    '--input-type=commonjs',
    '-e',
    CONCURRENT_CHECKS_RUNNER,
    JSON.stringify(spec),
  ]
  const runLocal = (a, at) => {
    const r = spawnSync(a[0], a.slice(1), {
      cwd: at,
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 1 << 20,
    })
    return {
      status: r.status ?? null,
      stdout: String(r.stdout ?? ''),
      stderr: String(r.stderr ?? ''),
    }
  }
  const r = runHeavy({ kind: 'salvageChecks', cwd, argv, timeoutMs, env, runLocal, say })
  const line = `${r.stdout}\n${r.stderr}`
    .split('\n')
    .filter(l => l.startsWith(CONCURRENT_CHECKS_MARKER))
    .pop()
  let results
  try {
    results = JSON.parse(line?.slice(CONCURRENT_CHECKS_MARKER.length) || 'null')
  } catch {
    return { ok: false, failed: 'runner' } // unreadable fork-join output fails closed
  }
  if (!Array.isArray(results)) return { ok: false, failed: 'runner' }
  const status = new Map(results.map(x => [x?.name, x?.status]))
  const bad = spec.find(c => status.get(c.name) !== 0)
  return bad ? { ok: false, failed: bad.name } : { ok: true }
}

/** Scratch worktree at `sha`: `tsc --noEmit` and `bash scripts/sim-gate.sh` concurrently -> `{ ok, failed? }`. */
export function verifySalvagedCommit({
  repoRoot,
  sha,
  env = process.env,
  git = defaultSalvageGit,
  spawnSync = nodeSpawnSync,
  runHeavy,
  say,
}) {
  return withScratchWorktree({ repoRoot, sha, env, git, prefix: 'kovo-salvage-' }, (wt, runEnv) =>
    runConcurrentChecks(SALVAGE_CHECKS, {
      cwd: wt,
      env: runEnv,
      spawnSync,
      runHeavy,
      ...(say ? { say } : {}),
    }),
  )
}

/**
 * Summary-time exit-42 salvage for one `implement` job (`job.startTip ?? job.baseSha` is the base). ->
 * `{ salvaged, sha?, why }`. Salvaged ONLY when the handoff record (`handoffPath`, default
 * `<localWorktree>/.kovo-handoff.json`) passes `readSalvageHandoff`, `isCleanWorkerCommit` holds, AND
 * tsc + sim-gate pass.
 */
export function salvageSummaryHandoff(
  job,
  {
    repoRoot,
    env = process.env,
    say = () => {},
    git,
    spawnSync,
    runHeavy,
    verify = verifySalvagedCommit,
    handoffPath,
  } = {},
) {
  if (job?.mode !== 'implement' || !job.branch) return { salvaged: false, why: 'not-implement' }
  const recordPath =
    handoffPath ?? (job.localWorktree ? join(job.localWorktree, HANDOFF_FILENAME) : null)
  const handoff = readSalvageHandoff(recordPath)
  if (!handoff.ok) {
    say(`[kovo-dispatch] SALVAGE_SKIPPED job=${job.stream} reason=${handoff.why}`)
    return { salvaged: false, why: handoff.why }
  }
  const base = job.startTip ?? job.baseSha
  const clean = isCleanWorkerCommit(repoRoot, base, job.branch, {
    git: git ?? defaultSalvageGit,
    worktree: job.localWorktree,
  })
  if (!clean.ok) {
    say(`[kovo-dispatch] SALVAGE_SKIPPED job=${job.stream} reason=${clean.why}`)
    return { salvaged: false, why: clean.why }
  }
  const short = clean.sha.slice(0, 8)
  say(
    `[kovo-dispatch] SALVAGE_VERIFY job=${job.stream} sha=${short} checks=${SALVAGE_CHECKS.map(c => c.name).join(',')}`,
  )
  const v = verify({
    repoRoot,
    sha: clean.sha,
    env,
    ...(git ? { git } : {}),
    ...(spawnSync ? { spawnSync } : {}),
    runHeavy,
    say,
  })
  if (!v.ok) {
    say(
      `[kovo-dispatch] SALVAGE_FAILED job=${job.stream} sha=${short} failed=${v.failed ?? 'unknown'}`,
    )
    return { salvaged: false, why: `verify-failed:${v.failed ?? 'unknown'}`, sha: clean.sha }
  }
  say(`[kovo-dispatch] SALVAGED_CLEAN_COMMIT job=${job.stream} sha=${short} reason=summary-exit-42`)
  return { salvaged: true, why: 'clean-commit', sha: clean.sha }
}
