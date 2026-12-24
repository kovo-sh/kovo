// @kernel @fixes R3-01
/**
 * R3-01 regression & unit tests (`plans/claude_quality_3.md` §1):
 *  1. `.githooks/reference-transaction` + `scripts/install-main-guard.sh`:
 *     refuses direct `refs/heads/main` updates without a valid `refs/notes/merge-gate` note
 *     matching `merge-gate: PASS <digest> <tree-sha>`, refuses mismatched tree SHAs, permits
 *     non-main branches, permits valid noted fast-forwards, and records an audit event in
 *     `main-guard-overrides.log` when `KOVO_MAIN_GUARD_OVERRIDE=1` is used.
 *  2. `scripts/merge-stream.sh`:
 *     stamps `refs/notes/merge-gate` BEFORE fast-forwarding `main` (passing through the installed
 *     `reference-transaction` hook), auto-sets `main-red.lock` and blocks merges when `gh` reports
 *     `verify.yml` `conclusion: "failure"`, and skips cleanly with an explicit notice when `gh`
 *     is unavailable or `--skip-ci-check` is passed.
 *  3. `scripts/parallel-pulse.sh`:
 *     reports 0 `ACTION NON-QUEUE MERGE` entries for noted `merge-stream.sh` fast-forwards,
 *     emits `ACTION NON-QUEUE MERGE` for non-queue updates on `main` since guard install, and
 *     emits `CI RED` when latest `verify.yml` on `main` failed.
 *  4. `scripts/check-tsc-budget.ts` + `.github/workflows/verify.yml`:
 *     parses `tsc --noEmit --diagnostics` metrics, enforces per-line memory and time ceilings, fails
 *     closed on missing diagnostics, and verifies CI sets `--max-old-space-size=6144`.
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { detectStructuralGuards } from '../scripts/lib/repeat-hit-adt-gate.mts'
import {
  TSC_BUDGET_BASELINE,
  evaluateTscBudget,
  parseTscDiagnostics,
} from '../scripts/check-tsc-budget.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const HOOK_SRC = join(REPO_ROOT, '.githooks/reference-transaction')
const INSTALL_GUARD_SH = join(REPO_ROOT, 'scripts/install-main-guard.sh')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const PARALLEL_PULSE_SH = join(REPO_ROOT, 'scripts/parallel-pulse.sh')
const CHECK_TSC_BUDGET_TS = join(REPO_ROOT, 'scripts/check-tsc-budget.ts')

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type RunResult = { status: number | null; stdout: string; stderr: string }

/** Async `spawnSync` equivalent (same status/stdout/stderr shape) so R3-01.1–.3 can run concurrently. */
function run(cmd: string, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): Promise<RunResult> {
  return new Promise((resolveRun, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
    child.on('error', reject)
    child.on('close', status => resolveRun({ status, stdout, stderr }))
  })
}

async function initGuardedTempRepo(t: { after: (fn: () => void) => void }, prefix: string): Promise<{
  repo: string
  stateDir: string
  git: (...args: string[]) => Promise<string>
  gitRaw: (args: string[], extraEnv?: Record<string, string>) => Promise<RunResult>
}> {
  const repo = makeTempDir(t, prefix)
  const stateDir = makeTempDir(t, `${prefix}state-`)
  const gitRaw = (args: string[], extraEnv: Record<string, string> = {}) =>
    run('git', args, { cwd: repo, env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, ...extraEnv } })
  const git = async (...args: string[]) => {
    const res = await run('git', args, { cwd: repo, env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir } })
    if (res.status !== 0) throw new Error(`git ${args.join(' ')} exited ${res.status}: ${res.stderr}`)
    return res.stdout.trim()
  }

  await git('init', '-b', 'main')
  await git('config', 'user.email', 'r301-test@example.invalid')
  await git('config', 'user.name', 'R301 Tester')

  mkdirSync(join(repo, '.githooks'), { recursive: true })
  copyFileSync(HOOK_SRC, join(repo, '.githooks/reference-transaction'))
  writeFileSync(join(repo, 'app.txt'), 'ok\n')
  await git('add', '.')
  await git('commit', '-m', 'initial main')

  const installRes = await run('bash', [INSTALL_GUARD_SH, '--repo', repo], {
    cwd: repo,
    env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
  })
  assert.equal(installRes.status, 0, `install-main-guard.sh failed: ${installRes.stderr}`)
  assert.equal(await git('config', '--get', 'core.hooksPath'), '.githooks')
  assert.ok(existsSync(join(stateDir, 'main-guard-installed')))

  return { repo, stateDir, git, gitRaw }
}

function makeFakeGh(dir: string, name: string, payloadJson: string, exitCode = 0): string {
  const shimPath = join(dir, name)
  writeFileSync(
    shimPath,
    `#!/usr/bin/env bash\nprintf '%s\\n' '${payloadJson.replace(/'/g, "'\\''")}'\nexit ${exitCode}\n`,
  )
  chmodSync(shimPath, 0o755)
  return shimPath
}

// R3-01.1–.3 each build their own mkdtemp repo + state dir and pass env explicitly (no shared cwd or
// process.env mutation), so their git/merge-stream/parallel-pulse spawns run concurrently.
describe('R3-01 guarded repos', { concurrency: true }, () => {
  // ============================================================================
  // 1. .githooks/reference-transaction refusal, valid note, mismatched tree, audited override
  // ============================================================================

  test('R3-01.1: reference-transaction refuses unnoted main updates, rejects wrong tree SHA, permits valid note & audited override', async (t) => {
    const { repo, stateDir, git, gitRaw } = await initGuardedTempRepo(t, 'r301-hook-')
    const baseSha = await git('rev-parse', 'main')

    // 1a. Direct commit on main without note MUST be refused and leave main unchanged.
    writeFileSync(join(repo, 'direct.txt'), 'bypass attempt\n')
    await git('add', 'direct.txt')
    const directCommit = await gitRaw(['commit', '-m', 'direct commit on main'])
    assert.notEqual(directCommit.status, 0, 'direct commit on guarded main must be refused')
    assert.match(String(directCommit.stderr), /main-guard: REFUSED/)
    assert.equal(await git('rev-parse', 'main'), baseSha, 'main SHA must remain untouched after refusal')
    await git('reset', '--hard', baseSha)

    // 1b. Commits on a feature branch are NOT blocked by the main guard.
    await git('checkout', '-b', 'feat/work')
    writeFileSync(join(repo, 'feature.txt'), 'good\n')
    await git('add', 'feature.txt')
    await git('commit', '-m', 'feature branch commit')
    const featSha = await git('rev-parse', 'HEAD')
    const featTree = await git('rev-parse', `${featSha}^{tree}`)

    // 1c. Fast-forward onto main WITHOUT note is refused.
    await git('checkout', 'main')
    const unnotedMerge = await gitRaw(['merge', '--ff-only', 'feat/work'])
    assert.notEqual(unnotedMerge.status, 0, 'unnoted ff-only merge onto main must be refused')
    assert.equal(await git('rev-parse', 'main'), baseSha)

    // 1d. Note with mismatched tree SHA MUST still be refused.
    const wrongTree = 'f'.repeat(40)
    const digest = 'a'.repeat(64)
    await git('notes', '--ref=refs/notes/merge-gate', 'add', '-f', '-m', `merge-gate: PASS ${digest} ${wrongTree}`, featSha)
    const wrongTreeMerge = await gitRaw(['merge', '--ff-only', 'feat/work'])
    assert.notEqual(wrongTreeMerge.status, 0, 'note with mismatched tree SHA must be refused')
    assert.equal(await git('rev-parse', 'main'), baseSha)

    // 1e. Note with valid digest + matching tree SHA ALLOWS updating main.
    await git('notes', '--ref=refs/notes/merge-gate', 'add', '-f', '-m', `merge-gate: PASS ${digest} ${featTree}`, featSha)
    const validMerge = await gitRaw(['merge', '--ff-only', 'feat/work'])
    assert.equal(validMerge.status, 0, `valid noted merge must succeed: ${validMerge.stderr}`)
    assert.equal(await git('rev-parse', 'main'), featSha)

    // 1f. Audited override allows direct commit on main AND appends to main-guard-overrides.log.
    writeFileSync(join(repo, 'hotfix.txt'), 'emergency\n')
    await git('add', 'hotfix.txt')
    const overrideRes = await gitRaw(
      ['commit', '-m', 'emergency override'],
      { KOVO_MAIN_GUARD_OVERRIDE: '1', KOVO_MAIN_GUARD_OVERRIDE_REASON: 'unit-test-emergency' },
    )
    assert.equal(overrideRes.status, 0, `audited override should succeed: ${overrideRes.stderr}`)
    const newMainSha = await git('rev-parse', 'main')
    assert.notEqual(newMainSha, featSha)
    const overrideLog = readFileSync(join(stateDir, 'main-guard-overrides.log'), 'utf8')
    assert.match(overrideLog, /ref=refs\/heads\/main/)
    assert.ok(overrideLog.includes(`old=${featSha}`))
    assert.ok(overrideLog.includes(`new=${newMainSha}`))
    assert.ok(overrideLog.includes('reason=unit-test-emergency'))
  })

  // ============================================================================
  // 2. merge-stream.sh stamps refs/notes/merge-gate & enforces CI status
  // ============================================================================

  test('R3-01.2: merge-stream.sh stamps valid merge-gate note through guard; red CI only warns (never locks main)', async (t) => {
    const { repo, stateDir, git } = await initGuardedTempRepo(t, 'r301-queue-')
    const shimDir = makeTempDir(t, 'r301-gh-')
    const baseSha = await git('rev-parse', 'main')

    await git('checkout', '-b', 'feat/queued')
    writeFileSync(join(repo, 'queued.txt'), 'ok\n')
    await git('add', 'queued.txt')
    await git('commit', '-m', 'queued change')
    const queuedSha = await git('rev-parse', 'HEAD')
    const queuedTree = await git('rev-parse', `${queuedSha}^{tree}`)
    await git('checkout', 'main')

    // 2a. Red CI from gh only warns: GitHub red never writes main-red.lock or blocks a landing (12-18 policy).
    const redGh = makeFakeGh(shimDir, 'fake-gh-red', '[{"conclusion":"failure","status":"completed","databaseId":45824078785}]')
    const redRes = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/queued', '--base', 'main', '--gate-cmd', 'true', '--dry-run', '--json'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: redGh },
      },
    )
    const redJson = JSON.parse(redRes.stdout.trim().split('\n').pop() ?? '{}') as { ok: boolean; status: string }
    assert.notEqual(redJson.status, 'BLOCKED_RED_MAIN', 'GitHub red never blocks merge-stream.sh')
    assert.match(redRes.stderr, /^merge-stream: warning — CI verify\.yml run #45824078785 concluded failure on main/m)
    assert.equal(existsSync(join(stateDir, 'main-red.lock')), false, 'GitHub red never locks main')
    assert.equal(await git('rev-parse', 'main'), baseSha, '--dry-run never moves main')

    // Our own gates still lock main: an operator hold blocks the landing until --clear-red-lock re-verifies it.
    const hold = await run('bash', [MERGE_STREAM_SH, '--set-red-lock', 'operator hold'], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
    })
    assert.equal(hold.status, 0, hold.stderr)
    const blockedRes = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/queued', '--base', 'main', '--gate-cmd', 'true', '--json'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: redGh },
      },
    )
    assert.notEqual(blockedRes.status, 0, 'our own lock must block merge-stream.sh')
    const blockedJson = JSON.parse(blockedRes.stdout) as { ok: boolean; status: string }
    assert.equal(blockedJson.status, 'BLOCKED_RED_MAIN')
    assert.equal(await git('rev-parse', 'main'), baseSha)

    // 2b. --clear-red-lock passes gate, stamps refs/notes/merge-gate BEFORE ff, and satisfies reference-transaction hook!
    const clearRes = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/queued', '--base', 'main', '--clear-red-lock', '--gate-cmd', 'true', '--json'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: redGh },
      },
    )
    assert.equal(clearRes.status, 0, `merge-stream.sh --clear-red-lock failed: ${clearRes.stderr}`)
    const clearJson = JSON.parse(clearRes.stdout) as { ok: boolean; status: string; newSha: string; redLockCleared: boolean }
    assert.equal(clearJson.ok, true)
    assert.equal(clearJson.status, 'PASS')
    assert.equal(clearJson.newSha, queuedSha)
    assert.equal(clearJson.redLockCleared, true)
    assert.equal(await git('rev-parse', 'main'), queuedSha)
    assert.equal(existsSync(join(stateDir, 'main-red.lock')), false)

    const note = await git('notes', '--ref=refs/notes/merge-gate', 'show', queuedSha)
    assert.match(note, new RegExp(`^merge-gate: PASS [a-f0-9]{64} ${queuedTree}$`))

    // 2c. Unavailable gh skips cleanly with explicit notice (and --skip-ci-check skips silently).
    await git('checkout', '-b', 'feat/offline')
    writeFileSync(join(repo, 'offline.txt'), 'ok\n')
    await git('add', 'offline.txt')
    await git('commit', '-m', 'offline change')
    const offlineSha = await git('rev-parse', 'HEAD')
    await git('checkout', 'main')

    const offlineRes = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/offline', '--base', 'main', '--gate-cmd', 'true', '--verbose'],
      {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: '/nonexistent/gh-missing' },
      },
    )
    assert.equal(offlineRes.status, 0, `offline merge-stream failed: ${offlineRes.stderr}`)
    assert.match(offlineRes.stderr, /skipping CI check/)
    assert.equal(await git('rev-parse', 'main'), offlineSha)
  })

  // ============================================================================
  // 3. parallel-pulse.sh non-queue merge detection and CI RED alerting
  // ============================================================================

  test('R3-01.3: parallel-pulse.sh passes on merge-stream fast-forwards, flags non-queue merges, and reports CI RED', async (t) => {
    const { repo, stateDir, git, gitRaw } = await initGuardedTempRepo(t, 'r301-pulse-')
    const shimDir = makeTempDir(t, 'r301-pulse-gh-')
    const greenGh = makeFakeGh(shimDir, 'fake-gh-green', '[{"conclusion":"success","status":"completed","databaseId":101,"headSha":"abcdef1234567890"}]')
    const redGh = makeFakeGh(shimDir, 'fake-gh-red', '[{"conclusion":"failure","status":"completed","databaseId":202,"headSha":"deadbeef12345678"}]')

    // Queue a legitimate branch through merge-stream.sh.
    await git('checkout', '-b', 'feat/legit')
    writeFileSync(join(repo, 'legit.txt'), 'ok\n')
    await git('add', 'legit.txt')
    await git('commit', '-m', 'legit branch')
    await git('checkout', 'main')

    const mergeRes = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/legit', '--base', 'main', '--skip-ci-check', '--gate-cmd', 'true'],
      { cwd: repo, env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir } },
    )
    assert.equal(mergeRes.status, 0, mergeRes.stderr)

    // Pulse with green CI and only queued fast-forward -> ZERO ACTION NON-QUEUE MERGE, CI GREEN.
    const cleanPulse = await run('bash', [PARALLEL_PULSE_SH], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: greenGh },
    })
    assert.equal(cleanPulse.status, 0, cleanPulse.stderr)
    assert.equal(cleanPulse.stdout.includes('ACTION NON-QUEUE MERGE'), false, `unexpected non-queue alert: ${cleanPulse.stdout}`)
    assert.match(cleanPulse.stdout, /CI status: GREEN/)

    // Perform a direct commit via audited override (non-queue merge on main!).
    writeFileSync(join(repo, 'bypass.txt'), 'direct\n')
    await git('add', 'bypass.txt')
    const direct = await gitRaw(['commit', '-m', 'direct bypass'], { KOVO_MAIN_GUARD_OVERRIDE: '1' })
    assert.equal(direct.status, 0, String(direct.stderr))

    // Pulse with red CI -> MUST print BOTH `ACTION NON-QUEUE MERGE` AND `CI RED`!
    const redPulse = await run('bash', [PARALLEL_PULSE_SH], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: redGh },
    })
    assert.equal(redPulse.status, 0, redPulse.stderr)
    assert.match(redPulse.stdout, /ACTION NON-QUEUE MERGE/)
    assert.match(redPulse.stdout, /CI RED/)

    // JSON mode also exposes structured nonQueueMerges and ci.state === 'red'.
    const redPulseJson = await run('bash', [PARALLEL_PULSE_SH, '--json'], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, KOVO_GH_BIN: redGh },
    })
    assert.equal(redPulseJson.status, 0, redPulseJson.stderr)
    const parsed = JSON.parse(redPulseJson.stdout) as {
      nonQueueMerges: Array<{ sha: string; reason: string }>
      ci: { state: string; conclusion: string; runId: string }
    }
    assert.equal(parsed.nonQueueMerges.length, 1)
    assert.equal(parsed.ci.state, 'red')
    assert.equal(parsed.ci.conclusion, 'failure')
    assert.equal(parsed.ci.runId, '202')
  })
})

// ============================================================================
// 4. scripts/check-tsc-budget.ts parser, evaluator, CLI, and verify.yml wiring
// ============================================================================

test('R3-01.4: check-tsc-budget parses extendedDiagnostics, enforces ceilings, and verify.yml wires heap + budget', (t) => {
  // Recorded full run of main a0f5d1afc5 at 25 checkers (TS 7.1.1-rc).
  const sampleDiag = [
    'Files:             10842',
    'Lines:           2828601',
    'Identifiers:     5010499',
    'Symbols:         7472337',
    'Types:           6019750',
    'Instantiations: 14725252',
    'Memory used:    4749656K',
    'Memory allocs:  45806637',
    'Config time:      0.021s',
    'Parse time:       0.420s',
    'Bind time:        0.221s',
    'Check time:       3.179s',
    'Emit time:        0.000s',
    'Total time:       3.891s',
  ].join('\n')

  const parsed = parseTscDiagnostics(sampleDiag)
  assert.equal(parsed.files, 10842)
  assert.equal(parsed.lines, 2_828_601)
  assert.equal(parsed.instantiations, 14_725_252)
  assert.equal(parsed.memoryUsedKb, 4_749_656)
  assert.equal(parsed.totalTimeSec, 3.891)

  const run = { kind: 'native', checkers: 25 } as const
  const okEval = evaluateTscBudget(parsed, run)
  assert.deepEqual(okEval.violations, [])
  assert.equal(okEval.ok, true)

  const memFail = evaluateTscBudget({ ...parsed, memoryUsedKb: (okEval.memoryCeilingKb ?? 0) + 1 }, run)
  assert.equal(memFail.ok, false)
  assert.match(memFail.violations[0] ?? '', /memoryUsedKb/)

  const timeFail = evaluateTscBudget({ ...parsed, totalTimeSec: TSC_BUDGET_BASELINE.maxTotalTimeSec + 0.5 }, run)
  assert.equal(timeFail.ok, false)
  assert.match(timeFail.violations[0] ?? '', /totalTimeSec/)

  const missingFail = evaluateTscBudget(parseTscDiagnostics('no diagnostics here'), run)
  assert.equal(missingFail.ok, false)
  assert.equal(missingFail.violations.length, 3)

  // CLI --from-file PASS and FAIL paths.
  const dir = makeTempDir(t, 'r301-tsc-')
  const goodFile = join(dir, 'good.txt')
  const badFile = join(dir, 'bad.txt')
  writeFileSync(goodFile, sampleDiag)
  writeFileSync(badFile, sampleDiag.replace('4749656K', '9999999K'))

  const passArgs = [CHECK_TSC_BUDGET_TS, '--from-file', goodFile, '--checkers', '25', '--json']
  const cliPass = spawnSync(process.execPath, passArgs, { encoding: 'utf8' })
  assert.equal(cliPass.status, 0, cliPass.stderr)
  assert.equal((JSON.parse(cliPass.stdout) as { ok: boolean }).ok, true)

  const cliFail = spawnSync(process.execPath, [CHECK_TSC_BUDGET_TS, '--from-file', badFile, '--checkers', '25'], { encoding: 'utf8' })
  assert.equal(cliFail.status, 1)
  assert.match(cliFail.stderr, /check-tsc-budget: FAIL/)

  // No size row: the real CLI fails closed even though memory and time are fine.
  const unsizedFile = join(dir, 'unsized.txt')
  writeFileSync(unsizedFile, sampleDiag.replace(/^Lines:.*\n/m, ''))
  const unsizedArgs = [CHECK_TSC_BUDGET_TS, '--from-file', unsizedFile, '--checkers', '25']
  const cliUnsized = spawnSync(process.execPath, unsizedArgs, { encoding: 'utf8' })
  assert.equal(cliUnsized.status, 1)
  assert.match(cliUnsized.stderr, /check-tsc-budget: FAIL — missing program size: no "Lines: <N>" line/)

  // Verify `.github/workflows/verify.yml` wires `--max-old-space-size=6144`, `--extendedDiagnostics`, and `check-tsc-budget.ts`.
  const verifyYml = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
  assert.match(verifyYml, /NODE_OPTIONS:\s*"--max-old-space-size=6144"/)
  assert.match(verifyYml, /--extendedDiagnostics/)
  assert.match(verifyYml, /node scripts\/check-tsc-budget\.ts/)
})

test('R3-01.4: the tsc memory ceiling scales with program lines, so growth passes and a blowup fails', () => {
  const MIB = 1024
  // Worst recorded full gate runs. Lines are tsc's own count for the same trees (75 and 92 MiB of TypeScript).
  const recorded = [
    { name: 'Dec 15 2231b3fae3', lines: 2_413_958, memoryUsedKb: 3_891 * MIB, checkers: 24 },
    { name: 'main a0f5d1afc5', lines: 2_828_601, memoryUsedKb: 4_703 * MIB, checkers: 25 },
  ]
  const verdict = (lines: number, memoryUsedKb: number, checkers: number) =>
    evaluateTscBudget(
      parseTscDiagnostics(`Lines: ${lines}\nMemory used: ${memoryUsedKb}K\nTotal time: 4s\n`),
      { kind: 'native', checkers },
    )
  for (const { name, lines, memoryUsedKb, checkers } of recorded) {
    assert.deepEqual(verdict(lines, memoryUsedKb, checkers).violations, [], name)
    const jump = verdict(lines, Math.round(memoryUsedKb * 1.3), checkers)
    assert.equal(jump.ok, false, `${name}: a 30% memory jump at the same size fails`)
    assert.match(jump.violations.join('\n'), /memoryUsedKb=\d+K .* exceeds ceiling/)
  }
  // Synthetic: the memory that fails as a 30% jump on today's program passes once the program is 30% larger.
  const grown = verdict(Math.round(2_828_601 * 1.3), Math.round(4_703 * MIB * 1.3), 25)
  assert.deepEqual(grown.violations, [])

  const unsized = evaluateTscBudget(
    parseTscDiagnostics('Memory used: 1000K\nTotal time: 4s\n'),
    { kind: 'native', checkers: 25 },
  )
  assert.equal(unsized.ok, false)
  assert.equal(unsized.memoryCeilingKb, null)
  assert.match(unsized.violations.join('\n'), /missing program size/)
})

const astGateFiles = (files: string[]): readonly string[] =>
  detectStructuralGuards({ commits: [], files, addedLines: [] }).find(g => g.kind === 'ast_gate')
    ?.files ?? []

test('repeat-hit gate: static-invariants plugin satisfies ast_gate; legacy check-* kept; others rejected', () => {
  assert.deepEqual(astGateFiles(['scripts/static-invariants/my-new-rule.mts']), [
    'scripts/static-invariants/my-new-rule.mts',
  ])
  assert.deepEqual(astGateFiles(['scripts/check-foo.ts', 'scripts/check-bar.mts']), [
    'scripts/check-bar.mts',
    'scripts/check-foo.ts',
  ])
  assert.deepEqual(
    astGateFiles([
      'scripts/lib/helper.mts',
      'scripts/run-static-checks.ts',
      'scripts/static-invariants/fixtures/bad.mts',
      'scripts/static-invariants/notes.md',
    ]),
    [],
  )
})
