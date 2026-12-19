#!/usr/bin/env node
/**
 * Brittle short subprocess timeouts in tests (KILL-TIMING-FLAKES-STRUCTURAL pillar a).
 *
 * A `spawnSync` / `execFileSync` / `execSync` call in `tests/` with a literal `timeout` below 15 000 ms is a wall-clock
 * flake on a contended gate host: a Node CLI cold start alone can take several seconds there, and `ETIMEDOUT` then
 * fails a healthy test. Parser-only scan (`ts.createSourceFile`, no typechecker) of every `*.ts` / `*.mts` under
 * `tests/`: a call to one of those functions (bare identifier or `<x>.spawnSync`) whose object-literal argument
 * carries `timeout: <numeric literal | literal * literal>` under the floor is a violation, unless the call's source
 * span or the line above it carries `// @intentional-short-timeout` (a test of timeout behaviour itself).
 *
 * Two sibling rules share the scan (one parse per file):
 * - spawning-test-timeout: an `it(...)` / `test(...)` / `t.test(...)` block whose own body calls a child-process spawner
 *   (`spawnSync` / `execFileSync` / `execSync` / `execFile` / `spawn`, or the tests/helpers `spawnAsync` /
 *   `execFileAsync` / `spawnDisposable`) under a literal case `{ timeout: < 25 000 }`: the case budget, not the child,
 *   flakes under parallel gate load. Fix: drive the module in-process, overlap the children, or bind them to `t.signal`
 *   and let the runner's budget be the clock.
 * - host-state-path: a path built from the real home (`homedir()` / `process.env.HOME` joins and templates, or a
 *   `~/` / `$HOME/` literal handed to a spawner) into `~/.config/kovo` or `~/.cache/kovo` (caches, seeds, locks). The
 *   `~/.cache/kovo/tmp` scratch root (KOVO_TMPDIR, the mkdtemp parent) is isolation and is never flagged. Fix: point
 *   HOME / XDG_CACHE_HOME / KOVO_*_DIR at a mkdtemp dir, or annotate `// @hermetic-home` where HOME is already a temp
 *   dir.
 *
 * Shrink-only per-file baselines (one per rule): the legacy violations a file had when its rule landed. A file
 * may never exceed its count (a file absent from the baseline allows 0); a file below its count is reported so the
 * entry can be lowered or dropped. Fix a legacy sync-spawn site by raising its timeout to a contention-safe ceiling
 * (>= 30 000 ms) while keeping the test's actual work fast.
 *
 * Usage: node scripts/check-no-brittle-test-timeouts.mts [--root <dir>] [--json]
 * Exit 0 pass / 1 new brittle timeouts / 2 usage.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

export const MIN_TEST_SUBPROCESS_TIMEOUT_MS = 15_000
export const INTENTIONAL_SHORT_TIMEOUT = '@intentional-short-timeout'
const SYNC_SPAWNERS: ReadonlySet<string> = new Set(['spawnSync', 'execFileSync', 'execSync'])

/** Legacy brittle sites per file when the guard landed. Shrink-only: lower or delete entries, never add or raise. */
const BASELINE_BY_FILE: Readonly<Record<string, number>> = Object.freeze({
  'tests/advisory-export-gate6.test.ts': 1,
  'tests/agent-friction-census.test.ts': 2,
  'tests/arena-live-confirmed-stream.test.ts': 1,
  'tests/automate-coordinator-self-reload-and-silent-fleet.test.ts': 1,
  'tests/bench-trajectory-digest-failed-run.test.ts': 1,
  'tests/bench-trajectory-kernel-gaps.test.ts': 1,
  'tests/bisect-flake.test.ts': 2,
  'tests/bots-share-subsystem-lock.test.ts': 1,
  'tests/bottleneck-radar-and-fanin.test.ts': 5,
  'tests/builtin-sandbox-relay.test.ts': 1,
  'tests/cgroup-memcap.test.ts': 1,
  'tests/check-agent-docs-tags.test.ts': 2,
  'tests/check-empty-catch.test.ts': 1,
  'tests/check-skill-read-limits.test.ts': 2,
  'tests/ci-auto-heal-check-lost-update.test.ts': 1,
  'tests/ci-auto-heal-ci-only.test.ts': 2,
  'tests/ci-auto-heal-heal-after-concurrent-landing.test.ts': 1,
  'tests/ci-auto-heal-superseded-green.test.ts': 1,
  'tests/ci-auto-heal-test-only-fail-closed.test.ts': 1,
  'tests/ci-auto-heal.test.ts': 4,
  'tests/ci-prod-smoke-contract.test.ts': 1,
  'tests/cli-up-bind-host-ip-literal.test.ts': 1,
  'tests/cli-v8-vm-recompilation-hardening.test.ts': 1,
  'tests/coaching-prose-ratchet.test.ts': 1,
  'tests/coding-swarm-wired-workspace.test.ts': 1,
  'tests/coord-backlog-delete-schedule-triage.test.ts': 1,
  'tests/coord-backlog-recall-lane0.test.ts': 1,
  'tests/coord-callable-scripts.test.ts': 1,
  'tests/critical-lane-fix-forwards-only.test.ts': 1,
  'tests/delegate-probe-cli.test.ts': 1,
  'tests/devbox-remote-offload-no-bypass.test.ts': 1,
  'tests/dispatch-worker-opencode-rung-abort.test.ts': 1,
  'tests/dispatch-worker.test.ts': 1,
  'tests/docker-boundary-fidelity.test.ts': 1,
  'tests/docker-smoke-script.test.ts': 1,
  'tests/docs-flag-drift.test.ts': 1,
  'tests/egress-preamble-and-recursive-sentinel.test.ts': 2,
  'tests/esa-sandbox-microtask-and-quiesce.test.ts': 1,
  'tests/fast-test-timings-refresh.test.ts': 2,
  'tests/file-lock-reclaim-guard-budget.test.ts': 1,
  'tests/flaky-tests-quarantine-release.test.ts': 1,
  'tests/fleet-saturation-check-maxbuffer.test.ts': 1,
  'tests/fleet-saturation-check.test.ts': 1,
  'tests/fleet-saturation-dynamic-pool.test.ts': 1,
  'tests/fleet-snapshot-dispatch-log-dir.test.ts': 1,
  'tests/fleet-w3-ram-orphans-and-poll-backoff.test.ts': 3,
  'tests/fs-sentinel-snapshot.test.ts': 2,
  'tests/funnel-and-canary-readers.test.ts': 2,
  'tests/gate-graph-lane-src-routing.test.ts': 1,
  'tests/gate-new-kernel-test-scope.test.ts': 1,
  'tests/gate-registry-and-swarm-board-audience.test.ts': 1,
  'tests/gate-shard-slice-priority.test.ts': 1,
  'tests/gate-suite-state-isolation.test.ts': 1,
  'tests/gate-tsc-seed-cross-dir-reuse.test.ts': 1,
  'tests/hillclimb-loop.test.ts': 1,
  'tests/host-control-plane-cgroup-isolation.test.ts': 1,
  'tests/kernel-review-reject-artifact.test.ts': 1,
  'tests/kovo-cli.test.ts': 3,
  'tests/kovo-dispatch-dag-shared-json-overlap.test.ts': 1,
  'tests/kovo-dispatch-empty-implement-result.test.ts': 1,
  'tests/kovo-dispatch-fresh-stream-claim.test.ts': 2,
  'tests/kovo-dispatch-greening.test.ts': 2,
  'tests/kovo-dispatch-host-review-commit.test.ts': 1,
  'tests/kovo-dispatch-ops-mode.test.ts': 1,
  'tests/kovo-dispatch-optimistic-concurrency.test.ts': 2,
  'tests/kovo-dispatch-preflight.test.ts': 1,
  'tests/kovo-dispatch-red-main-before-auto-repair.test.ts': 1,
  'tests/kovo-dispatch-repair-pipelining.test.ts': 1,
  'tests/kovo-dispatch-repair-placement.test.ts': 1,
  'tests/kovo-why-run-health-and-kis-join.test.ts': 1,
  'tests/main-landing-bus.test.ts': 1,
  'tests/main-red-lock-stable-id.test.ts': 1,
  'tests/merge-batch-build-and-lock.test.ts': 2,
  'tests/merge-batch-landing-timing.test.ts': 3,
  'tests/merge-batch-lock-sibling-chain-inheritance.test.ts': 1,
  'tests/merge-driver-generated-json.test.ts': 1,
  'tests/merge-gate-graph-selection-and-balance.test.ts': 1,
  'tests/merge-gate-local-reserve.test.ts': 1,
  'tests/merge-gate-routed-scripts-json.test.ts': 1,
  'tests/merge-infra-safe-kill.test.ts': 1,
  'tests/merge-lock-cross-impl.test.ts': 1,
  'tests/merge-train-critpath.test.ts': 1,
  'tests/merge-train-enqueue-queue-lock-busy.test.ts': 1,
  'tests/merge-train-head-refusal.test.ts': 1,
  'tests/merge-train-p0-priority-floor.test.ts': 1,
  'tests/merge-train-post-merge-review-p0-dispatch.test.ts': 4,
  'tests/merge-train-post-merge-review.test.ts': 2,
  'tests/merge-train-queue-operator-drop.test.ts': 1,
  'tests/merge-train-red-revert.test.ts': 1,
  'tests/merge-train-seam-e2e.test.ts': 1,
  'tests/micro-exercise-graduation-aborted-clean-twin.test.ts': 1,
  'tests/node-compile-cache-env.test.ts': 3,
  'tests/north-star-gate0-conversion.test.ts': 1,
  'tests/north-star-recall-sync.test.ts': 2,
  'tests/package-json-typecheck-script.test.ts': 1,
  'tests/pool-disk-quota.test.ts': 1,
  'tests/pool-drift-sync-cron.test.ts': 1,
  'tests/pool-gate-demand-eligible-remotes.test.ts': 1,
  'tests/pool-gate-demand.test.ts': 1,
  'tests/pool-idle-merge-gate-placement.test.ts': 1,
  'tests/pool-instant-cpu-headroom.test.ts': 1,
  'tests/pool-leases-v2.test.ts': 1,
  'tests/pool-priority-admission-order.test.ts': 1,
  'tests/pool-prune-stale-kovo-job-refs.test.ts': 2,
  'tests/pool-psi-probe.test.ts': 1,
  'tests/pool-scheduler-coding-concurrency.test.ts': 1,
  'tests/pool-scheduler-remote-job-keep-out.test.ts': 1,
  'tests/pool-scheduler-remote-tsc-and-priority.test.ts': 1,
  'tests/pool-sync-root-deps.test.ts': 1,
  'tests/post-merge-full-sweep-lock-cas.test.ts': 1,
  'tests/post-merge-p0-claim-progress.test.ts': 2,
  'tests/post-merge-p0-coalesce-per-file.test.ts': 1,
  'tests/post-merge-p0-shared-root-grouping.test.ts': 2,
  'tests/post-merge-review-snapshot-pending.test.ts': 2,
  'tests/pre-enqueue-matched-guards.test.ts': 1,
  'tests/pre-enqueue-trailer-guards.test.ts': 1,
  'tests/preflight-gate-infra-fault-blame.test.ts': 1,
  'tests/prove-reason-code-telemetry-preservation.test.ts': 1,
  'tests/public-summary.test.ts': 3,
  'tests/qa-36471066e-races.test.ts': 2,
  'tests/reap-stale-leases.test.ts': 2,
  'tests/recall-canary-and-tight-loop.test.ts': 2,
  'tests/recall-canary-certification.test.ts': 1,
  'tests/recall-merge-sweeper-lock-claim.test.ts': 1,
  'tests/recall-merge-sweeper.test.ts': 1,
  'tests/run-babysitter-brief-lint.test.ts': 2,
  'tests/runtime-smoke-gate.test.ts': 1,
  'tests/sdk-s4-sandbox-surface-and-pipes.test.ts': 1,
  'tests/secret-code-sanitizer-parity.test.ts': 1,
  'tests/sharded-gate-demand.test.ts': 1,
  'tests/sharded-gate-prebuild-and-batching.test.ts': 2,
  'tests/smoke-agentic-gate-integrity.test.ts': 1,
  'tests/sync-fleet-velocity.test.ts': 1,
  'tests/sync-host-control-plane.test.ts': 1,
  'tests/sync-north-star-auto-sec2.test.ts': 2,
  'tests/sync-north-star-live.test.ts': 1,
  'tests/sync-priorities-real-world-recall.test.ts': 2,
  'tests/test-impact-kernel-closure.test.ts': 1,
  'tests/warm-farm-app-scoped-power.test.ts': 1,
  'tests/warm-farm-idle-stop-reclaim.test.ts': 1,
  'tests/warm-farm-pause-lifecycle.test.ts': 1,
  'tests/warm-farm-queue.test.ts': 3,
  'tests/warm-farm-topology-placement.test.ts': 1,
  'tests/worker-activity-saw2xx-and-babysitter-crash.test.ts': 1,
  'tests/worker-gate-parallel-warm.test.ts': 1,
  'tests/worker-gate-script-subprocess-selection.test.ts': 1,
  'tests/worker-gate-static-infra-fault.test.ts': 1,
  'tests/worker-pre-exit-and-cutover-unwired-defer.test.ts': 3,
  'tests/worker-registry-hermetic-sync.test.ts': 2,
  'tests/ws-egress-proxy-and-mtls-no-downgrade.test.ts': 1,
})

export type BrittleTimeout = {
  readonly file: string
  readonly line: number
  readonly callee: string
  readonly ms: number
}

function literalMs(expr: ts.Expression): number | null {
  const node = unwrapExpression(expr)
  if (ts.isNumericLiteral(node)) return Number(node.text)
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) {
    const [l, r] = [literalMs(node.left), literalMs(node.right)]
    return l === null || r === null ? null : l * r
  }
  return null
}

function calleeName(call: ts.CallExpression): string | null {
  const e = call.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

/** Cheap pre-parse filter: both timeout rules need a `timeout: <numeric literal | (...)>` somewhere in the file. */
const LITERAL_TIMEOUT_RE = /\btimeout\s*:\s*[\d(]/

/** One test file, parsed at most once however many rules inspect it (the scan must stay < 5 s on ~4k files). */
type TestSource = {
  readonly file: string
  readonly source: string
  readonly lines: readonly string[]
  readonly sf: () => ts.SourceFile
}

function testSource(file: string, source: string): TestSource {
  let sf: ts.SourceFile | null = null
  const parse = (): ts.SourceFile =>
    (sf ??= ts.createSourceFile(file, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS))
  return { file, source, lines: source.split('\n'), sf: parse }
}

/** True when `marker` sits on the node's start line or the line above it. */
function annotatedAt(src: TestSource, node: ts.Node, marker: string): boolean {
  const line = src.sf().getLineAndCharacterOfPosition(node.getStart(src.sf())).line
  return src.lines.slice(Math.max(0, line - 1), line + 1).some(l => l.includes(marker))
}

/** Every brittle short sync-subprocess timeout in one test source (annotated sites excluded). */
export function findBrittleTimeouts(file: string, source: string): BrittleTimeout[] {
  return brittleTimeoutsIn(testSource(file, source))
}

function brittleTimeoutsIn(src: TestSource): BrittleTimeout[] {
  const { file, source, lines } = src
  if (!LITERAL_TIMEOUT_RE.test(source) || ![...SYNC_SPAWNERS].some(name => source.includes(name)))
    return []
  const sf = src.sf()
  const annotated = (call: ts.CallExpression): boolean => {
    const first = sf.getLineAndCharacterOfPosition(call.getStart(sf)).line
    const last = sf.getLineAndCharacterOfPosition(call.getEnd()).line
    return lines
      .slice(Math.max(0, first - 1), last + 1)
      .some(l => l.includes(INTENTIONAL_SHORT_TIMEOUT))
  }
  const out: BrittleTimeout[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = calleeName(node)
      if (callee !== null && SYNC_SPAWNERS.has(callee) && !annotated(node)) {
        for (const arg of node.arguments) {
          if (!ts.isObjectLiteralExpression(arg)) continue
          for (const p of arg.properties) {
            if (!ts.isPropertyAssignment(p) || p.name.getText(sf) !== 'timeout') continue
            const ms = literalMs(p.initializer)
            if (ms !== null && ms < MIN_TEST_SUBPROCESS_TIMEOUT_MS) {
              const line = sf.getLineAndCharacterOfPosition(p.getStart(sf)).line + 1
              out.push({ file, line, callee, ms })
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Child-process spawners: a test block calling one directly pays a Node/bash cold start on a contended gate host. */
const SPAWNERS: ReadonlySet<string> = new Set([
  ...SYNC_SPAWNERS,
  'execFile',
  'spawn',
  'spawnAsync',
  'execFileAsync',
  'spawnDisposable',
])
const TEST_BLOCKS: ReadonlySet<string> = new Set(['it', 'test'])
const MIN_SPAWNING_TEST_TIMEOUT_MS = 25_000

/** Legacy spawning `it`/`test` blocks under the case floor when the rule landed. Shrink-only, like the baseline above. */
const SPAWNING_TEST_BASELINE_BY_FILE: Readonly<Record<string, number>> = Object.freeze({
  'tests/coord-backlog-drainer.test.ts': 3,
  'tests/council-to-wave-ledger.test.ts': 1,
  'tests/dag-inbox-deadline-and-watchdog-triage.test.ts': 1,
  'tests/dispatch-after-branch-fresh-ref-landing.test.ts': 1,
  'tests/flaky-merge-batch-sandbox.test.ts': 1,
  'tests/kovo-dispatch-after-branch-fresh-base.test.ts': 1,
  'tests/kovo-dispatch-compact-done-root-cause.test.ts': 1,
  'tests/kovo-dispatch-dag-append.test.ts': 1,
  'tests/kovo-dispatch-dag-inbox-companion-lease.test.ts': 1,
  'tests/kovo-dispatch-lease-queue.test.ts': 4,
  'tests/kovo-why-run-health-and-kis-join.test.ts': 1,
  'tests/merge-lock-cross-impl.test.ts': 1,
  'tests/merge-lock-reclaim-race.test.ts': 1,
  'tests/merge-queue-daemon-lifecycle.test.ts': 1,
  'tests/merge-train-dag-waiter-state-dir.test.ts': 1,
  'tests/merge-train-orphan-repair-sweep.test.ts': 1,
  'tests/merge-train-repair-handoff.test.ts': 1,
  'tests/merge-train-standing-consumer-wait.test.ts': 1,
  'tests/post-merge-full-sweep-lock-takeover-race.test.ts': 1,
  'tests/proof-gt-cassette-climb.test.ts': 1,
  'tests/worker-activity-saw2xx-and-babysitter-crash.test.ts': 1,
  'tests/worker-bridge-surface.test.ts': 1,
  'tests/workspace-file-budget-gitignore-custody.test.ts': 2,
})

export type BrittleTestBlock = {
  readonly file: string
  readonly line: number
  readonly spawner: string
  readonly ms: number
}

/** `it(...)` / `test(...)` / `it.only(...)` / `t.test(...)`: a node:test (or vitest) case registration. */
function isTestBlock(call: ts.CallExpression): boolean {
  const e = call.expression
  if (ts.isIdentifier(e)) return TEST_BLOCKS.has(e.text)
  if (!ts.isPropertyAccessExpression(e)) return false
  return (
    TEST_BLOCKS.has(e.name.text) ||
    (ts.isIdentifier(e.expression) && TEST_BLOCKS.has(e.expression.text))
  )
}

function firstSpawner(fn: ts.Node): string | null {
  let found: string | null = null
  const visit = (node: ts.Node): void => {
    if (found !== null) return
    if (ts.isCallExpression(node)) {
      const callee = calleeName(node)
      if (callee !== null && SPAWNERS.has(callee)) return void (found = callee)
    }
    ts.forEachChild(node, visit)
  }
  visit(fn)
  return found
}

/**
 * Every `it`/`test` block whose own body calls a child-process spawner while its options carry a literal
 * `timeout` under {@link MIN_SPAWNING_TEST_TIMEOUT_MS}: the case budget, not the child, then flakes under gate load.
 */
export function findBrittleSpawningTests(file: string, source: string): BrittleTestBlock[] {
  return brittleSpawningTestsIn(testSource(file, source))
}

function brittleSpawningTestsIn(src: TestSource): BrittleTestBlock[] {
  const { file, source } = src
  if (!LITERAL_TIMEOUT_RE.test(source) || ![...SPAWNERS].some(name => source.includes(name)))
    return []
  const sf = src.sf()
  const out: BrittleTestBlock[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && isTestBlock(node)) {
      const opts = node.arguments.find(ts.isObjectLiteralExpression)
      const timeout = opts?.properties.find(
        (p): p is ts.PropertyAssignment =>
          ts.isPropertyAssignment(p) && p.name.getText(sf) === 'timeout',
      )
      const ms = timeout ? literalMs(timeout.initializer) : null
      const body = node.arguments.find(a => ts.isArrowFunction(a) || ts.isFunctionExpression(a))
      const spawner =
        ms !== null && ms < MIN_SPAWNING_TEST_TIMEOUT_MS && body ? firstSpawner(body) : null
      if (spawner !== null && ms !== null && !annotatedAt(src, node, INTENTIONAL_SHORT_TIMEOUT)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        out.push({ file, line, spawner, ms })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/**
 * Host kovo state roots a test must never touch: `~/.config/kovo` (state, ledgers, locks) and `~/.cache/kovo` (caches,
 * seeds, slots, ssh ControlMaster sockets). `~/.cache/kovo/tmp` is the sanctioned scratch root (`KOVO_TMPDIR`): a
 * test `mkdtemp`s its private dir there, so that subtree is isolation, not host state.
 */
const HOST_STATE_ROOTS: readonly (readonly string[])[] = [
  ['.config', 'kovo'],
  ['.cache', 'kovo'],
]
const SCRATCH_ROOT: readonly string[] = ['.cache', 'kovo', 'tmp']
const HOST_STATE_OK = '@hermetic-home'

/** Legacy real-home kovo state paths when the rule landed. Shrink-only. */
const HOST_STATE_BASELINE_BY_FILE: Readonly<Record<string, number>> = Object.freeze({
  'tests/proof-gt-replay-cli.test.ts': 1,
})

export type HostStatePath = { readonly file: string; readonly line: number; readonly path: string }

/** `homedir()` / `os.homedir()` / `process.env.HOME` (optionally `?? ''`): the real operator home of the test. */
function isHomeRoot(expr: ts.Expression): boolean {
  const node = unwrapExpression(expr)
  if (ts.isBinaryExpression(node)) {
    const k = node.operatorToken.kind
    return (
      (k === ts.SyntaxKind.QuestionQuestionToken || k === ts.SyntaxKind.BarBarToken) &&
      isHomeRoot(node.left)
    )
  }
  if (ts.isCallExpression(node))
    return calleeName(node) === 'homedir' && node.arguments.length === 0
  return (
    ts.isPropertyAccessExpression(node) &&
    node.name.text === 'HOME' &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'env' &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'process'
  )
}

const startsWith = (segs: readonly string[], prefix: readonly string[]): boolean =>
  prefix.every((p, i) => segs[i] === p)

/** The home-relative segments when they land in a host kovo state root outside the scratch subtree, else null. */
function hostStateSegs(rest: readonly string[]): string[] | null {
  const segs = rest.flatMap(r => r.split('/')).filter(s => s !== '' && s !== '.')
  if (!HOST_STATE_ROOTS.some(root => startsWith(segs, root))) return null
  return startsWith(segs, SCRATCH_ROOT) ? null : segs
}

/** Leading string-literal segments of a path joiner call after its home root (stops at the first dynamic one). */
function literalTail(args: readonly ts.Expression[]): string[] {
  const out: string[] = []
  for (const a of args) {
    if (!ts.isStringLiteralLike(a)) break
    out.push(a.text)
  }
  return out
}

/**
 * Every path a test builds from the real home into host kovo state: `join(homedir(), '.cache', 'kovo', ...)`,
 * `` `${process.env.HOME}/.config/kovo/x` ``, and `~/` / `$HOME/` literals handed to a child process (its shell
 * expands them). A test isolates by pointing `HOME` / `XDG_*` / `KOVO_*_DIR` at a mkdtemp dir instead.
 */
export function findHostStatePaths(file: string, source: string): HostStatePath[] {
  return hostStatePathsIn(testSource(file, source))
}

const HOME_ROOT_TEXT = ['homedir(', 'env.HOME', '~/', '$HOME', '${HOME}'] as const

function hostStatePathsIn(src: TestSource): HostStatePath[] {
  const { file, source } = src
  if (!source.includes('kovo') || !(source.includes('.cache') || source.includes('.config')))
    return []
  if (!HOME_ROOT_TEXT.some(t => source.includes(t))) return []
  const sf = src.sf()
  const out: HostStatePath[] = []
  const report = (node: ts.Node, segs: readonly string[]): void => {
    if (annotatedAt(src, node, HOST_STATE_OK)) return
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    out.push({ file, line, path: `~/${segs.join('/')}` })
  }
  const visit = (node: ts.Node, inSpawn: boolean): void => {
    if (ts.isCallExpression(node)) {
      const [root, ...rest] = node.arguments
      const name = calleeName(node)
      if ((name === 'join' || name === 'resolve') && root !== undefined && isHomeRoot(root)) {
        const segs = hostStateSegs(literalTail(rest))
        if (segs !== null) report(node, segs)
      }
    } else if (ts.isTemplateExpression(node) && node.head.text === '') {
      const [span] = node.templateSpans
      if (span !== undefined && isHomeRoot(span.expression)) {
        const segs = hostStateSegs([span.literal.text])
        if (segs !== null) report(node, segs)
      }
    } else if (inSpawn && (ts.isStringLiteralLike(node) || ts.isTemplateHead(node))) {
      for (const m of node.text.matchAll(/(?:~|\$HOME|\$\{HOME\})\/(\S+)/g)) {
        const segs = hostStateSegs([m[1]!])
        if (segs !== null) report(node, segs)
      }
    }
    const spawning = inSpawn || (ts.isCallExpression(node) && SPAWNERS.has(calleeName(node) ?? ''))
    ts.forEachChild(node, child => visit(child, spawning))
  }
  visit(sf, false)
  return out
}

function testSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : testSources(path)
    return e.isFile() && /\.m?ts$/.test(e.name) ? [path] : []
  })
}

/** One shrink-only per-file baseline per rule: a file may never exceed its count (absent = 0). */
export type BrittleRule = 'sync-spawn-timeout' | 'spawning-test-timeout' | 'host-state-path'
const BASELINES: Readonly<Record<BrittleRule, Readonly<Record<string, number>>>> = {
  'sync-spawn-timeout': BASELINE_BY_FILE,
  'spawning-test-timeout': SPAWNING_TEST_BASELINE_BY_FILE,
  'host-state-path': HOST_STATE_BASELINE_BY_FILE,
}
type BaselineRow = {
  readonly rule: BrittleRule
  readonly file: string
  readonly count: number
  readonly allowed: number
}

export type BrittleTimeoutReport = {
  readonly violations: readonly BrittleTimeout[]
  readonly spawningTests: readonly BrittleTestBlock[]
  readonly hostStatePaths: readonly HostStatePath[]
  readonly overBaseline: readonly BaselineRow[]
  readonly belowBaseline: readonly BaselineRow[]
}

function baselineRows(
  rule: BrittleRule,
  hits: readonly { readonly file: string }[],
): BaselineRow[] {
  const baseline = BASELINES[rule]
  const counts = new Map<string, number>()
  for (const v of hits) counts.set(v.file, (counts.get(v.file) ?? 0) + 1)
  return [...new Set([...counts.keys(), ...Object.keys(baseline)])]
    .sort()
    .map(file => ({ rule, file, count: counts.get(file) ?? 0, allowed: baseline[file] ?? 0 }))
}

export function scanBrittleTestTimeouts(root: string): BrittleTimeoutReport {
  const sources = testSources(join(root, 'tests')).map(abs =>
    testSource(relative(root, abs).split('\\').join('/'), readFileSync(abs, 'utf8')),
  )
  const violations = sources.flatMap(brittleTimeoutsIn)
  const spawningTests = sources.flatMap(brittleSpawningTestsIn)
  const hostStatePaths = sources.flatMap(hostStatePathsIn)
  const rows = [
    ...baselineRows('sync-spawn-timeout', violations),
    ...baselineRows('spawning-test-timeout', spawningTests),
    ...baselineRows('host-state-path', hostStatePaths),
  ]
  return {
    violations,
    spawningTests,
    hostStatePaths,
    overBaseline: rows.filter(r => r.count > r.allowed),
    belowBaseline: rows.filter(r => r.count < r.allowed),
  }
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let root = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let json = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') json = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`check-no-brittle-test-timeouts: unknown argument ${a}\n`)
      return 2
    }
  }
  const report = scanBrittleTestTimeouts(root)
  const over = (rule: BrittleRule) =>
    new Set(report.overBaseline.filter(r => r.rule === rule).map(r => r.file))
  const err = (line: string) => process.stderr.write(`${line}\n`)
  if (json) process.stdout.write(`${JSON.stringify(report)}\n`)
  else {
    const overSync = over('sync-spawn-timeout')
    for (const v of report.violations.filter(v => overSync.has(v.file)))
      err(
        `${v.file}:${v.line}: ${v.callee}({ timeout: ${v.ms} }) < ${MIN_TEST_SUBPROCESS_TIMEOUT_MS}ms; raise it to a ` +
          `contention-safe ceiling (>= 30_000) or annotate // ${INTENTIONAL_SHORT_TIMEOUT}`,
      )
    const overTests = over('spawning-test-timeout')
    for (const v of report.spawningTests.filter(v => overTests.has(v.file)))
      err(
        `${v.file}:${v.line}: test block spawns a child process (${v.spawner}) under { timeout: ${v.ms} } < ` +
          `${MIN_SPAWNING_TEST_TIMEOUT_MS}ms; drive the module in-process, overlap the children, or drop the case ` +
          `timeout (the runner's budget is the clock), or annotate // ${INTENTIONAL_SHORT_TIMEOUT}`,
      )
    const overHome = over('host-state-path')
    for (const v of report.hostStatePaths.filter(v => overHome.has(v.file)))
      err(
        `${v.file}:${v.line}: test reaches host state ${v.path}; point HOME / XDG_CACHE_HOME / KOVO_*_DIR at a mkdtemp ` +
          `dir (scratch under ~/.cache/kovo/tmp is fine) or annotate // ${HOST_STATE_OK}`,
      )
    for (const r of report.belowBaseline)
      process.stdout.write(
        `check-no-brittle-test-timeouts: ${r.file} retired ${r.allowed - r.count} ${r.rule}; lower its baseline to ` +
          `${r.count}\n`,
      )
    const sites =
      report.violations.length + report.spawningTests.length + report.hostStatePaths.length
    process.stdout.write(
      `check-no-brittle-test-timeouts: ${report.overBaseline.length === 0 ? 'PASS' : 'FAIL'} ` +
        `(${sites} legacy/brittle sites, ${report.overBaseline.length} file(s) over baseline)\n`,
    )
  }
  return report.overBaseline.length === 0 ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main()
