// @kernel @fixes R3-04
/**
 * R3-04 regression & history-replay test suite (`plans/claude_quality_3.md` §4):
 *  1. Complete confirmation-kernel file set (all 7 newly added files + retest-health) and
 *     TypeScript AST export-staleness test over `src/server/*.ts`.
 *  2. Generated `scripts/kernel-manifest.json` freshness (`scripts/gen-kernel-manifest.ts --check`)
 *     and drift detection on synthetic repos.
 *  3. Parity corpus `covers: { files[], classes[] }` completeness across all 40 cases.
 *  4. Kernel parity bedrock gate (`scripts/check-contract-change.ts`): real-process CLI runs over hermetic
 *     temp repos (corpus add / `Parity-case` / `Kernel-cosmetic` / `Kernel-move` / `Contract-change` authorize;
 *     corpus deletes, fabricated ids, and manifest demotions do not; unreadable manifests fail closed).
 *  5. Semantic `// @kernel` and `// @fixes <ID>` test tag parsing across all `r4-*.test.ts` suites.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isPureReexportShim,
  liveShimSplits,
  loadLiveShimPooling,
  loadRepoMoveLedger,
  resolveSplitTargets,
} from '../scripts/lib/path-aliases.ts'
import {
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  loadKernelManifestStrict,
  readKernelManifestAtGitRef,
} from '../scripts/kernel-manifest-membership.ts'
import {
  checkKernelManifestFreshness,
  generateKernelManifest,
  serializeKernelManifest,
} from '../scripts/gen-kernel-manifest.ts'
import type * as GenKernelManifest from '../scripts/gen-kernel-manifest.ts'
import { hasProtectedTestTag, parseTestFileTags, readTestFileTags } from '../scripts/test-tiers.ts'
import { kernelScanInputKey, memoKernelScan } from './helpers/kernel-scan-memo.ts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { runExportInWorker, withHeavyWalkSlot } from './helpers/run-export-in-worker.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GEN_MANIFEST_TS = join(REPO_ROOT, 'scripts/gen-kernel-manifest.ts')
const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')

/**
 * Hard wall-clock bound per child (git or a node CLI): a wedged child is SIGKILLed instead of pinning the suite.
 * Fixture git runs are hermetic: no global/system config (hooks, signing, templates, identity) leaks in; the
 * identity comes from the environment so a fresh repo needs no `git config` spawns.
 */
const CHILD_TIMEOUT_MS = 120_000

/**
 * Validated live-shim splits (`liveShimUntil`, `scripts/path-moves.json` + `path-moves.d/`) of the live repo:
 * `from` -> its verbatim split targets. A split whose shim / entries fail validation is absent (earns nothing).
 */
function validatedLiveSplits(): ReadonlyMap<string, readonly string[]> {
  const ledger = loadRepoMoveLedger(REPO_ROOT)
  const pooling = loadLiveShimPooling(REPO_ROOT, ledger)
  return new Map([...liveShimSplits(ledger)].filter(([from]) => pooling.canonicalOf.has(from)))
}
const HERMETIC_GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'R304 Tester',
  GIT_AUTHOR_EMAIL: 'r304-test@example.invalid',
  GIT_COMMITTER_NAME: 'R304 Tester',
  GIT_COMMITTER_EMAIL: 'r304-test@example.invalid',
}
const CHILD_BOUND = { timeout: CHILD_TIMEOUT_MS, killSignal: 'SIGKILL' } as const

/** `node scripts/check-contract-change.ts --root <repo> --base <ref>` under the hermetic git env. */
function runCheckContractCli(repo: string, base: string): ReturnType<typeof spawnSync> & { stderr: string } {
  return spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', base], {
    encoding: 'utf8',
    env: HERMETIC_GIT_ENV,
    ...CHILD_BOUND,
  })
}

interface NodeCliResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}

/**
 * Async `spawnSync(process.execPath, args, { encoding: 'utf8' })` equivalent: same exit status /
 * stdout / stderr capture, but lets the multi-second ts.Program CLI run on another core while this
 * process does its own in-process ts.Program work (the suite's wall-clock was the serial sum).
 */
function spawnNodeCli(args: readonly string[], heavy: 'live-repo' | 'synthetic'): Promise<NodeCliResult> {
  // A live-repo run shares the 2-slot heavy-walk cap with the workers (it builds its own ~1 GB ts.Program);
  // a synthetic run over a two-file fixture repo is light and starts at once instead of queueing behind
  // the live-repo scans.
  const run = () => new Promise<NodeCliResult>((resolvePromise, reject) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], ...CHILD_BOUND })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => { stdout += chunk })
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk })
    child.once('error', reject)
    child.once('close', (status) => resolvePromise({ status, stdout, stderr }))
  })
  const result = heavy === 'live-repo' ? withHeavyWalkSlot(run) : run()
  // Pre-handled: a run started at module load is awaited (and its rejection surfaced) by its own test.
  result.catch(() => {})
  return result
}

// Both live-repo walks start at module load, one per slot of the shared 2-slot heavy-walk limiter
// (run-export-in-worker.ts): at most two ~1 GB ts.Programs are alive at once (peak RSS well under a 7 GB
// CI runner), and neither ever queues behind the other. Freshness has exactly ONE live-repo walk: the real
// `gen-kernel-manifest.ts --check` CLI, which runs `checkKernelManifestFreshness` itself (plus the entry-root
// and verdict-tripwire checks). A second in-process freshness walk would take the third, queued slot and
// charge its scheduling-dependent wait to the freshness case's per-test timeout.
const GEN_MANIFEST_URL = pathToFileURL(GEN_MANIFEST_TS)
// The export scan runs the REAL gen-kernel-manifest.ts export on a worker thread (same args,
// structured-clone result): a per-file syntactic parse (no ts.Program) that overlaps the git-repo tests.
// Both live-repo scans go through the content-addressed kernel-scan memo: a hit returns exactly
// what the same scan computed over byte-identical inputs (src/**, its import closure, the manifest,
// path-moves.json, generator script, TS/Node versions); any input change recomputes cold.
const repoKernelExportScan = memoKernelScan(
  REPO_ROOT,
  'scanKernelExportFiles',
  () => runExportInWorker<typeof GenKernelManifest, 'scanKernelExportFiles'>(
    GEN_MANIFEST_URL, 'scanKernelExportFiles', REPO_ROOT),
  { encode: scan => [...scan.entries()], decode: entries => new Map(entries) },
)
const repoManifestCheckCli = memoKernelScan(
  REPO_ROOT,
  'gen-kernel-manifest-check-cli',
  () => spawnNodeCli([GEN_MANIFEST_TS, '--check'], 'live-repo'),
  // Exit 0/1 are the CLI's verdicts; anything else (signal, OOM, usage error) is never memoized.
  { cacheIf: res => res.status === 0 || res.status === 1 },
)

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(repo: string): (...args: string[]) => string {
  return (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: HERMETIC_GIT_ENV,
      ...CHILD_BOUND,
    }).trim()
}

function makeTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
  repo: string
  git: (...args: string[]) => string
} {
  const repo = makeTempDir(t, prefix)
  const git = gitIn(repo)
  makeFixtureRepo('empty-main', { repo })
  return { repo, git }
}

/** Confirmation-kernel membership: a non-test path listed in `scripts/kernel-manifest.json`. */
function isConfirmationKernelFile(relPath: string, rootDir: string = REPO_ROOT): boolean {
  return !/(?:\.test|\.spec)\.[^./]+$/i.test(relPath) && loadKernelManifestStrict(rootDir).files.has(relPath)
}

/** Every `tests/parity/corpus/*.json` case id -> its declared `covers` (schema validated by path-parity.test.ts). */
function loadParityCorpusCases(rootDir: string): Map<string, { covers?: { files: string[]; classes: string[] } }> {
  const dir = join(rootDir, 'tests/parity/corpus')
  const cases = new Map<string, { covers?: { files: string[]; classes: string[] } }>()
  for (const file of readdirSync(dir).filter(f => f.endsWith('.json')).sort()) {
    const raw = JSON.parse(readFileSync(join(dir, file), 'utf8')) as {
      id: string
      covers?: { files?: string[]; classes?: string[] }
    }
    const covers = raw.covers ? { files: raw.covers.files ?? [], classes: raw.covers.classes ?? [] } : undefined
    cases.set(raw.id, covers ? { covers } : {})
  }
  return cases
}

// ============================================================================
// 1. Complete kernel file set (live-repo export staleness + manifest freshness: section 6)
// ============================================================================

test('R3-04: isConfirmationKernelFile and kernel-manifest.json include all 7 previously missing kernel files', () => {
  const sevenMissingFiles = [
    'src/server/terminal-oracle-registry.ts',
    'src/server/verify-prove-handlers.ts',
    'src/server/verify-rpc.ts',
    'src/server/agent-script-proof.ts',
    'src/server/host-fact-log.ts',
    'src/server/causal-proof-compiler.ts',
    'src/server/composite-autodag.ts',
  ]
  const manifestFiles = loadKernelManifestStrict(REPO_ROOT).files
  assert.ok(manifestFiles, 'scripts/kernel-manifest.json must exist and load cleanly')

  // W4-A3 demoted verify-rpc / agent-script-proof to `src/server/verify/{rpc,script}/` (layer verify);
  // Cut C2 ejected non-verdict proposers/handlers (verify-prove-handlers, causal-proof-compiler, composite-autodag)
  // out of the pure de Bruijn confirmation kernel — their verdict authority is gated through these live kernel successors.
  // systemic-1160ddbd55 retired the `verify-claims.ts` TranscriptStore: the sealed `HostFactLog` is its custody successor.
  const demotedSuccessors: Record<string, string> = {
    'src/server/verify-rpc.ts': 'src/server/host-fact-log.ts',
    'src/server/agent-script-proof.ts': 'src/server/composite-receipt.ts',
    'src/server/verify-prove-handlers.ts': 'src/server/host-fact-log.ts',
    'src/server/causal-proof-compiler.ts': 'src/server/composite-terminal.ts',
    'src/server/composite-autodag.ts': 'src/server/composite-terminal.ts',
  }
  // A successor split by a validated live shim (`liveShimUntil`) lives on in its targets: EVERY target must be gated.
  const liveSplits = validatedLiveSplits()
  for (const [demoted, successor] of Object.entries(demotedSuccessors)) {
    assert.equal(isConfirmationKernelFile(demoted), false, `${demoted} left the kernel (W4-A3 / Cut C2)`)
    for (const file of liveSplits.get(successor) ?? [successor]) {
      assert.equal(isConfirmationKernelFile(file), true, `isConfirmationKernelFile must gate ${file}`)
      assert.equal(manifestFiles.has(file), true, `scripts/kernel-manifest.json must include ${file}`)
    }
  }

  for (const file of sevenMissingFiles.filter(f => !(f in demotedSuccessors))) {
    assert.equal(isConfirmationKernelFile(file), true, `isConfirmationKernelFile must gate ${file}`)
    assert.equal(manifestFiles.has(file), true, `scripts/kernel-manifest.json must include ${file}`)
  }

  // R3-05 Opus S4: safe-regex.ts affects kernel verdicts (runUntrustedRegex) and stays inside the manifest;
  // non-kernel server files stay excluded.
  assert.equal(isConfirmationKernelFile('src/server/safe-regex.ts'), true)
  assert.equal(isConfirmationKernelFile('src/server/ui-server.ts'), false)
  assert.equal(isConfirmationKernelFile('src/server/store.ts'), false)
})

test('kernel-scan memo: key covers every scan input (src, import closure, manifest, ledger, generator) and nothing else', (t) => {
  const dir = makeTempDir(t, 'kernel-scan-key-')
  const files: Record<string, string> = {
    'src/server/oracle.ts': "import { w } from '../../worker/protocol.ts'\nexport function assessX() { return w }\n",
    'src/routes/page.tsx': 'export const page = 1\n',
    'worker/protocol.ts': "export { w } from './wire'\n",
    'worker/wire.ts': 'export const w = 1\n',
    'scripts/gen-kernel-manifest.ts': "import { a } from './lib/aliases.ts'\nexport const g = a\n",
    'scripts/lib/aliases.ts': 'export const a = 1\n',
    'scripts/kernel-manifest.json': '{"files":[]}\n',
    'scripts/path-moves.json': '{"moves":[]}\n',
    'tests/unrelated.test.ts': 'export {}\n',
    'docs/notes.md': '# notes\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const base = kernelScanInputKey(dir, true)
  assert.equal(kernelScanInputKey(dir, true), base, 'key is deterministic')
  for (const rel of Object.keys(files)) {
    writeFileSync(join(dir, rel), `${files[rel]}// edited\n`)
    const edited = kernelScanInputKey(dir, true)
    writeFileSync(join(dir, rel), files[rel]!)
    const isInput = !rel.startsWith('tests/') && !rel.startsWith('docs/')
    assert.equal(edited !== base, isInput, `${rel} ${isInput ? 'must' : 'must not'} change the key`)
  }
  // A newly resolvable import target changes the key (unresolved specifiers are hashed too).
  writeFileSync(join(dir, 'src/server/oracle.ts'), "import './later.ts'\nexport function assessX() {}\n")
  const unresolved = kernelScanInputKey(dir, true)
  writeFileSync(join(dir, 'src/server/later.ts'), 'export {}\n')
  assert.notEqual(kernelScanInputKey(dir, true), unresolved)
})

test('kernel-scan memo: hits skip the scan; corrupt, rejected, disabled, or mid-scan-edited results recompute', async (t) => {
  const root = makeTempDir(t, 'kernel-scan-root-')
  const memoDir = makeTempDir(t, 'kernel-scan-memo-')
  mkdirSync(join(root, 'src/server'), { recursive: true })
  writeFileSync(join(root, 'src/server/a.ts'), 'export const a = 1\n')
  let calls = 0
  const scan = () => Promise.resolve(new Map([['src/server/a.ts', [`assessA${++calls}`]]]))
  const codec = { dir: memoDir, encode: (m: Map<string, string[]>) => [...m.entries()], decode: (e: [string, string[]][]) => new Map(e) }
  const first = await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(kernelScanInputKey(root, true), kernelScanInputKey(root))
  const second = await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(calls, 1, 'a hit must not rerun the scan')
  assert.deepEqual(second, first)
  assert.ok(second instanceof Map)

  const [entry] = readdirSync(memoDir).filter(f => f.startsWith('scan-'))
  writeFileSync(join(memoDir, entry!), '{"schema":"kovo-kernel-scan-memo-v1","kind":"scan","key":"other","value":[]}')
  assert.deepEqual(await memoKernelScan(root, 'scan', scan, codec), new Map([['src/server/a.ts', ['assessA2']]]))
  writeFileSync(join(memoDir, entry!), '{torn')
  await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(calls, 3, 'mismatched and corrupt entries are recomputed, never trusted')

  await memoKernelScan(root, 'cli', () => Promise.resolve({ status: null }), { dir: memoDir, cacheIf: r => r.status === 0 })
  assert.equal(readdirSync(memoDir).some(f => f.startsWith('cli-')), false, 'cacheIf=false results are not stored')
  await memoKernelScan(root, 'scan', scan, { ...codec, dir: null })
  assert.equal(calls, 4, 'a disabled memo always recomputes')

  const editing = () => {
    writeFileSync(join(root, 'src/server/a.ts'), 'export const a = 2\n')
    return Promise.resolve('mid-edit')
  }
  await memoKernelScan(root, 'edited', editing, { dir: memoDir })
  assert.equal(readdirSync(memoDir).some(f => f.startsWith('edited-')), false, 'a result racing an input edit is not stored')
})

// ============================================================================
// 2. Parity corpus covers metadata completeness
// ============================================================================

test('R3-04 corpus covers: all 40 corpus files declare valid covers.files/classes covering every manifest file', () => {
  const manifestFiles = loadKernelManifestStrict(REPO_ROOT).files
  assert.ok(manifestFiles)

  const cases = loadParityCorpusCases(REPO_ROOT)
  assert.ok(cases.size >= 40, `expected >= 40 parity corpus cases, found ${cases.size}`)

  // W4-A1: the parity gate protects base ∪ head kernel files, so the historical path of a runner
  // demoted out of the kernel (kernel -> `src/server/verify/**`) stays citable while its ledger-recorded
  // D3=A shim is still live on disk; once the shim is deleted the entry must be re-pointed.
  const moveLedger = loadRepoMoveLedger(REPO_ROOT)
  const isLiveDemotionShim = (f: string): boolean =>
    moveLedger.moves.some(m => m.from === f && m.to.startsWith('src/server/verify/')) && isPureReexportShim(join(REPO_ROOT, f))

  // Cut C2 ejected non-verdict proposers/runners/judges from the pure confirmation kernel; historical parity
  // corpus entries citing them remain valid while every live manifest file still requires corpus coverage.
  const C2_EJECTED_KERNEL_FILES: ReadonlySet<string> = new Set([
    'src/server/verify-prove-handlers.ts',
    'src/server/retry-governor.ts',
    'src/server/kernel/support/boolean-pair.ts',
    // BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF: discovery-shared core primitive; its only kernel caller
    // (`structuralDiffNormalized`) was deleted, so it left the call-graph-reachable manifest.
    'src/server/core/text/response-similarity.ts',
    // C85-W0-CAP (D1=A): the availability verdict moved into kernel/support/oracle-availability.ts; the verify module
    // kept only host wiring and left the manifest, while its R3-05 pins still evidence the commits that touched it.
    'src/server/verify/coding-prove/run-capability-manifest.ts',
    // systemic-1160ddbd55: `HostFactLog.fromTranscriptStore` (the last kernel import of the 512-record TranscriptStore)
    // was retired, so verify-claims.ts left the manifest; its R3-05 pins still evidence the commits that touched it.
    'src/server/verify-claims.ts',
  ])
  // BLK-P1: the prod-dead floor verdict halves were deleted outright (no move-ledger destination); historical
  // corpus entries citing them stay valid evidence of the fail-closed cases they pinned.
  const DELETED_KERNEL_FILES: ReadonlySet<string> = new Set([
    'src/server/kernel/floor/engine-verdicts.ts',
    'src/server/kernel/floor/recipe-verdicts.ts',
    // BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR: prod-dead script-receipt verdict cores + unregistered RAR oracle.
    'src/server/kernel/receipts/script-replay.ts',
    'src/server/kernel/receipts/composite-script.ts',
    'src/server/kernel/oracles/rotated-artifact-replay.ts',
    // BL-DELETE-DUAL-PRINCIPAL-BINDING: unregistered K4 dual-principal binding oracle (facade-only binding).
    'src/server/kernel/oracles/dual-principal-binding.ts',
    // DJ-K2-GRAPH-CUTOVER-G1: the small-int FK legs moved onto the object-binding ledger (`mintedIntProof`,
    // kernel/support/object-binding-scope.ts); the deleted leaf stays cited by the pin that bound its deletion.
    'src/server/kernel/oracles/tenancy-secondary-fk-minted-int.ts',
    // BL-DELETE-POLICY-JUDGE-AND-FIX-PREDICATE: C2-ejected Tier-2 judge + 0-LLM Verify Fix predicate had zero
    // production producers (no `policyJudge` / `compileFixPredicate` wiring) and were deleted outright.
    'src/server/policy-judge.ts',
    'src/server/verify-fix-predicate.ts',
    // HEURISTIC-PURGE S2-113: its last consumer, the composite-only Gate-6 patch retest, had zero live producers.
    'src/server/retest-health.ts',
    // BL-DELETE-CAUSAL-PROOF-COMPILER: C2-ejected host Auto-DAG elaborator had zero production producers (no
    // `autoDagAugmenter` wiring) and was deleted outright; corpus receipts now cite their own causal edges.
    'src/server/causal-proof-compiler.ts',
    'src/server/composite-autodag.ts',
    // C84-W4-M1-OBJECT-ADDRESSING: the denied-control object binding moved verbatim into kernel/support/object-address.ts.
    'src/server/proof-kernel/control-object-address.ts',
    // WAVE2B-RBAC-PRG-REDIRECT-CONTROL: the probe-matched 3xx privileged-control credit was reverted and its module
    // deleted outright; the redirect-back FP pin cites it as evidence of the bypass it rejects.
    'src/server/kernel/support/control-redirect-outcome.ts',
    // R305-ITR-AFFORDANCE-CARVEOUT-REMOVED: the read-BFLA omitted-write-affordance carve-out was deleted outright
    // (read-BFLA parity requires the exact key set); the read-BFLA pins keep citing it to bind its removal.
    'src/server/kernel/support/read-bfla-affordance.ts',
    // PGI-OPTC-A3: the unwired PGI W1 run-grant composer, causal authority edge and bearer handle-flow cone (zero
    // production callers) were deleted outright; their FP pins keep citing them as evidence of the bypasses they rejected.
    'src/server/kernel/causal/run-grant-isolation.ts',
    'src/server/kernel/causal/adapters/tenancy-run-grant-adapter.ts',
    // HEURISTIC-PURGE-WAVE-2 K1 (S6-041, S6-042): the unwired causal `tenancy_canary` effect, its five adapter gates and
    // the unwired `retained_private_read` effect (zero coding-prove/ producers) were deleted outright; their FP pins keep
    // citing them as evidence of the bypasses they rejected.
    'src/server/kernel/causal/effects/tenancy-canary-effect.ts',
    'src/server/kernel/causal/adapters/tenancy-visibility-gates.ts',
    'src/server/kernel/causal/adapters/tenancy-object-binding-gates.ts',
    'src/server/kernel/causal/adapters/tenancy-window-grant.ts',
    'src/server/kernel/causal/adapters/tenancy-anon-refusal.ts',
    'src/server/kernel/causal/adapters/query-swap-denial-redirect.ts',
    'src/server/kernel/causal/effects/retained-read-effect.ts',
    // P2-2D-4a1: the legacy `compute_expr` oracle was deleted once its settlement cut over to the sealed `algebraic_eval`
    // round (`kernel/causal/adapters/algebraic-eval-adapter.ts`); its pins keep citing it and replay as rejections.
    'src/server/kernel/oracles/compute-expr.ts',
    'src/server/kernel/causal/handle-flow.ts',
    'src/server/kernel/causal/handle-flow-cone.ts',
    'src/server/kernel/causal/handle-flow-discharges.ts',
    'src/server/kernel/causal/handle-flow-issuer-args.ts',
    'src/server/kernel/causal/handle-flow-types.ts',
    'src/server/kernel/causal/authority-edge.ts',
    'src/server/kernel/causal/authority-edge-links.ts',
    // DJ-BL6-S3: zero-caller kernel orphans (count-only aggregate witness, structural differential, unused oracle-spec
    // IR) were deleted outright; their pins keep citing them as evidence of the fail-closed cases they bound.
    'src/server/kernel/oracles/tenancy-count-delta-witness.ts',
    'src/server/kernel/support/structural-diff.ts',
    'src/server/kernel/ir/oracle-spec.ts',
    // DJ-DBOP S3: the planted-row HTTP bridges were deleted (the DB ownership plane owns planted rows); their FP pins
    // keep citing them as evidence of the fail-closed cases they bound (the `-dbplant.ts` bridge's surviving sealed
    // response helpers are a recorded `scripts/path-moves.json` split into `tenancy-html-response-plane.ts`).
    'src/server/kernel/support/planted-row-read-binding.ts',
    'src/server/kernel/support/planted-row-target.ts',
    // P2-2B-5: the retired K4 `oob_custody` oracle and its address gate were deleted after the causal cutover
    // (`settleCausalProofRequest({ family: 'oob_custody' })`); their pins replay on the causal kernel and keep citing them.
    'src/server/kernel/oracles/oob-custody.ts',
    'src/server/kernel/support/oob-internal-address-gate.ts',
    // P2-2D-4a2: the legacy five-read `query_differential` oracle was cut over onto the six-arm observational_quotient
    // adapter (`settleQueryDifferentialRound`) and deleted; its FP pins replay on the adapter and keep citing it.
    'src/server/kernel/oracles/query-differential.ts',
    // LKD W0b: the `sca_corroborated_cve` evaluator had zero live producers and was deleted with its pointer arm; its FP pins
    // replay on the registry, which refuses the unregistered pointer, and keep citing it.
    'src/server/kernel/oracles/sca-corroborated-cve.ts',
    // AUTH-KERNEL-SIMPLIFICATION M6: the DB row-diff stage judges a prior round's exchange in full, so the re-send and
    // actor-reach readers were deleted; their FP pins still veto on `db-row-diff-run-vetoes.ts` and keep citing them.
    'src/server/kernel/causal/db-row-actor-reach.ts',
    'src/server/kernel/causal/db-row-prior-replay.ts',
    // KERNEL-AUDIT-WIDE W0-A1 (DEL-01, DEL-02): the `stream_wire_event` adapter and the `policy_toggle_diff` control (zero
    // live producers) were deleted outright; the FP pins that cover them alongside live files keep citing them.
    'src/server/kernel/causal/adapters/stream-wire-event-adapter.ts',
    'src/server/kernel/causal/policy-toggle.ts',
    // KERNEL-AUDIT-WIDE W2-E2C (FP41A-XFF: a): Tier-1 xff_ratelimit_bypass removed outright; rounds route to Tier-2 policy review.
    'src/server/kernel/oracles/xff-ratelimit-bypass.ts',
    // FP41B-ANTI-ABUSE: a: the Tier-1 evaluator was deleted; sealed rounds settle `effect_policy_open` for Tier 2.
    'src/server/kernel/oracles/anti-abuse-parity.ts',
  ])

  // Conserved live-shim coverage: a covers.files entry citing a validated live-shim split's `from` (its pure re-export
  // shim) stays valid, and its verbatim split targets inherit that coverage. Only `from -> targets`: a split target never
  // lends coverage sideways, and a genuinely new non-split kernel file still needs its own corpus case.
  const liveSplits = validatedLiveSplits()
  // Conserved move coverage: a covers.files entry citing the deleted source of a `scripts/path-moves.json` move stays
  // valid and lends its coverage to every recorded target (a verbatim move or a retired 1:N split is no genuinely new
  // kernel file). Only a source that no longer exists on disk and whose targets are all manifest files: an unrecorded
  // move, or a split with a target outside the manifest, still fails closed.
  const movedTargets = (f: string): readonly string[] => {
    if (existsSync(join(REPO_ROOT, f))) return []
    const targets = resolveSplitTargets(f, moveLedger)
    return targets.every(t => manifestFiles.has(t)) ? targets : []
  }

  const coveredKernelFiles = new Set<string>()
  for (const [id, meta] of cases) {
    assert.ok(meta.covers, `corpus case ${id} must declare covers: { files, classes }`)
    assert.ok(meta.covers.files.length > 0, `corpus case ${id} must declare non-empty covers.files`)
    assert.ok(meta.covers.classes.length > 0, `corpus case ${id} must declare non-empty covers.classes`)
    for (const f of meta.covers.files) {
      assert.ok(
        manifestFiles.has(f) ||
          liveSplits.has(f) ||
          isLiveDemotionShim(f) ||
          C2_EJECTED_KERNEL_FILES.has(f) ||
          DELETED_KERNEL_FILES.has(f) ||
          movedTargets(f).length > 0,
        `corpus case ${id} covers.files entry "${f}" is not in scripts/kernel-manifest.json`,
      )
      for (const covered of [f, ...(liveSplits.get(f) ?? []), ...movedTargets(f)]) coveredKernelFiles.add(covered)
    }
  }

  // LKD W0a: leaf -> the file its code moved out of. That file still re-exports it (so it is no pure shim and the move ledger
  // cannot record the split), and the pins citing it run the leaf's code. A row goes when a pin cites the leaf itself.
  // The custody bind's own source was deleted (W0b): its row names the evaluator whose pins run the leaf.
  // The sentinel scan (CC0405-C1) left `file-boundary.ts`, which imports it: that oracle's pins run the scan.
  const LKD_W0A_LEAF_SOURCES: ReadonlyMap<string, string> = new Map([
    ['src/server/core/http/rfc-transport-headers.ts', 'src/server/proof-kernel/reflection.ts'],
    ['src/server/core/receipts/host-minted-seal.ts', 'src/server/evidence-provenance.ts'],
    ['src/server/core/receipts/host-record-hmac.ts', 'src/server/kernel/invariants/crypto-forgery.ts'],
    ['src/server/core/receipts/receipt-records.ts', 'src/server/kernel/receipts/proof-receipt-2.ts'],
    ['src/server/core/receipts/receipt-schemas.ts', 'src/server/kernel/receipts/proof-receipt-1.ts'],
    ['src/server/core/receipts/recorded-request-body.ts', 'src/server/kernel/support/v8-family-evidence.ts'],
    ['src/server/kernel/support/boolean-parity-core.ts', 'src/server/proof-kernel/boolean-differential.ts'],
    ['src/server/kernel/support/decoded-sentinel-scan.ts', 'src/server/kernel/oracles/file-boundary.ts'],
    ['src/server/kernel/support/host-record-signature.ts', 'src/server/kernel/invariants/crypto-forgery.ts'],
    ['src/server/kernel/support/modern-saas-custody-bind.ts', 'src/server/kernel/oracles/signed-url-upload-policy.ts'],
    ['src/server/kernel/support/non-public-wire-stage.ts', 'src/server/proof-kernel/publicness.ts'],
    ['src/server/kernel/support/origin-and-body-primitives.ts', 'src/server/kernel/support/v8-family-evidence.ts'],
    ['src/server/kernel/support/wire-carrier-primitives.ts', 'src/server/proof-kernel/reflection.ts'],
  ])
  for (const [leaf, source] of LKD_W0A_LEAF_SOURCES)
    if (coveredKernelFiles.has(source) && existsSync(join(REPO_ROOT, source))) coveredKernelFiles.add(leaf)

  const uncoveredInCorpus = [...manifestFiles].filter(f => !coveredKernelFiles.has(f)).sort()
  assert.deepEqual(uncoveredInCorpus, [], `kernel manifest files with zero corpus covers: ${uncoveredInCorpus.join(', ')}`)
})

// ============================================================================
// 3. Kernel parity bedrock gate (real-process CLI over hermetic temp repos)
// ============================================================================

const KERNEL_A = 'src/server/kernel/a.ts'
const KERNEL_B = 'src/server/kernel/b.ts'

/** Temp repo with its own 2-file kernel manifest, one corpus case, and a non-kernel file; returns the base sha. */
function makeParityRepo(t: { after: (fn: () => void) => void }): { repo: string; git: (...a: string[]) => string; base: string } {
  const { repo, git } = makeTempGitRepo(t, 'cc-parity-')
  mkdirSync(join(repo, 'src/server/kernel'), { recursive: true })
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), `${JSON.stringify({ version: 1, files: [KERNEL_A, KERNEL_B] })}\n`)
  writeFileSync(join(repo, KERNEL_A), 'export const a = 1\n')
  writeFileSync(join(repo, KERNEL_B), 'export const b = 1\n')
  writeFileSync(join(repo, 'src/server/other.ts'), 'export const o = 1\n')
  writeFileSync(join(repo, 'tests/parity/corpus/known-case-fp.json'), `${JSON.stringify({ id: 'known-case-fp' })}\n`)
  git('add', '.')
  git('commit', '-m', 'init')
  return { repo, git, base: git('rev-parse', 'HEAD') }
}

function commitAll(git: (...a: string[]) => string, message: string): void {
  git('add', '-A')
  git('commit', '-m', message)
}

test('contract-change: non-kernel edits pass with zero trailers', (t) => {
  const { repo, git, base } = makeParityRepo(t)
  writeFileSync(join(repo, 'src/server/other.ts'), 'export const o = 2\n')
  commitAll(git, 'edit non-kernel file')
  const res = runCheckContractCli(repo, base)
  assert.equal(res.status, 0, res.stderr)
  assert.match(String(res.stdout), /contract-change \[committed \(.*\)\]: PASS \(no confirmation-kernel files changed/)
})

test('contract-change: kernel edit fails without corpus/trailer; JSON names the files; trailers and corpus adds authorize', (t) => {
  const { repo, git, base } = makeParityRepo(t)
  writeFileSync(join(repo, KERNEL_A), 'export const a = 2\n')
  commitAll(git, 'edit kernel without parity reference')

  const fail = runCheckContractCli(repo, base)
  assert.equal(fail.status, 1)
  // pre-enqueue-trailer-guards.mts VIOLATION_RE matches this exact prefix.
  assert.match(fail.stderr, /^contract-change \[.*\]: FAIL \(1 confirmation-kernel file\(s\) changed \(src\/server\/kernel\/a\.ts\)/)
  const json = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', base, '--json'], {
    encoding: 'utf8', env: HERMETIC_GIT_ENV, ...CHILD_BOUND,
  })
  assert.equal(json.status, 1)
  const parsed = JSON.parse(json.stdout) as {
    ok: boolean
    committed: { ok: boolean; parity: { kernelFilesTouched: string[]; reason: string } }
  }
  assert.equal(parsed.ok, false)
  assert.equal(parsed.committed.ok, false)
  assert.deepEqual(parsed.committed.parity.kernelFilesTouched, [KERNEL_A])
  assert.match(parsed.committed.parity.reason, /Parity-case: <id>/)

  // A fabricated Parity-case id authorizes nothing and is named in the failure.
  git('commit', '--amend', '-m', 'edit kernel\n\nParity-case: fabricated-id-999')
  const badId = runCheckContractCli(repo, base)
  assert.equal(badId.status, 1)
  assert.ok(badId.stderr.includes('fabricated-id-999'), badId.stderr)

  // The retired `Kernel-move:` lane authorizes nothing (R3-05 no longer verifies move claims).
  git('commit', '--amend', '-m', 'edit kernel\n\nKernel-move: ARCH-W4-01')
  const retiredMove = runCheckContractCli(repo, base)
  assert.equal(retiredMove.status, 1, String(retiredMove.stdout))

  for (const trailer of [
    'Parity-case: known-case-fp',
    'Kernel-cosmetic: comment-only rewording',
    'Contract-change: KERNEL_A intentional verdict change',
  ]) {
    git('commit', '--amend', '-m', `edit kernel\n\n${trailer}`)
    const pass = runCheckContractCli(repo, base)
    assert.equal(pass.status, 0, `${trailer}: ${pass.stderr}`)
    assert.ok(String(pass.stdout).includes(trailer), String(pass.stdout))
  }

  // An added corpus case authorizes the range without any trailer; any earlier commit's trailer also covers it.
  git('commit', '--amend', '-m', 'edit kernel')
  writeFileSync(join(repo, 'tests/parity/corpus/new-case-tp.json'), `${JSON.stringify({ id: 'new-case-tp' })}\n`)
  commitAll(git, 'add parity case')
  const corpus = runCheckContractCli(repo, base)
  assert.equal(corpus.status, 0, corpus.stderr)
  assert.match(String(corpus.stdout), /covered by 1 parity corpus case/)
})

test('contract-change: deleting a corpus case or demoting a kernel file out of the manifest never authorizes itself', (t) => {
  const { repo, git, base } = makeParityRepo(t)
  writeFileSync(join(repo, KERNEL_A), 'export const a = 3\n')
  rmSync(join(repo, 'tests/parity/corpus/known-case-fp.json'))
  commitAll(git, 'edit kernel and delete a corpus pin')
  assert.equal(runCheckContractCli(repo, base).status, 1, 'a deleted corpus case is not parity coverage')

  // Demotion: B leaves the HEAD manifest in the same range it is edited; base membership still gates it.
  const demo = makeParityRepo(t)
  writeFileSync(join(demo.repo, 'scripts/kernel-manifest.json'), `${JSON.stringify({ version: 1, files: [KERNEL_A] })}\n`)
  writeFileSync(join(demo.repo, KERNEL_B), 'export const b = 99\n')
  commitAll(demo.git, 'demote and edit b')
  const demoted = runCheckContractCli(demo.repo, demo.base)
  assert.equal(demoted.status, 1)
  assert.ok(demoted.stderr.includes(KERNEL_B), demoted.stderr)
})

test('contract-change: unreadable kernel manifest and unknown CLI flags fail closed', (t) => {
  const { repo, git, base } = makeParityRepo(t)
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), '{"version":1,"files":[]}\n')
  commitAll(git, 'break manifest')
  const res = runCheckContractCli(repo, base)
  assert.equal(res.status, 1)
  assert.match(res.stderr, /parity gate fails closed/)
  const usage = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--bogus'], { encoding: 'utf8', ...CHILD_BOUND })
  assert.equal(usage.status, 2)
})

// ============================================================================
// 4. Semantic @kernel / @fixes test tag parsing
// ============================================================================

test('R3-04 semantic test tags: 13/13 r4-*.test.ts suites carry @kernel+@fixes and the tag parser protects any filename', (t) => {
  const r4Files = readdirSync(join(REPO_ROOT, 'tests'))
    .filter(f => f.startsWith('r4-') && f.endsWith('.test.ts'))
    .sort()
  assert.equal(r4Files.length, 13, `expected 13 r4-*.test.ts suites, found ${r4Files.length}`)

  for (const file of r4Files) {
    const rel = `tests/${file}`
    const tags = readTestFileTags(rel, REPO_ROOT)
    assert.equal(tags.kernel, true, `${rel} must carry // @kernel header tag`)
    assert.ok(tags.fixes.length > 0, `${rel} must carry // @fixes <ID> header tag`)
    assert.equal(hasProtectedTestTag(tags), true)
  }

  // Verify parser handles single-line, multi-line, JSDoc, and ignores tags inside code bodies.
  assert.deepEqual(parseTestFileTags('// @kernel @fixes R4-C-1, R4-C-3\nimport assert from "node:assert"\n'), {
    kernel: true,
    fixes: ['R4-C-1', 'R4-C-3'],
  })
  assert.deepEqual(parseTestFileTags('/**\n * @kernel\n * @fixes R3-04\n */\nexport {}\n'), {
    kernel: true,
    fixes: ['R3-04'],
  })
  assert.deepEqual(parseTestFileTags('const x = 1\n// @kernel\n'), {
    kernel: false,
    fixes: [],
  })

  // Arbitrary filename (no r2-/r3-/oracle/security prefix!) is protected solely by its semantic tag.
  const dir = makeTempDir(t, 'r304-tags-')
  mkdirSync(join(dir, 'tests'), { recursive: true })
  writeFileSync(join(dir, 'tests/custom-invariant.test.ts'), '// @kernel @fixes R5-01\nassert.equal(x, 10)\n')
  writeFileSync(join(dir, 'tests/plain-ui-helper.test.ts'), '// helper\nassert.equal(x, 10)\n')
  assert.equal(hasProtectedTestTag(readTestFileTags('tests/custom-invariant.test.ts', dir)), true)
  assert.equal(hasProtectedTestTag(readTestFileTags('tests/plain-ui-helper.test.ts', dir)), false)
})

// ============================================================================
// 6. Live-repo scans (export staleness + ts.Program manifest freshness) — declared LAST on purpose
// ============================================================================
// The two live-repo scans start at module load (syntactic export scan on a worker thread, `--check` CLI in a
// child process); declaring the tests that await them last lets the main thread run the ~2.5s of serial
// git-repo tests above while they run, instead of idling on them first.

test('R3-04 export staleness: every src/server/*.ts exporting assess*, verify*Receipt, or evaluate*Oracle is gated', async () => {
  const manifestFiles = loadKernelManifestStrict(REPO_ROOT).files
  assert.ok(manifestFiles, 'scripts/kernel-manifest.json must exist')

  const exportedKernelFiles = await repoKernelExportScan
  assert.ok(exportedKernelFiles.size >= 8, `expected >= 8 server files with kernel export signatures, found ${exportedKernelFiles.size}`)

  const missingFromGate: string[] = []
  const missingFromManifest: string[] = []
  for (const [relFile, symbols] of exportedKernelFiles) {
    if (!isConfirmationKernelFile(relFile, REPO_ROOT)) {
      missingFromGate.push(`${relFile} (${symbols.join(', ')})`)
    }
    if (!manifestFiles.has(relFile)) {
      missingFromManifest.push(`${relFile} (${symbols.join(', ')})`)
    }
  }
  assert.deepEqual(missingFromGate, [], `ungated kernel-exporting files: ${missingFromGate.join('; ')}`)
  assert.deepEqual(missingFromManifest, [], `manifest-missing kernel-exporting files: ${missingFromManifest.join('; ')}`)
})

test('R3-04 manifest freshness: scripts/kernel-manifest.json matches ts.Program output and fails when stale', async (t) => {
  // Synthetic-repo half first: its in-process ts.Program work and unslotted CLI run overlap the live-repo
  // `--check` CLI (started at module load) instead of starting only after it settles.
  // Adding a new file exporting `assessSyntheticOracle` makes a prior manifest stale.
  const dir = makeTempDir(t, 'r304-manifest-')
  mkdirSync(join(dir, 'src/server'), { recursive: true })
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  writeFileSync(
    join(dir, 'src/server/proof-receipt.ts'),
    "import { helperCheck } from './receipt-helper.ts'\nexport function verifyReceipt(): boolean { return helperCheck() }\n",
  )
  writeFileSync(
    join(dir, 'src/server/receipt-helper.ts'),
    'export function helperCheck(): boolean { return true }\n',
  )

  const initial = generateKernelManifest(dir)
  assert.deepEqual(initial.files, ['src/server/proof-receipt.ts', 'src/server/receipt-helper.ts'])
  writeFileSync(join(dir, 'scripts/kernel-manifest.json'), serializeKernelManifest(initial))
  assert.equal(checkKernelManifestFreshness(dir).ok, true)
  // Custom manifest is consumed by isConfirmationKernelFile(file, dir).
  assert.equal(isConfirmationKernelFile('src/server/receipt-helper.ts', dir), true)

  // Introduce a new oracle-exporting file without regenerating the manifest -> staleness check MUST FAIL!
  writeFileSync(
    join(dir, 'src/server/new-oracle.ts'),
    'export function assessSyntheticOracle(): boolean { return false }\n',
  )
  // The synthetic-repo CLI run only reads the now-stale tree, so it overlaps the in-process check.
  const cliFailRun = spawnNodeCli([GEN_MANIFEST_TS, '--check', '--root', dir], 'synthetic')
  const stale = checkKernelManifestFreshness(dir)
  assert.equal(stale.ok, false, 'adding an assess* file without regenerating manifest must fail freshness')
  assert.deepEqual(stale.addedFiles, ['src/server/new-oracle.ts'])

  // Live repo: the committed manifest matches ts.Program output. The real CLI runs checkKernelManifestFreshness
  // and names any drift (missing=/extra=) on stderr; PASS also covers entry roots and the verdict tripwire.
  const cliPass = await repoManifestCheckCli
  assert.equal(cliPass.status, 0, `gen-kernel-manifest.ts --check failed: ${cliPass.stderr}`)
  assert.ok(cliPass.stdout.includes('PASS'))

  const cliFail = await cliFailRun
  assert.equal(cliFail.status, 1)
  assert.ok(cliFail.stderr.includes('src/server/new-oracle.ts'))
})

test('readKernelManifestAtGitRef: absent manifest is null, bad ref and non-repo throw, present parses', t => {
  const repo = mkdtempSync(join(tmpdir(), 'km-at-ref-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
      },
    ).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  assert.equal(readKernelManifestAtGitRef(repo, 'HEAD'), null)
  assert.throws(() => readKernelManifestAtGitRef(repo, 'no-such-ref'), KernelManifestError)
  const notRepo = mkdtempSync(join(tmpdir(), 'km-not-repo-'))
  t.after(() => rmSync(notRepo, { recursive: true, force: true }))
  assert.throws(() => readKernelManifestAtGitRef(notRepo, 'HEAD'), KernelManifestError)
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, KERNEL_MANIFEST_REL_PATH),
    JSON.stringify({ version: 1, files: ['src/k.ts'] }),
  )
  git('add', '.')
  git('commit', '-q', '-m', 'manifest')
  assert.deepEqual([...(readKernelManifestAtGitRef(repo, 'HEAD') ?? [])], ['src/k.ts'])
})
