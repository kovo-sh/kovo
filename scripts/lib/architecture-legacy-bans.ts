/**
 * G6 permanent legacy-path bans (C47-MWPI W2-S2) for `scripts/check-architecture-ratchets.ts`. Absolute, never
 * baselined: one hit fails the ratchet and `--update-baseline` refuses while any hit remains.
 *
 * Every non-test source file under `src/`, `worker/` and `scripts/` (minus `node_modules`) is scanned for:
 *   legacy-module-file   — a file named after a deleted module (`solo-lead`, `coordinator-loop`,
 *                          `coordinator-host-notice`, `route-family-lock`, `tenant-custody-lease`,
 *                          `host-timeout-breaker`). Their canonical successors: the fused Universal Root Agent,
 *                          `OriginQuiesceBarrier`, `OriginBudgetBreaker`.
 *   legacy-module-import — an import / specifier string that names one of those modules.
 *   legacy-symbol        — a deleted dual-path symbol: the adaptive burn-rate ramp (`createAdaptiveWorkerConcurrency*`,
 *                          `shouldSpawnAdditionalWorker*`), the surface-scaled asset width
 *                          (`resolveSurfaceScaledConcurrency`, `resolveV9AssetConcurrency`), `HostTimeoutBreaker`,
 *                          the tenant custody lease, `RouteFamilyRwLock`, and the arena `withSingleLane` env pin.
 *   worker-concurrency-env-write — assigning or deleting `process.env` worker-concurrency keys (lane topology goes
 *                          through `KovoEngineConfig.concurrencyTopology`, never a process-global env mutation).
 *
 * C58 zero-compose lab boot bans (same scan; `src/` + `worker/` product code only for the engine spawn rule):
 *   raw-container-engine-spawn — `spawn` / `spawnSync` / `execFile*` / `exec*` / `spawnDisposable` launching a literal
 *                          `docker` / `podman` binary outside `src/server/runtime/lab/container-engine-runner.ts`
 *                          (every engine argv goes through its SANDBOX-RULE admission).
 *   legacy-lab-module      — a file or import specifier named `repo-exec-egress-proxy` (retired egress sidecar).
 *   legacy-lab-symbol      — `resolveStartCommand`, `detectLabDatabaseKind`, `LAB_PROXY_SCRIPT` (retired by the closed
 *                          `LabBootPlan` + self-contained lab relay).
 * Sites the C58 cutover has not deleted yet are listed exactly (rule + file) in `C58_CUTOVER_PENDING_SITES`; the list
 * only shrinks, and a resurrection in any other file fails at once.
 *
 * Whole-line comments are skipped for the line rules, so history notes may still name a deleted path. This module and
 * the ratchet CLI that reports it are the only files exempt from the line rules.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

export type LegacyBanRuleId =
  | 'legacy-module-file'
  | 'legacy-module-import'
  | 'legacy-symbol'
  | 'worker-concurrency-env-write'
  | 'raw-container-engine-spawn'
  | 'legacy-lab-module'
  | 'legacy-lab-symbol'

export interface LegacyBanHit {
  readonly rule: LegacyBanRuleId
  /** Repo-relative path. */
  readonly file: string
  /** 1-based line (`0` for a file-level hit). */
  readonly line: number
  readonly match: string
  readonly hint: string
}

const BAN_ROOTS: readonly string[] = Object.freeze(['src', 'worker', 'scripts'])
const SELF_EXEMPT: ReadonlySet<string> = new Set([
  'scripts/lib/architecture-legacy-bans.ts',
  'scripts/check-architecture-ratchets.ts',
])
const SOURCE_FILE_RE = /\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$/
const COMMENT_LINE_RE = /^\s*(?:\/\/|\/\*|\*)/

const MODULE_FILE_RE =
  /^(?:solo-lead|coordinator-loop|coordinator-host-notice|route-family-lock|tenant-custody-lease|host-timeout-breaker)(?:\.d)?\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/
const MODULE_SPECIFIER_RE =
  /['"`](?:[^'"`]*\/)?(?:solo-lead|coordinator-loop|coordinator-host-notice|route-family-lock|tenant-custody-lease|host-timeout-breaker)(?:\.[cm]?[jt]sx?)?['"`]/
const SYMBOL_RE =
  /\b(?:createAdaptiveWorkerConcurrency(?:With)?|shouldSpawnAdditionalWorker(?:With)?|AdaptiveWorkerConcurrency(?:Input)?|resolveSurfaceScaledConcurrency|SWARM_SURFACE_SCALED_CONCURRENCY|resolveV9AssetConcurrency|HostTimeoutBreaker|createTenantCustodyLease|TenantCustodyLease|tenantCustodyLease|RouteFamilyRwLock|withSingleLane)\b/
const ENV_WRITE_RE =
  /\bprocess\.env(?:\.KOVO_WORKER_CONCURRENCY\b|\[[^\]]*WORKER_CONCURRENCY[^\]]*\])\s*(?:\?\?|\|\||&&)?=(?!=)|\bdelete\s+process\.env(?:\.KOVO_WORKER_CONCURRENCY\b|\[[^\]]*WORKER_CONCURRENCY[^\]]*\])/

const ENGINE_SPAWN_RE =
  /\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\(\s*['"`](?:docker|podman)['"`]|\bspawnDisposable\([^,()]*,\s*['"`](?:docker|podman)['"`]/
const ENGINE_SPAWN_ROOTS: readonly string[] = Object.freeze(['src/', 'worker/'])
const ENGINE_RUNNER_FILE = 'src/server/runtime/lab/container-engine-runner.ts'
const LAB_MODULE_FILE_RE = /^repo-exec-egress-proxy(?:\.d)?\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/
const LAB_MODULE_SPECIFIER_RE = /['"`](?:[^'"`]*\/)?repo-exec-egress-proxy(?:\.[cm]?[jt]sx?)?['"`]/
const LAB_SYMBOL_RE = /\b(?:resolveStartCommand|detectLabDatabaseKind|LAB_PROXY_SCRIPT)\b/
const LAB_MODULE_HINT = 'retired C58 egress sidecar: lab egress goes through the LabBootPlan relay'

/**
 * Exact `rule file` sites the C58 cutover (ticket C58-ZERO-COMPOSE-LAB-BOOT-EXEC) still has to delete or reroute
 * through `container-engine-runner.ts`. Shrink-only: delete an entry in the change that removes its last hit.
 */
const C58_CUTOVER_PENDING_SITES: ReadonlySet<string> = new Set([
  'raw-container-engine-spawn src/server/remediation/repo-exec.ts',
  'raw-container-engine-spawn src/server/runtime/sandbox/worker-backend-owner.ts',
  'raw-container-engine-spawn src/server/runtime/sandbox/worker-backend-portability.ts',
  'legacy-lab-symbol src/server/lab-proxy.ts',
  'legacy-lab-symbol src/server/lab-runner.ts',
  'legacy-lab-symbol src/server/runtime/lab/lab-proxy-container-args.ts',
  'legacy-lab-symbol src/server/runtime/lab/lab-proxy-relay.ts',
  'legacy-lab-symbol src/server/runtime/lab/lab-runner-launch.ts',
])

const MODULE_HINT =
  'deleted C47 module: use OriginQuiesceBarrier / OriginBudgetBreaker / the fused Universal Root Agent'

const LINE_RULES: readonly {
  readonly rule: LegacyBanRuleId
  readonly re: RegExp
  readonly hint: string
  /** Repo-relative path prefixes the rule applies to; `null` = every scanned file. */
  readonly roots: readonly string[] | null
}[] = [
  { rule: 'legacy-module-import', re: MODULE_SPECIFIER_RE, hint: MODULE_HINT, roots: null },
  {
    rule: 'legacy-symbol',
    re: SYMBOL_RE,
    hint: 'deleted C47 dual path: lanes come from KovoEngineConfig.concurrencyTopology, origin custody from OriginQuiesceBarrier',
    roots: null,
  },
  {
    rule: 'worker-concurrency-env-write',
    re: ENV_WRITE_RE,
    hint: 'never pin lanes through process.env: pass KovoEngineConfig.concurrencyTopology',
    roots: null,
  },
  {
    rule: 'raw-container-engine-spawn',
    re: ENGINE_SPAWN_RE,
    hint: `launch the container engine through ${ENGINE_RUNNER_FILE} (runEngineArgv / spawnEngineArgv admission)`,
    roots: ENGINE_SPAWN_ROOTS,
  },
  { rule: 'legacy-lab-module', re: LAB_MODULE_SPECIFIER_RE, hint: LAB_MODULE_HINT, roots: null },
  {
    rule: 'legacy-lab-symbol',
    re: LAB_SYMBOL_RE,
    hint: 'retired C58 lab path: boot through the closed LabBootPlan and the self-contained lab relay',
    roots: null,
  },
]

function lineRuleApplies(
  rule: LegacyBanRuleId,
  roots: readonly string[] | null,
  file: string,
): boolean {
  if (rule === 'raw-container-engine-spawn' && file === ENGINE_RUNNER_FILE) return false
  if (C58_CUTOVER_PENDING_SITES.has(`${rule} ${file}`)) return false
  return roots === null || roots.some(root => file.startsWith(root))
}

function collectBanFiles(root: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    const abs = join(root, rel)
    if (!existsSync(abs)) return
    for (const ent of readdirSync(abs, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const childRel = `${rel}/${ent.name}`
      if (ent.isDirectory()) {
        if (ent.name !== 'node_modules') walk(childRel)
      } else if (ent.isFile() && SOURCE_FILE_RE.test(ent.name) && !TEST_FILE_RE.test(ent.name))
        out.push(childRel)
    }
  }
  for (const dir of BAN_ROOTS) walk(dir)
  return out
}

/** Scan `<root>/{src,worker,scripts}` for every G6 legacy-path ban. Pure read-only; hits in walk order. */
export function scanLegacyBans(root: string): LegacyBanHit[] {
  const hits: LegacyBanHit[] = []
  for (const file of collectBanFiles(root)) {
    const name = file.slice(file.lastIndexOf('/') + 1)
    if (MODULE_FILE_RE.test(name))
      hits.push({ rule: 'legacy-module-file', file, line: 0, match: name, hint: MODULE_HINT })
    if (LAB_MODULE_FILE_RE.test(name))
      hits.push({ rule: 'legacy-lab-module', file, line: 0, match: name, hint: LAB_MODULE_HINT })
    if (SELF_EXEMPT.has(file)) continue
    const rules = LINE_RULES.filter(r => lineRuleApplies(r.rule, r.roots, file))
    const lines = readFileSync(join(root, file), 'utf8').split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!
      if (COMMENT_LINE_RE.test(line)) continue
      for (const { rule, re, hint } of rules) {
        const m = re.exec(line)
        if (m) hits.push({ rule, file, line: i + 1, match: m[0], hint })
      }
    }
  }
  return hits
}
