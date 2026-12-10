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

const MODULE_HINT =
  'deleted C47 module: use OriginQuiesceBarrier / OriginBudgetBreaker / the fused Universal Root Agent'

const LINE_RULES: readonly {
  readonly rule: LegacyBanRuleId
  readonly re: RegExp
  readonly hint: string
}[] = [
  { rule: 'legacy-module-import', re: MODULE_SPECIFIER_RE, hint: MODULE_HINT },
  {
    rule: 'legacy-symbol',
    re: SYMBOL_RE,
    hint: 'deleted C47 dual path: lanes come from KovoEngineConfig.concurrencyTopology, origin custody from OriginQuiesceBarrier',
  },
  {
    rule: 'worker-concurrency-env-write',
    re: ENV_WRITE_RE,
    hint: 'never pin lanes through process.env: pass KovoEngineConfig.concurrencyTopology',
  },
]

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
    if (SELF_EXEMPT.has(file)) continue
    const lines = readFileSync(join(root, file), 'utf8').split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!
      if (COMMENT_LINE_RE.test(line)) continue
      for (const { rule, re, hint } of LINE_RULES) {
        const m = re.exec(line)
        if (m) hits.push({ rule, file, line: i + 1, match: m[0], hint })
      }
    }
  }
  return hits
}
