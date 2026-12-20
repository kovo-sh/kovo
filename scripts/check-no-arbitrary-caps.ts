#!/usr/bin/env node
/**
 * No-Arbitrary-Caps AST Guard + Monotone Ratchet (Council 7, zero-arbitrary-caps).
 *
 * Fast (<2s), parser-only (`ts.createSourceFile`, no typechecker) scan over `src/server/**\/*.ts`, excluding the
 * confirmation kernel (`src/server/kernel/**`) and tests (`*.test.ts`, `*.spec.ts`, `*.d.ts`, `__tests__/`).
 * Frontier work must be bounded by PHYSICAL guards (bytes / ms / USD / requests / rps / depth / concurrency) that
 * spill and account for the tail (`boundedTake` + `FrontierLedger` in `src/server/engine/frontier-ledger.ts`),
 * never by an arbitrary item count that silently drops it. Four rules:
 *
 *   - `ARBITRARY-SLICE` (a) — `.slice(0, <numeric literal>)` or a single-argument `.splice(<numeric literal>)` on a
 *     receiver not provably a string (string literals / templates, `String(..)`, `JSON.stringify(..)`, string-method
 *     chains, and same-file `string`-typed / string-initialized bindings, params, properties and functions are
 *     recognized as strings and skipped).
 *   - `COUNT-CAP-CONST` (b) — a `const` named `MAX_*` / `DEFAULT_*` / `*_CAP` / `TOP_N*` / `topN*` initialized with a
 *     numeric literal outside `src/server/run-safety-budgets.ts`. Names carrying a physical unit token
 *     (`_BYTES`, `_MS`, `_USD`, `_REQUESTS`, `_RPS`, `_DEPTH`, `_CONCURRENCY`) are allowed.
 *   - `UNPAGED-STORE-READ` (c) — `resolvePageLimit(_, <numeric literal>)`, or a `listEndpoints` / `listFacts` /
 *     `searchExchanges` call whose options are not an object literal carrying `offset`, outside the route layer
 *     (`src/server/routes/**`, and its current home `src/server/app/rpc/**`). Pure `...args` forwarders are skipped.
 *   - `WORDLIST-REGEX` (d) — in `src/server/engine/**` and `src/server/discovery/**`, a regex literal or
 *     `RegExp('..')` with a single alternation holding > 6 bare words.
 *   - `ALIASED-CAP-CONST` (b') — rule (b) for the alias spellings it misses: camelCase `max*` / `default*` and
 *     `*_MAX` / `*_MAX_*` names (physical-unit tokens split on `_` and camelCase humps stay allowed).
 *   - `CORE-WORDLIST-REGEX` (d') — rule (d) in `src/server/core/**` and `src/server/protocol/**`.
 * Counts under `src/server/core/budgets/**` (the registered budget modules) are exempt from (b) / (b').
 *
 * `scripts/**\/*.{ts,mts,cts,mjs}` (minus this checker, tests and `.d.*ts`) is a second ratcheted scope holding rules (b)/(b') only, with the
 * name set widened to `*_LIMIT` and TTL names (`*_TTL_*`, never physical): briefs and tooling must not invent count /
 * TTL / LOC hard caps either (`NO-ARBITRARY-CAPS-PROPOSALS`, AGENTS.md); prefer structural invariants + telemetry.
 *
 * Exemptions for (a)-(c), (b'): a `// kovo-cap: physical:<GUARD_ID>` or `// kovo-cap: render:<reason>` comment on the hit's
 * line(s) or in the contiguous comment block directly above it. Calls to `boundedTake(..)` never match (a).
 *
 * Ratchet (`scripts/arbitrary-caps-baseline.json`): per-file, per-rule counts move DOWN only. A new hit in a file
 * absent from the baseline, or any per-rule count above its baseline, fails (exit 1); decreases pass and are
 * reported as lowerable. `--update-baseline` rewrites the baseline downward and refuses increases unless
 * `--force-init` (initial bootstrap only). The baseline's `scopes` / `rules` list the ratcheted scan roots / rules
 * (see `scripts/lib/arbitrary-caps-baseline.ts`) and `scriptExts` the ratcheted `scripts/` extensions (absent = `ts`,
 * `mjs`); counts under a scope / extension / rule the base baseline does not list yet are bootstrapped once, then move
 * down only. With `KOVO_GATE_BASE_REF` set, the committed baseline may not raise any count above the base ref's
 * baseline (`scripts/lib/ratchet-base-compare.ts`).
 *
 * Render-exemption blind-spot audit (`--audit-render-exemptions`, diagnostic; `--strict-render` makes hits fail).
 * Inventories what the ratchet cannot see, without changing the default gate verdict:
 *   - `RENDER-NOT-LANE`    — a `// kovo-cap: render:<reason>` not of the form `render:lane=<id>`;
 *   - `EVASIVE-CAP-CONST`  — a numeric `*_PER_*` const neither (b) nor (b') ratchets;
 *   - `INLINE-MIN-CLAMP`   — `Math.min(<literal >= 2>, ..)` concurrency / render clamps in `src/server/engine/**`.
 * Only `physical:<GUARD_ID>` or `render:lane=<id>` annotations exempt EVASIVE-CAP-CONST / INLINE-MIN-CLAMP hits.
 *
 * Usage:
 *   node scripts/check-no-arbitrary-caps.ts [--root <repo>] [--json]
 *   node scripts/check-no-arbitrary-caps.ts --update-baseline [--force-init]
 *   node scripts/check-no-arbitrary-caps.ts --audit-render-exemptions [--strict-render] [--json]
 *
 * Exit codes: 0 = PASS, 1 = violations / refused update, 2 = usage/IO error.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { comparePooledRuleCounts, loadLiveShimPooling, loadRepoMoveLedger, pooledGroupLabel } from './lib/path-aliases.ts'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'
import {
  ARBITRARY_CAPS_SCAN_MODULE_URL,
  type ArbitraryCapExemption,
  type ArbitraryCapHit,
  type ArbitraryCapViolation,
  EXCLUDED_PREFIXES,
  exportedStringFunctions,
  RENDER_BLIND_SPOT_RULES,
  type RenderBlindSpotHit,
  type RenderBlindSpotRule,
  scanArbitraryCapsSource,
  scanRenderBlindSpotsSource,
} from './lib/arbitrary-caps-scan.ts'
import { perFileFindingsCache, type PerFileFindingsCache, referencedNames } from './lib/static-check-file-cache.mts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'
import {
  ARBITRARY_CAP_RULES,
  type ArbitraryCapBaseline,
  type ArbitraryCapRule,
  DEFAULT_BASELINE_REL,
  EMPTY_BASELINE,
  loadBaseline,
  compareBaselineToBase,
  fileExt,
  nextBaseline,
  parseBaseline,
  SCAN_ROOT_REL,
  type ScanScope,
  SCRIPT_SCAN_EXTS,
  SCRIPTS_SCAN_ROOT_REL,
  serializeBaseline,
} from './lib/arbitrary-caps-baseline.ts'

export * from './lib/arbitrary-caps-baseline.ts'
export * from './lib/arbitrary-caps-scan.ts'
/** The checker and its own rule tables (`lib/arbitrary-caps-scan.ts`) are never scanned. */
const SCRIPTS_EXCLUDED: readonly string[] = ['check-no-arbitrary-caps.ts', 'lib/arbitrary-caps-scan.ts']
const SKIP_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.[cm]?ts$/i
const scopeScans = (scope: ScanScope, name: string): boolean =>
  scope === SCAN_ROOT_REL ? fileExt(name) === 'ts' : SCRIPT_SCAN_EXTS.includes(fileExt(name))

export interface ArbitraryCapReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  readonly hits: readonly ArbitraryCapHit[]
  readonly exemptions: readonly ArbitraryCapExemption[]
  readonly violations: readonly ArbitraryCapViolation[]
  readonly counts: Readonly<Record<string, Partial<Record<ArbitraryCapRule, number>>>>
  readonly totals: Readonly<Record<ArbitraryCapRule, number>>
  /** Files whose current count is below the baseline (lower it with `--update-baseline`). */
  readonly lowerable: readonly string[]
  readonly durationMs: number
}

export interface RenderAuditReport {
  readonly mode: 'audit-render-exemptions'
  readonly strict: boolean
  /** Default ratchet verdict (unchanged by the audit). */
  readonly ratchetOk: boolean
  /** `ratchetOk && (!strict || hits.length === 0)`. */
  readonly ok: boolean
  readonly filesScanned: number
  readonly totals: Readonly<Record<RenderBlindSpotRule, number>>
  readonly hits: readonly RenderBlindSpotHit[]
  readonly durationMs: number
}

export function runRenderAudit(
  root: string, baseline: ArbitraryCapBaseline, strict: boolean, cache: PerFileFindingsCache,
): RenderAuditReport {
  const started = Date.now()
  const ratchet = runArbitraryCapsCheck(root, baseline, cache)
  const serverDir = join(resolve(root), SCAN_ROOT_REL)
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const hits = files.flatMap(rel => cache.findings('render-blind-spots', `${SCAN_ROOT_REL}/${rel}`,
    readFileSync(join(serverDir, rel), 'utf8'), (_rel, text) => scanRenderBlindSpotsSource(text, rel)))
  const totals = Object.fromEntries(RENDER_BLIND_SPOT_RULES.map(r => [r, hits.filter(h => h.rule === r).length]))
  const ok = ratchet.ok && (!strict || hits.length === 0)
  return {
    mode: 'audit-render-exemptions', strict, ratchetOk: ratchet.ok, ok, filesScanned: files.length,
    totals: totals as Record<RenderBlindSpotRule, number>, hits, durationMs: Date.now() - started,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Tree walk + ratchet
// ---------------------------------------------------------------------------------------------------------------

function collectTsFiles(dirPath: string, relPrefix: string, out: string[], scope: ScanScope = SCAN_ROOT_REL): void {
  const excluded = scope === SCAN_ROOT_REL ? EXCLUDED_PREFIXES : SCRIPTS_EXCLUDED
  let entries
  try {
    entries = readdirSync(dirPath, { withFileTypes: true })
  } catch (err) {
    throw new Error(`cannot read ${dirPath}: ${err instanceof Error ? err.message : String(err)}`)
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const rel = `${relPrefix}${entry.name}`
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '__tests__') continue
      if (excluded.some(p => `${rel}/`.startsWith(p))) continue
      collectTsFiles(join(dirPath, entry.name), `${rel}/`, out, scope)
    } else if (entry.isFile() && scopeScans(scope, entry.name) && !SKIP_FILE_RE.test(entry.name)
      && !excluded.includes(rel)) {
      out.push(rel)
    }
  }
}

/**
 * Both per-file passes are served from the findings store (the key's `<scope>/<serverRel>` fixes the rule scopes): the
 * exported `string` functions of each `src/server` file, then its rule scan, whose scan id is the cross-file names its
 * text can mention (`referencedNames`; the slice rule, the only reader, never runs under `scripts/`).
 */
export function runArbitraryCapsCheck(root: string, baseline: ArbitraryCapBaseline, cache: PerFileFindingsCache): ArbitraryCapReport {
  const started = Date.now()
  const read = (scope: ScanScope) => {
    const dir = join(resolve(root), scope)
    const rels: string[] = []
    if (scope === SCAN_ROOT_REL || existsSync(dir)) collectTsFiles(dir, '', rels, scope)
    return rels.map(serverRel => ({ serverRel, scope, rel: `${scope}/${serverRel}`, text: readFileSync(join(dir, serverRel), 'utf8') }))
  }
  const server = read(SCAN_ROOT_REL)
  const scanned = [...server, ...read(SCRIPTS_SCAN_ROOT_REL)]
  const hits: ArbitraryCapHit[] = []
  const exemptions: ArbitraryCapExemption[] = []
  const violations: ArbitraryCapViolation[] = []
  const counts: Record<string, Partial<Record<ArbitraryCapRule, number>>> = {}
  const totals = Object.fromEntries(ARBITRARY_CAP_RULES.map(r => [r, 0])) as Record<ArbitraryCapRule, number>
  const globals = new Set(server.flatMap(f => cache.findings('string-functions', f.rel, f.text,
    (_rel, text) => exportedStringFunctions(text, f.serverRel))))
  for (const { serverRel, scope, rel, text } of scanned) {
    const names = scope === SCAN_ROOT_REL ? referencedNames(text, globals) : []
    const res = cache.findings(`scan\0${JSON.stringify(names)}`, rel, text,
      (_rel, t) => scanArbitraryCapsSource(t, { serverRel, scope, globalStringNames: new Set(names) }))
    exemptions.push(...res.exemptions)
    violations.push(...res.badAnnotations)
    if (res.hits.length === 0) continue
    hits.push(...res.hits)
    const perRule: Partial<Record<ArbitraryCapRule, number>> = {}
    for (const h of res.hits) {
      perRule[h.rule] = (perRule[h.rule] ?? 0) + 1
      totals[h.rule] += 1
    }
    counts[rel] = perRule
  }
  // Conserved mass: a validated live-shim split (`liveShimUntil`) is one pooled group; every other file is per-file.
  const deltas = comparePooledRuleCounts(counts, baseline.files, ARBITRARY_CAP_RULES, loadLiveShimPooling(resolve(root)))
  for (const d of deltas.filter(x => x.current > x.baseline)) {
    const fileHits = hits.filter(h => d.files.includes(h.file) && h.rule === d.rule)
    violations.push({
      rule: 'MONOTONE-RATCHET',
      file: fileHits[0]?.file ?? d.key,
      line: fileHits[0]?.line ?? 1,
      reason: d.files.every(f => baseline.files[f] === undefined)
        ? `new file has ${d.current} ${d.rule} hit(s); files absent from the baseline must have 0`
        : `${d.pooled ? `${pooledGroupLabel(d)} ` : ''}${d.rule} count rose ${d.baseline} -> ${d.current}; the baseline only moves down`,
    })
    for (const h of fileHits) violations.push({ rule: d.rule, file: h.file, line: h.line, reason: h.excerpt })
  }
  const lowerable = [...new Set(deltas.filter(d => d.current < d.baseline).map(pooledGroupLabel))].sort()
  const [ok, filesScanned, durationMs] = [violations.length === 0, scanned.length, Date.now() - started]
  return { ok, root: resolve(root), filesScanned, hits, exemptions, violations, counts, totals, lowerable, durationMs }
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

const TAG = 'check-no-arbitrary-caps'

export function main(argv: readonly string[] = process.argv.slice(2), ctx?: StaticCheckContext): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log(`usage: node scripts/${TAG}.ts [--root <repo>] [--json] [--update-baseline [--force-init]]`)
    console.log(`       node scripts/${TAG}.ts --audit-render-exemptions [--strict-render] [--json]`)
    return 0
  }
  const valueOf = (flag: string): string | undefined => {
    const i = args.indexOf(flag)
    return i >= 0 ? args[i + 1] : undefined
  }
  const root = resolve(valueOf('--root') ?? process.cwd())
  const baselinePath = resolve(root, DEFAULT_BASELINE_REL)
  const update = args.includes('--update-baseline')
  const forceInit = args.includes('--force-init')
  const serverDir = join(root, SCAN_ROOT_REL)
  if (!existsSync(serverDir) || !statSync(serverDir).isDirectory()) {
    console.error(`${TAG}: ${SCAN_ROOT_REL} not found under ${root}`)
    return 2
  }
  let baseline: ArbitraryCapBaseline | null
  try {
    baseline = loadBaseline(baselinePath)
  } catch (err) {
    console.error(`${TAG}: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  if (!update) {
    const ledger = loadRepoMoveLedger(root)
    const compare = (b: ArbitraryCapBaseline, c: ArbitraryCapBaseline) => compareBaselineToBase(b, c, ledger)
    const gate = enforceBaseRatchet({ root, baselineRel: relative(root, baselinePath), candidate: baseline, parse: parseBaseline, compare })
    for (const m of gate.messages) console.error(`${TAG}: ${m}`)
    if (gate.exitCode !== 0) return gate.exitCode
  }
  if (baseline === null && !(update && forceInit)) {
    console.error(`${TAG}: baseline ${baselinePath} missing (bootstrap with --update-baseline --force-init)`)
    return 2
  }
  const strictRender = args.includes('--strict-render')
  const cache = (ctx?.findings ?? perFileFindingsCache)(ARBITRARY_CAPS_SCAN_MODULE_URL) // standalone CLIs: the same store
  if ((args.includes('--audit-render-exemptions') || strictRender) && !update) {
    const audit = runRenderAudit(root, baseline ?? EMPTY_BASELINE, strictRender, cache)
    if (args.includes('--json')) console.log(JSON.stringify(audit, null, 2))
    else {
      for (const h of audit.hits) console.log(`${h.file}:${h.line} [${h.rule}] ${h.excerpt}`)
      const totals = RENDER_BLIND_SPOT_RULES.map(r => `${r}=${audit.totals[r]}`).join(' ')
      const verdict = audit.ok ? 'PASS' : 'FAIL'
      const ratchet = audit.ratchetOk ? 'green' : 'RED'
      console.log(`${TAG}: render audit ${verdict} (${audit.filesScanned} files, ${audit.hits.length} blind-spot hit(s) [${totals}], `
        + `ratchet ${ratchet}, strict=${strictRender}, ${audit.durationMs}ms)`)
    }
    return audit.ok ? 0 : 1
  }
  const report = runArbitraryCapsCheck(root, baseline ?? EMPTY_BASELINE, cache)

  if (update) {
    const { baseline: next, refused } = nextBaseline(baseline ?? EMPTY_BASELINE, report.counts, forceInit)
    if (refused.length > 0) {
      for (const r of refused) console.error(`${TAG}: refusing to raise ${r}`)
      console.error(`${TAG}: the baseline only moves down (--force-init is for the initial bootstrap only); fix the new hits or annotate physical/render bounds`)
      return 1
    }
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, serializeBaseline(next))
    const bad = report.violations.filter(v => v.rule === 'BAD-ANNOTATION')
    for (const v of bad) console.error(`${v.file}:${v.line} [${v.rule}] ${v.reason}`)
    console.log(`${TAG}: baseline written (${Object.keys(next.files).length} files, ${report.hits.length} hits) -> ${baselinePath}`)
    return bad.length > 0 ? 1 : 0
  }

  if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2))
    return report.ok ? 0 : 1
  }
  const totals = ARBITRARY_CAP_RULES.map(r => `${r}=${report.totals[r]}`).join(' ')
  if (report.ok) {
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} file(s) below baseline — lower it with --update-baseline` : ''
    console.log(`${TAG}: PASS (${report.filesScanned} files, ${report.hits.length} ratcheted hits [${totals}], ${report.exemptions.length} annotated exemptions, ${report.durationMs}ms${lower})`)
    return 0
  }
  for (const v of report.violations) console.error(`${v.file}:${v.line} [${v.rule}] ${v.reason}`)
  console.error(`${TAG}: FAIL (${report.filesScanned} files, ${report.violations.length} violation line(s), ${report.durationMs}ms)`)
  console.error(`${TAG}: bound frontier draws physically (boundedTake + FrontierLedger), move budgets into src/server/run-safety-budgets.ts, page store reads, or annotate // kovo-cap: physical:<GUARD_ID> | render:<reason>`)
  return 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exitCode = main()
}
