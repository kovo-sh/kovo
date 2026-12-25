/**
 * check-state-dir-reads — per-file monotone ratchet on direct host state-root joins (GATE-HOST-ISOLATION).
 *
 * Host merge/review/gate state lives under one root resolved by `scripts/lib/kovo-state-dir.mts`
 * (`KOVO_STATE_DIR`, else `$HOME/.config/kovo`). A script that joins that root itself circumvents the per-location
 * override envs AND the gate suite sandbox, so a gate test can read the host's live ledger/locks. This check counts,
 * per file under `scripts/`, `src/`, and `worker/`:
 *   - TS/JS (parsed, comments ignored): a call with adjacent string-literal args `'.config', 'kovo'`, or a
 *     string/template literal containing `.config/kovo`;
 *   - shell: a non-comment line containing `.config/kovo`, except the exact generated stale-watch beacon line
 *     (`isShellBeacon`): it is append-only, honors KOVO_STATE_DIR and is off under `node --test`.
 * A file above its baseline count (unlisted = 0) fails (exit 1). `--update-baseline` only shrinks the baseline:
 * it refuses while any file grew, so it can never admit a new direct join. Route new readers through the resolver.
 *
 *   node scripts/check-state-dir-reads.mts [--json] [--update-baseline] [--root <repo>]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { isShellBeacon } from './lib/stale-sweep-beacon.mts'

const TAG = 'check-state-dir-reads'
const BASELINE_REL = 'scripts/state-dir-reads-baseline.json'
const SCAN_DIRS = ['scripts', 'src', 'worker']
/** Built, not spelled, so this checker never counts itself. */
const STATE_ROOT_TEXT = ['.config', 'kovo'].join('/')
const CODE_EXTS = new Set(['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs'])

export interface StateDirReadsBaseline {
  version: 1
  generator: string
  description: string
  total: number
  files: Record<string, number>
}

export interface StateDirReadsReport {
  ok: boolean
  current: number
  baseline: number
  /** Files whose count exceeds the baseline (the failure). */
  grown: { file: string; count: number; baseline: number }[]
  /** Files below their baseline count (shrink with `--update-baseline`). */
  shrunk: { file: string; count: number; baseline: number }[]
  wroteBaseline?: string
}

const isStringish = (n: ts.Node): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
  ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)
const isTemplatePart = (n: ts.Node): n is ts.TemplateHead | ts.TemplateMiddle | ts.TemplateTail =>
  ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)

/** Direct state-root joins in one TS/JS source text (comments never count). */
export function countCodeHits(text: string, fileName: string): number {
  if (!text.includes('.config')) return 0
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, false)
  let hits = 0
  const visit = (node: ts.Node): void => {
    if (isStringish(node) || isTemplatePart(node)) {
      if (node.text.includes(STATE_ROOT_TEXT)) hits += 1
    } else if (ts.isCallExpression(node)) {
      const args = node.arguments
      for (let i = 0; i + 1 < args.length; i += 1) {
        const a = args[i]
        const b = args[i + 1]
        if (isStringish(a) && isStringish(b) && a.text === '.config' && b.text === 'kovo') hits += 1
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

/** Direct state-root references in one shell script (full-line `#` comments never count). */
export function countShellHits(text: string): number {
  let hits = 0
  for (const line of text.split('\n')) {
    if (line.trimStart().startsWith('#') || isShellBeacon(line)) continue
    if (line.includes(STATE_ROOT_TEXT)) hits += 1
  }
  return hits
}

/** Repo-relative file -> hit count (files with zero hits omitted). */
export function scanStateDirReads(rootDir: string): Record<string, number> {
  const out: Record<string, number> = {}
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) {
        walk(abs)
        continue
      }
      if (!ent.isFile()) continue
      const ext = extname(ent.name)
      const isShell = ext === '.sh'
      if (!isShell && !CODE_EXTS.has(ext)) continue
      const text = readFileSync(abs, 'utf8')
      const n = isShell ? countShellHits(text) : countCodeHits(text, abs)
      if (n > 0) out[relative(rootDir, abs).split('\\').join('/')] = n
    }
  }
  for (const d of SCAN_DIRS) if (existsSync(join(rootDir, d))) walk(join(rootDir, d))
  return out
}

const sum = (m: Record<string, number>): number => Object.values(m).reduce((a, b) => a + b, 0)

/** Pure ratchet evaluation. */
export function evaluateStateDirReads(
  current: Record<string, number>,
  baseline: Record<string, number>,
): StateDirReadsReport {
  const grown: StateDirReadsReport['grown'] = []
  const shrunk: StateDirReadsReport['shrunk'] = []
  for (const file of [...new Set([...Object.keys(current), ...Object.keys(baseline)])].sort()) {
    const count = current[file] ?? 0
    const base = baseline[file] ?? 0
    if (count > base) grown.push({ file, count, baseline: base })
    else if (count < base) shrunk.push({ file, count, baseline: base })
  }
  return { ok: grown.length === 0, current: sum(current), baseline: sum(baseline), grown, shrunk }
}

function loadBaseline(path: string): Record<string, number> {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Partial<StateDirReadsBaseline>
  const files = doc.files
  if (
    doc.version !== 1 ||
    !files ||
    typeof files !== 'object' ||
    !Object.values(files).every(n => Number.isInteger(n) && n > 0)
  )
    throw new Error(
      `${path}: malformed baseline (want { version: 1, files: { [path]: positive int } })`,
    )
  return files
}

export function buildStateDirReadsBaseline(files: Record<string, number>): StateDirReadsBaseline {
  const sorted: Record<string, number> = {}
  for (const k of Object.keys(files).sort()) sorted[k] = files[k]
  return {
    version: 1,
    generator: `node scripts/${TAG}.mts --update-baseline`,
    description:
      'Direct host state-root joins outside scripts/lib/kovo-state-dir.mts. Down-only per-file ratchet: route readers through the resolver.',
    total: sum(sorted),
    files: sorted,
  }
}

export function runCheckStateDirReads(opts: {
  rootDir: string
  updateBaseline?: boolean
}): StateDirReadsReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, BASELINE_REL)
  if (!existsSync(baselinePath)) throw new Error(`${BASELINE_REL}: baseline missing`)
  const current = scanStateDirReads(rootDir)
  const report = evaluateStateDirReads(current, loadBaseline(baselinePath))
  if (opts.updateBaseline && report.ok && report.shrunk.length > 0) {
    writeFileSync(baselinePath, `${JSON.stringify(buildStateDirReadsBaseline(current), null, 2)}\n`)
    report.wroteBaseline = BASELINE_REL
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  updateBaseline: boolean
  root?: string
} {
  const out: { json: boolean; updateBaseline: boolean; root?: string } = {
    json: false,
    updateBaseline: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.updateBaseline = true
    else if (arg === '--root') {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error('--root needs a value')
      out.root = next
      i += 1
    } else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

/** In-process entry for scripts/run-static-checks (worker-gate `--print-static-checks` registry). */
export function main(argv: readonly string[] = process.argv.slice(2)): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts [--json] [--update-baseline] [--root <dir>]\n`,
    )
    process.exit(2)
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let report: StateDirReadsReport
  try {
    report = runCheckStateDirReads({
      rootDir: opts.root ?? repoRoot,
      updateBaseline: opts.updateBaseline,
    })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(2)
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const g of report.grown)
      process.stderr.write(
        `FAIL [${TAG}] ${g.file}: ${g.count} direct state-root join(s) > baseline ${g.baseline} — ` +
          'resolve via scripts/lib/kovo-state-dir.mts (resolveKovoStateDir / resolveKovoStatePath)\n',
      )
    if (report.shrunk.length > 0 && !report.wroteBaseline)
      process.stdout.write(
        `NOTE: ${report.shrunk.length} file(s) below baseline — shrink via: node scripts/${TAG}.mts --update-baseline\n`,
      )
    if (report.wroteBaseline)
      process.stdout.write(
        `${TAG}: baseline shrunk to ${report.current} (${report.wroteBaseline})\n`,
      )
    if (report.ok)
      process.stdout.write(
        `${TAG}: OK ${report.current} direct state-root join(s) (baseline ${report.baseline})\n`,
      )
  }
  if (opts.updateBaseline && !report.ok)
    process.stderr.write(`${TAG}: --update-baseline refused: it can only shrink the baseline\n`)
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
