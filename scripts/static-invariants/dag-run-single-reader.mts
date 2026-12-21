/**
 * One owner-judging reader for `<state>/dag-runs/*` (QA bug-hunt f20736389): a DAG-run descriptor is read ONLY through
 * `readDagRuns` / `readDagRunDir` in `scripts/lib/dag-run-dir-reap.mts`, which yield each run dir as a typed entry
 * (readable / abandoned / unjudgeable) and skip a dir pruned mid-scan. Three per-caller copies (the drainer, the lease
 * queue, then the backfill, housekeeping, repair-claim and straggler readers) each wedged on one broken run dir before
 * this guard: a fifth copy of the owner judgment cannot appear.
 *
 * Outside the reader module, under `scripts/`, `src/` and `worker/`:
 * 1. no reference to `readDagRunMeta` (the raw shape-checked read, private to the reader module);
 * 2. in a file that names a dag-runs folder (a `dag-runs` string or a `dagRunsDir` / `dagRuns` identifier), no
 *    `meta.json` path literal outside a direct `write*(...)` argument (the dispatcher writes its own descriptor).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOTS = ['scripts', 'src', 'worker'] as const
const READER = 'scripts/lib/dag-run-dir-reap.mts'
const RAW_READ = 'readDagRunMeta'
const META = 'meta.json'
const DAG_RUNS = 'dag-runs'
const DAG_RUNS_IDENTIFIERS: ReadonlySet<string> = new Set(['dagRunsDir', 'dagRuns'])
const PATH_BUILDERS: ReadonlySet<string> = new Set(['join', 'resolve'])
const SOURCE = /\.(?:m?ts|m?js)$/

const isScanned = (rel: string): boolean =>
  SOURCE.test(rel) &&
  !rel.endsWith('.d.ts') &&
  rel !== READER &&
  !rel.startsWith('scripts/static-invariants/')

/** The called name of `n` (`f(...)` or `x.f(...)`), or null. */
function calleeName(n: ts.CallExpression): string | null {
  const e = n.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

/** A literal that is a `meta.json` path: `'meta.json'`, `'<dir>/meta.json'` or a template ending in `/meta.json`. */
function isMetaPath(n: ts.Node): boolean {
  const ends = (text: string) => text === META || text.endsWith(`/${META}`)
  if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) return ends(n.text)
  if (ts.isTemplateExpression(n)) return ends(n.templateSpans.at(-1)?.literal.text ?? '')
  return false
}

/** True when the path literal flows straight into a `write*(...)` call (through `join` / `resolve` only). */
function isDirectWrite(n: ts.Node): boolean {
  for (let p = n.parent; p !== undefined; p = p.parent) {
    if (!ts.isCallExpression(p)) return false
    const name = calleeName(p)
    if (name === null || !PATH_BUILDERS.has(name)) return name !== null && name.startsWith('write')
  }
  return false
}

/** `line: rule` for every single-reader violation of one parsed source file. */
function violations(sf: ts.SourceFile): string[] {
  const out: string[] = []
  const metaPaths: ts.Node[] = []
  let namesDagRuns = false
  const at = (n: ts.Node, rule: string) =>
    out.push(`${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}: ${rule}`)
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      if (n.text === RAW_READ) at(n, `${RAW_READ} referenced outside ${READER} (use readDagRuns)`)
      if (DAG_RUNS_IDENTIFIERS.has(n.text)) namesDagRuns = true
    }
    if (
      (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) &&
      n.text.includes(DAG_RUNS)
    )
      namesDagRuns = true
    if (ts.isTemplateExpression(n) && n.getText(sf).includes(DAG_RUNS)) namesDagRuns = true
    if (isMetaPath(n) && !isDirectWrite(n)) metaPaths.push(n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  if (namesDagRuns)
    for (const n of metaPaths) at(n, `dag-run ${META} read outside ${READER} (use readDagRuns)`)
  return out
}

const READER_OK = `export function readDagRuns(root, isPidAlive) { return [] }
function readDagRunMeta(dir) { return JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8')) }
`

export const invariant: RepoInvariant = {
  id: 'dag-run-single-reader',
  description: `DAG-run descriptors are read only through readDagRuns / readDagRunDir (${READER})`,
  check(ctx) {
    const out: string[] = []
    for (const root of ROOTS) {
      if (!ctx.exists(root)) continue
      for (const rel of ctx.files(root)) {
        if (!isScanned(rel)) continue
        const text = ctx.read(rel)
        if (!text.includes(RAW_READ) && !text.includes(META)) continue
        for (const v of violations(ctx.sourceFile(rel))) out.push(`${rel}:${v}`)
      }
    }
    return out
  },
  fixtures: {
    clean: {
      [READER]: READER_OK,
      'scripts/lib/kovo-dispatch-dag-inbox.mts':
        "export const dagRunsDir = env => join(env.HOME, 'dag-runs')\n" +
        "writeJsonAtomic(join(dir, 'meta.json'), meta)\n",
      'scripts/backfill.mts':
        "import { readDagRuns } from './lib/dag-run-dir-reap.mts'\n" +
        "for (const e of readDagRuns(join(state, 'dag-runs'), ownerAlive)) use(e)\n",
      'src/server/har.ts': "const sidecar = join(dir, 'meta.json')\n",
    },
    violating: {
      [READER]: READER_OK,
      'scripts/housekeeping.mts':
        "import { readDagRunMeta } from './lib/kovo-dispatch-dag-inbox.mts'\n" +
        'const read = readDagRunMeta(join(dagRunsDir(env), name))\n',
      'scripts/snapshot.mts':
        "const dir = join(root, 'dag-runs')\n" +
        "const meta = JSON.parse(readFileSync(join(dir, id, 'meta.json'), 'utf8'))\n",
      'scripts/metrics.mts': 'const metaPath = join(o.dagRunsDir, id, `meta.json`)\n',
    },
  },
}
