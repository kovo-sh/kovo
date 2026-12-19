/**
 * c111 W0-B single KIS reader, migrated from `tests/single-kis-reader-guard.test.ts`: persisted KIS capsule JSON is
 * read ONLY through `readKernelInputSnapshot`.
 *
 * 1. No `JSON.parse` over snapshot JSON (`snapshotJson` / `snapshot_json`) anywhere in `src/`, `scripts/`, `worker/`:
 *    a raw parse skips the v2 -> v3 upcast and the SHA-256 verification of every content-addressed `kis_exchanges`
 *    body.
 * 2. The one `JSON.parse` of `kernel-input-snapshot.ts` lives inside `readKernelInputSnapshot`.
 * 3. The inline-only `parseKernelInputSnapshot` never receives a store row's snapshot JSON (a `kis-cas/v3` row needs
 *    its run's `kis_exchanges` resolver, so an inline read of it would silently drop the capsule).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOTS = ['src', 'scripts', 'worker'] as const
const READER_FILE = 'src/server/verify/replay/kernel-input-snapshot.ts'
const SNAPSHOT_JSON = /snapshot_?json/i
const SOURCE_FILE = /\.(?:m?ts|m?js)$/

const isScanned = (rel: string): boolean =>
  SOURCE_FILE.test(rel) && !rel.endsWith('.d.ts') && !rel.split('/').some(s => s.startsWith('.'))

function enclosingFunctionName(node: ts.Node): string | null {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent)
    if (ts.isFunctionDeclaration(n) && n.name) return n.name.text
  return null
}

/** `line: rule` for every single-reader violation of one parsed source file at `file`. */
export function kisReaderViolations(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const at = (node: ts.Node, rule: string) =>
    out.push(`${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: ${rule}`)
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf)
      const arg = node.arguments[0]?.getText(sf) ?? ''
      if (callee === 'JSON.parse') {
        if (SNAPSHOT_JSON.test(arg)) at(node, 'raw_json_parse_of_snapshot_json')
        if (file === READER_FILE && enclosingFunctionName(node) !== 'readKernelInputSnapshot')
          at(node, 'json_parse_outside_single_reader')
      }
      if (callee === 'parseKernelInputSnapshot' && SNAPSHOT_JSON.test(arg) && file !== READER_FILE)
        at(node, 'inline_only_read_of_store_row')
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const READER_OK =
  'export function readKernelInputSnapshot(json: string) { return JSON.parse(json) }\n'

export const invariant: RepoInvariant = {
  id: 'single-kis-reader-guard',
  description: 'persisted KIS snapshot JSON is parsed only inside readKernelInputSnapshot',
  check(ctx) {
    const out: string[] = []
    for (const root of ROOTS) {
      if (!ctx.exists(root)) continue
      for (const rel of ctx.files(root)) {
        if (!isScanned(rel)) continue
        const text = ctx.read(rel)
        if (rel !== READER_FILE && !SNAPSHOT_JSON.test(text)) continue
        if (!text.includes('JSON.parse') && !text.includes('parseKernelInputSnapshot')) continue
        for (const v of kisReaderViolations(rel, ctx.sourceFile(rel))) out.push(`${rel}:${v}`)
      }
    }
    const owners: Array<string | null> = []
    const sf = ctx.sourceFile(READER_FILE)
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && n.expression.getText(sf) === 'JSON.parse')
        owners.push(enclosingFunctionName(n))
      ts.forEachChild(n, visit)
    }
    visit(sf)
    if (owners.length !== 1 || owners[0] !== 'readKernelInputSnapshot')
      out.push(`${READER_FILE} must parse JSON exactly once, inside readKernelInputSnapshot`)
    return out
  },
  fixtures: {
    clean: {
      [READER_FILE]: READER_OK,
      'scripts/dump.mts': 'parseKernelInputSnapshot(JSON.stringify(dump))\n',
    },
    violating: {
      [READER_FILE]: `${READER_OK}function other(json: string) { return JSON.parse(json) }\n`,
      'src/server/raw.ts': 'const a = JSON.parse(row.snapshotJson)\n',
      'worker/inline.ts': 'const c = parseKernelInputSnapshot(row.snapshot_json)\n',
    },
  },
}
