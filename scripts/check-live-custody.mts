#!/usr/bin/env node
/**
 * C100 M2: live wire custody is always signed.
 *
 * A live `HostWireEventLog` is constructed only by the run-keyed registry in `src/server/host-wire-event-log.ts`
 * (`RunWireEventLogs`), and that construction takes a freshly minted per-run key (`mintWireEventSigningKey()` from
 * `src/server/host-fact-hmac.ts`). This TypeScript-AST guard (parser only, < 1s) fails when:
 *   1. `foreign-construction` a `new HostWireEventLog(...)` appears in `src/**` or `worker/**` outside the owner file;
 *   2. `unminted-key`         an owner-file construction passes anything other than a direct `mintWireEventSigningKey()`
 *                             call as its `signingKey` (a caller-held, constant, or missing key).
 * Tests are not scanned: they construct logs to pin the throwing boundary.
 *
 * Usage: node scripts/check-live-custody.mts [--root <dir>] [--json]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'

export type LiveCustodyRule = 'foreign-construction' | 'unminted-key'

export interface LiveCustodyHit {
  readonly file: string
  readonly line: number
  readonly rule: LiveCustodyRule
  readonly detail: string
}

export interface LiveCustodyReport {
  readonly scannedFiles: number
  readonly constructions: number
  readonly hits: readonly LiveCustodyHit[]
}

const SCAN_DIRS = ['src', 'worker'] as const
const OWNER_FILE = 'src/server/host-wire-event-log.ts'
const LOG_CLASS = 'HostWireEventLog'
const KEY_MINTER = 'mintWireEventSigningKey'
const SOURCE_EXT_RE = /\.(?:ts|mts|cts|tsx)$/

function sourceFiles(root: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else if (ent.isFile() && SOURCE_EXT_RE.test(ent.name) && !ent.name.endsWith('.d.ts'))
        out.push(relative(root, abs).split(sep).join('/'))
    }
  }
  for (const dir of SCAN_DIRS) if (existsSync(join(root, dir))) walk(join(root, dir))
  return out.sort()
}

/** The `signingKey` initializer of a construction's object-literal argument (`null` = absent / not a literal). */
function signingKeyOf(node: ts.NewExpression): ts.Expression | null {
  const arg = node.arguments?.[0]
  if (arg === undefined || !ts.isObjectLiteralExpression(arg)) return null
  for (const prop of arg.properties) {
    if (ts.isPropertyAssignment(prop) && prop.name.getText() === 'signingKey')
      return prop.initializer
  }
  return null
}

const isMinterCall = (expr: ts.Expression | null): boolean =>
  expr !== null &&
  ts.isCallExpression(expr) &&
  ts.isIdentifier(expr.expression) &&
  expr.expression.text === KEY_MINTER &&
  expr.arguments.length === 0

export function runLiveCustodyCheck(root: string): LiveCustodyReport {
  const files = sourceFiles(root)
  const hits: LiveCustodyHit[] = []
  let constructions = 0
  for (const file of files) {
    const text = readFileSync(join(root, file), 'utf8')
    if (!text.includes(LOG_CLASS)) continue
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
    const visit = (node: ts.Node): void => {
      if (
        ts.isNewExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === LOG_CLASS
      ) {
        constructions++
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        if (file !== OWNER_FILE)
          hits.push({
            file,
            line,
            rule: 'foreign-construction',
            detail: `construct live wire-event logs only through RunWireEventLogs (${OWNER_FILE})`,
          })
        else if (!isMinterCall(signingKeyOf(node)))
          hits.push({
            file,
            line,
            rule: 'unminted-key',
            detail: `signingKey must be a direct ${KEY_MINTER}() call (per-run CSPRNG key)`,
          })
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return { scannedFiles: files.length, constructions, hits }
}

export function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: { root: { type: 'string' }, json: { type: 'boolean' } },
    strict: true,
  })
  const report = runLiveCustodyCheck(values.root ?? process.cwd())
  if (values.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
    return report.hits.length === 0 ? 0 : 1
  }
  for (const h of report.hits)
    process.stderr.write(`FAIL ${h.file}:${h.line} [${h.rule}] ${h.detail}\n`)
  const ok = report.hits.length === 0
  const summary =
    `check-live-custody: ${ok ? 'OK' : `FAIL (${report.hits.length} hits)`} ` +
    `(${report.constructions} live log constructions, ${report.scannedFiles} files scanned)\n`
  ;(ok ? process.stdout : process.stderr).write(summary)
  return ok ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
