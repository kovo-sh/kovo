/**
 * Rung-1 parity pin for the native TypeScript 7 migration of the lossless-binding firewall's `single-value-map-read`
 * rule (`scripts/lib/lossless-binding-keyed-reads.ts`, TS7-W2-B-LOSSLESS-FIREWALL). The rule used to build a
 * `typescript-v6` JS TypeChecker program; it now asks the native checker (`typescript/sync`) for the receiver types.
 * The v6 algorithm survives here only as the test oracle: the script's `main`, run in process end to end, must report
 * exactly the oracle's findings, in order, over a type matrix fixture (index signatures, unions, intersections, literal /
 * template values, pair lists, tuples, `any`, unresolved imports, generics, classes, optional chains, writes,
 * cross-file types, non-ASCII text before the spans). Over the real scanned tree the script's own rule-8 scan
 * (`scanSingleValueMapReads`, the exact call `main` makes over the same parse) must equal the oracle; the full real-tree
 * `main` run (every rule, `ok`) is the registered worker-gate static check, so it is not repeated here. One parse of the
 * tree feeds both sides (the oracle prefilter's parse is byte-identical to the script's `parseTs`), and the oracle
 * programs share their lib `.d.ts` parses.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { main, scannedFiles } from '../scripts/check-lossless-binding-firewall.ts'
import { scanSingleValueMapReads } from '../scripts/lib/lossless-binding-keyed-reads.ts'
import { keyedReadSpans } from '../scripts/lib/lossless-binding-scanners.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** The prefilter parse of both the script (`parseTs`) and the oracle: one parse per scanned file. */
function parseScanned(rootDir: string): ReadonlyMap<string, ts.SourceFile> {
  return new Map(
    scannedFiles(rootDir).map(rel => [
      rel,
      ts.createSourceFile(
        rel,
        readFileSync(join(rootDir, rel), 'utf8'),
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TS,
      ),
    ]),
  )
}

/** Lib `.d.ts` parses (same file, same target) shared by every oracle program in this file. */
const libSourceFiles = new Map<string, ts.SourceFile>()

/** The pre-migration v6 TypeChecker algorithm, verbatim: prefilter, one program over the flagged files, classify. */
function v6Oracle(rootDir: string, sources: ReadonlyMap<string, ts.SourceFile>): string[] {
  const fields = new Set(['query', 'headers', 'requestHeaders', 'reqHeaders'])
  const isWrite = (node: ts.Node): boolean => {
    const p = node.parent
    if (ts.isBinaryExpression(p) && p.left === node)
      return (
        p.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        p.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
        p.operatorToken.kind !== ts.SyntaxKind.BarBarEqualsToken &&
        p.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionEqualsToken &&
        p.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandEqualsToken
      )
    return (
      ts.isDeleteExpression(p) || ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)
    )
  }
  const candidates = (sf: ts.SourceFile): ts.Expression[] => {
    const out: ts.Expression[] = []
    const visit = (node: ts.Node): void => {
      if (ts.isElementAccessExpression(node) || ts.isPropertyAccessExpression(node)) {
        const recv = node.expression
        const field = ts.isPropertyAccessExpression(recv)
          ? recv.name.text
          : ts.isElementAccessExpression(recv) && ts.isStringLiteralLike(recv.argumentExpression)
            ? recv.argumentExpression.text
            : null
        const call = ts.isPropertyAccessExpression(node) && ts.isCallExpression(node.parent)
        if (field !== null && fields.has(field) && !call && !isWrite(node)) out.push(node)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
    return out
  }
  const flagged = [...sources].filter(([, sf]) => candidates(sf).length > 0).map(([rel]) => rel)
  if (flagged.length === 0) return []
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2024,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts'],
    types: [],
    strict: true,
    noEmit: true,
    skipLibCheck: true,
  }
  const host = ts.createCompilerHost(options)
  const libDir = dirname(host.getDefaultLibFileName(options))
  const readSource = host.getSourceFile.bind(host)
  host.getSourceFile = (fileName, languageVersion, onError, shouldCreate) => {
    if (dirname(fileName) !== libDir)
      return readSource(fileName, languageVersion, onError, shouldCreate)
    let sf = libSourceFiles.get(fileName)
    if (sf === undefined) {
      sf = readSource(fileName, languageVersion, onError, shouldCreate)
      if (sf !== undefined) libSourceFiles.set(fileName, sf)
    }
    return sf
  }
  const program = ts.createProgram(
    flagged.map(rel => join(rootDir, rel)),
    options,
    host,
  )
  const checker = program.getTypeChecker()
  const singleValue = (type: ts.Type): boolean => {
    if (type.flags & ts.TypeFlags.Any) return true
    const parts = (type.isUnion() ? type.types : [type]).filter(
      t => !(t.flags & (ts.TypeFlags.Null | ts.TypeFlags.Undefined | ts.TypeFlags.Void)),
    )
    return (
      parts.length > 0 &&
      parts.every(t => {
        if (checker.isArrayType(t) || checker.isTupleType(t)) return false
        const info = checker.getIndexInfosOfType(t).find(i => i.keyType.flags & ts.TypeFlags.String)
        return info !== undefined && (info.type.flags & ts.TypeFlags.StringLike) !== 0
      })
    )
  }
  const out: string[] = []
  for (const rel of flagged) {
    const sf = program.getSourceFile(join(rootDir, rel))!
    for (const node of candidates(sf)) {
      const recv = (node as ts.ElementAccessExpression | ts.PropertyAccessExpression).expression
      if (singleValue(checker.getTypeAtLocation(recv)))
        out.push(`${rel}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`)
    }
  }
  return out
}

interface Report {
  readonly ok: boolean
  readonly findings: readonly { file: string; line: number; rule: string }[]
}

async function runScript(...args: string[]): Promise<Report> {
  const r = await runCliInProcess(main, ['--json', ...args], { cwd: REPO_ROOT })
  assert.ok(r.status === 0 || r.status === 1, `firewall exit ${r.status}: ${r.stderr}`)
  return JSON.parse(r.stdout) as Report
}

const mapReads = (report: Report): string[] =>
  report.findings.filter(f => f.rule === 'single-value-map-read').map(f => `${f.file}:${f.line}`)

const WIRE_REL = 'src/server/verify/coding-prove/wire-types.ts'
const READS_REL = 'src/server/kernel/keyed-reads.ts'
const WIRE_TYPES = [
  'export interface Ex {',
  '  readonly query: Readonly<Record<string, string>>',
  '  readonly requestHeaders?: Record<string, string> | null',
  '  readonly headers: readonly (readonly [string, string])[]',
  '  readonly reqHeaders: Record<string, string[]>',
  '}',
  'export class Wire { headers: Record<string, string> = {} }',
  "export const pinned = (w: Wire) => w.headers['x-pinned']",
].join('\n')
const KEYED_READS = [
  "// Non-ASCII before every span: 'ключ 🔑 ✓' (UTF-16 offsets must line up across both parsers).",
  "import type { Ex, Wire } from '../verify/coding-prove/wire-types.ts'",
  "import type { Missing } from './missing.ts'",
  "interface Literal { readonly query: Record<string, 'a' | 'b'> }",
  'interface Tpl { readonly headers: Record<string, `x-${string}`> }',
  'interface Sig { readonly headers: { [name: string]: string; host: string } }',
  'interface Mixed { readonly query: Record<string, string> | Map<string, string> }',
  'interface Both { readonly query: Record<string, string> & { readonly extra: string } }',
  'interface Num { readonly query: Record<number, string> }',
  'interface Tup { readonly headers: [string, string] }',
  "export const q = (ex: Ex) => ex.query['grant']",
  'export const qd = (ex: Ex) => ex.query.grant',
  "export const h = (ex: Ex, n: string) => ex.requestHeaders?.[n] ?? ex.requestHeaders?.['x-tenant']",
  'export const u = (ex: any) => ex.headers.authorization',
  'export const m = (ex: Missing) => ex.query.id',
  "export const el = (ex: Ex) => ex['query']['grant']",
  'export const pairs = (ex: Ex) => ex.headers[0]',
  "export const collected = (ex: Ex) => ex.reqHeaders['cookie']",
  'export const lit = (ex: Literal) => ex.query.k',
  'export const tpl = (ex: Tpl) => ex.headers.k',
  'export const sig = (ex: Sig) => ex.headers.host',
  'export const mixed = (ex: Mixed) => ex.query.k',
  'export const both = (ex: Both) => ex.query.k',
  'export const num = (ex: Num) => ex.query[0]',
  'export const tup = (ex: Tup) => ex.headers[1]',
  'export const gen = <T extends Record<string, string>>(ex: { query: T }) => ex.query.k',
  "export const cls = (w: Wire) => w.headers['x']",
  'export const opt = (ex?: Ex) => ex?.query?.k',
  'export const paren = (ex: Ex) => (ex.query)["k"]',
  "export const write = (ex: { query: Record<string, string> }) => { ex.query.k = 'v'; ex.query.j ??= 'w'; delete ex.query.z }",
  'export const call = (ex: Ex) => ex.headers.map(([n]) => n)',
  'export const multi = (ex: Ex) =>',
  '  ex.query.a +',
  '  ex.query.b',
].join('\n')

describe('lossless-binding firewall single-value-map-read: native TS 7 checker == v6 TypeChecker', () => {
  const roots: string[] = []
  after(() => {
    for (const root of roots) rmSync(root, { recursive: true, force: true })
  })

  it('type matrix fixture: the script main reports exactly the v6 oracle findings, in order', async () => {
    const root = mkdtempSync(join(tmpdir(), 'llb-ts7-parity-'))
    roots.push(root)
    for (const [rel, text] of [
      [WIRE_REL, WIRE_TYPES],
      [READS_REL, KEYED_READS],
    ] as const) {
      mkdirSync(join(root, dirname(rel)), { recursive: true })
      writeFileSync(join(root, rel), `${text}\n`)
    }
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(
      join(root, 'scripts/kernel-manifest.json'),
      JSON.stringify({ version: 1, files: [] }),
    )
    writeFileSync(
      join(root, 'scripts/lossless-binding-pending.json'),
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    const report = await runScript('--root', root)
    assert.equal(report.ok, false)
    const oracle = v6Oracle(root, parseScanned(root))
    // Pinned so the parity can never hold vacuously (both sides empty or both missing a whole class).
    const expected = [
      `${READS_REL}:11`, // ex.query['grant']
      `${READS_REL}:12`, // ex.query.grant
      `${READS_REL}:13`, // ex.requestHeaders?.[n]
      `${READS_REL}:13`, // ex.requestHeaders?.['x-tenant']
      `${READS_REL}:14`, // any receiver
      `${READS_REL}:15`, // unresolved import (error type)
      `${READS_REL}:16`, // ex['query']['grant']
      `${READS_REL}:20`, // template-literal value
      `${READS_REL}:21`, // index signature beside a property
      `${READS_REL}:23`, // intersection carrying a string index
      `${READS_REL}:26`, // type parameter: the apparent (constraint) index signature
      `${READS_REL}:27`, // class field
      `${READS_REL}:28`, // optional chain
      `${READS_REL}:30`, // `??=` reads before it writes
      `${READS_REL}:33`, // multi-line
      `${READS_REL}:34`,
      `${WIRE_REL}:8`, // cross-file class
    ]
    assert.deepEqual(oracle, expected)
    assert.deepEqual(mapReads(report), oracle)
  })

  it('real tree: the script rule-8 scan reports exactly the v6 oracle findings over every scanned file', () => {
    const sources = parseScanned(REPO_ROOT)
    const reads = new Map([...sources].map(([rel, sf]) => [rel, keyedReadSpans(sf)]))
    const native = scanSingleValueMapReads(REPO_ROOT, reads).map(f => `${f.file}:${f.line}`)
    assert.ok(native.length > 0)
    assert.deepEqual(native, v6Oracle(REPO_ROOT, sources))
  })
})
