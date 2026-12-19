/**
 * Rule 8 of `scripts/check-lossless-binding-firewall.ts` (`single-value-map-read`, QA 0b992cab0 tenancy-peer-midtier
 * duplicate header): a keyed read off an already-folded single-value wire map — `ex.query[k]`, `ex.query.id`,
 * `ex.requestHeaders['x-tenant']`, `w.headers[name]` — where the map's type is a string index signature with a `string`
 * value (`Record<string, string>`). Such a map kept one value per key (a repeated query key or header line collapsed),
 * so the control a binding check reads is not bound to the request the target acted on. Read the ordered pairs / raw
 * header lines instead.
 *
 * Two passes: a parser-only prefilter (the firewall's `typescript-v6` parse, shared with the static runner's parse
 * cache) keeps keyed reads whose receiver is a wire map field (`query`, `headers`, `requestHeaders`, `reqHeaders`),
 * then ONE native TypeScript 7 program (`typescript/sync`) over just the candidate files confirms the receiver type.
 * The native AST is the type oracle only: each candidate is bound to its native node by exact source span (a missing
 * node fails closed), all receiver types come back in one batched `getTypeAtLocation`, and the union / index-signature
 * facts in lockstep `api.batch` rounds. Pair lists (`[name, value][]`, number index) and `string[]`-valued collectors
 * are lossless and never flagged; an unresolved (`any` / error type) receiver fails closed and counts.
 */
import { join } from 'node:path'
import ts from 'typescript-v6'
import type { Node as NativeNode, SourceFile as NativeSourceFile } from 'typescript/ast'
import { isElementAccessExpression, isPropertyAccessExpression } from 'typescript/ast'
import type { APIRequestGenerator, Checker, Type } from 'typescript/sync'
import {
  all,
  API,
  ModuleKind,
  ModuleResolutionKind,
  ScriptTarget,
  TypeFlags,
} from 'typescript/sync'

/** Wire custody fields that carry a folded single-value map in recorded exchanges / codec requests. */
const WIRE_MAP_FIELDS: ReadonlySet<string> = new Set([
  'query',
  'headers',
  'requestHeaders',
  'reqHeaders',
])
const PROGRAM_OPTIONS = {
  target: ScriptTarget.ES2024,
  module: ModuleKind.ESNext,
  moduleResolution: ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true,
  lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts'],
  types: [],
  strict: true,
  noEmit: true,
  skipLibCheck: true,
}

export interface KeyedReadFinding {
  readonly file: string
  readonly line: number
}

/** A prefiltered keyed read: its exact source span (`getStart`..`end`) and 1-based line. */
interface KeyedReadSpan {
  readonly start: number
  readonly end: number
  readonly line: number
}

/** A keyed read whose receiver is a wire map field (`<recv>[k]` / `<recv>.k`). */
function isWireMapRead(node: ts.Node): boolean {
  if (!ts.isElementAccessExpression(node) && !ts.isPropertyAccessExpression(node)) return false
  const recv = node.expression
  const field = ts.isPropertyAccessExpression(recv)
    ? recv.name.text
    : ts.isElementAccessExpression(recv) && ts.isStringLiteralLike(recv.argumentExpression)
      ? recv.argumentExpression.text
      : null
  if (field === null || !WIRE_MAP_FIELDS.has(field)) return false
  // `.query.x` only: `.headers.get(...)` / `.headers.length` are method / member reads typed below anyway.
  return !(ts.isPropertyAccessExpression(node) && ts.isCallExpression(node.parent))
}

/** A write target (`m[k] = v`, `m[k] ??= v`, `delete m[k]`, `m[k]++`), not a read. */
function isWriteTarget(node: ts.Node): boolean {
  const p = node.parent
  if (ts.isBinaryExpression(p) && p.left === node)
    return (
      p.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      p.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
      p.operatorToken.kind !== ts.SyntaxKind.BarBarEqualsToken &&
      p.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionEqualsToken &&
      p.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandEqualsToken
    )
  return ts.isDeleteExpression(p) || ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)
}

function candidates(sf: ts.SourceFile): KeyedReadSpan[] {
  const out: KeyedReadSpan[] = []
  const visit = (node: ts.Node): void => {
    if (isWireMapRead(node) && !isWriteTarget(node)) {
      const start = node.getStart(sf)
      out.push({ start, end: node.end, line: sf.getLineAndCharacterOfPosition(start).line + 1 })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** The native keyed-read node spanning exactly `span`: descend through the children containing it. */
function nativeKeyedRead(
  sf: NativeSourceFile,
  span: KeyedReadSpan,
): NativeNode & { readonly expression: NativeNode } {
  let node: NativeNode = sf
  for (;;) {
    if (
      (isElementAccessExpression(node) || isPropertyAccessExpression(node)) &&
      node.end === span.end &&
      node.getStart(sf) === span.start
    )
      return node
    const next: NativeNode | undefined = node.forEachChild(c =>
      c.pos <= span.start && span.end <= c.end ? c : undefined,
    )
    if (next === undefined)
      throw new Error(
        `single-value-map-read: native AST has no keyed read at ${sf.fileName}:${span.line}`,
      )
    node = next
  }
}

/** Every non-nullish constituent is a string-keyed map with a `string` value (or the receiver is unresolved). */
function* isSingleValueMap(checker: Checker, type: Type): APIRequestGenerator<boolean> {
  if (type.flags & TypeFlags.Any || type.isErrorType()) return true
  const constituents: readonly Type[] = type.isUnionType() ? yield* type.getTypes.gen() : [type]
  const parts = constituents.filter(
    t => !(t.flags & (TypeFlags.Null | TypeFlags.Undefined | TypeFlags.Void)),
  )
  if (parts.length === 0) return false
  const facts = yield* all(
    ...parts.map(t =>
      all(
        checker.isArrayType.gen(t),
        checker.isTupleType.gen(t),
        checker.getIndexInfosOfType.gen(t),
      ),
    ),
  )
  return facts.every(([isArray, isTuple, infos]) => {
    if (isArray || isTuple) return false
    const info = infos.find(i => i.keyType.flags & TypeFlags.String)
    return info !== undefined && (info.valueType.flags & TypeFlags.StringLike) !== 0
  })
}

/** Rule-8 findings of the given repo-relative files (parsed by the caller, `setParentNodes` on). */
export function scanSingleValueMapReads(
  rootDir: string,
  files: ReadonlyMap<string, ts.SourceFile>,
): KeyedReadFinding[] {
  const flagged = [...files]
    .map(([rel, sf]) => ({ rel, spans: candidates(sf) }))
    .filter(f => f.spans.length > 0)
  if (flagged.length === 0) return []
  const api = new API({ cwd: rootDir })
  try {
    const program = api.createProgram(
      flagged.map(f => join(rootDir, f.rel)),
      PROGRAM_OPTIONS,
    )
    const reads = flagged.flatMap(({ rel, spans }) => {
      const sf = program.getSourceFile(join(rootDir, rel))
      if (!sf) throw new Error(`single-value-map-read: program has no source for ${rel}`)
      return spans.map(span => ({ file: rel, line: span.line, read: nativeKeyedRead(sf, span) }))
    })
    const { checker } = program.getProject()
    const types = checker.getTypeAtLocation(reads.map(r => r.read.expression))
    const folded = api.batch(...types.map(t => isSingleValueMap(checker, t)))
    return reads.filter((_, i) => folded[i]).map(({ file, line }) => ({ file, line }))
  } finally {
    api.close()
  }
}
