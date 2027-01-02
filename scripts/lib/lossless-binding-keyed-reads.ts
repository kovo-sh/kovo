/**
 * Rule 8 of `scripts/check-lossless-binding-firewall.ts` (`single-value-map-read`, QA 0b992cab0 tenancy-peer-midtier
 * duplicate header): a keyed read off an already-folded single-value wire map — `ex.query[k]`, `ex.query.id`,
 * `ex.requestHeaders['x-tenant']`, `w.headers[name]` — where the map's type is a string index signature with a `string`
 * value (`Record<string, string>`). Such a map kept one value per key (a repeated query key or header line collapsed),
 * so the control a binding check reads is not bound to the request the target acted on. Read the ordered pairs / raw
 * header lines instead.
 *
 * Two passes: a parser-only prefilter (`keyedReadSpans` in `lossless-binding-scanners.ts`, served from the findings
 * cache) keeps keyed reads whose receiver is a wire map field (`query`, `headers`, `requestHeaders`, `reqHeaders`),
 * then ONE native TypeScript 7 program (`typescript/sync`) over just the candidate files confirms the receiver type.
 * The native AST is the type oracle only: each candidate is bound to its native node by exact source span (a missing
 * node fails closed), all receiver types come back in one batched `getTypeAtLocation`, and the union / index-signature
 * facts in lockstep `api.batch` rounds. Pair lists (`[name, value][]`, number index) and `string[]`-valued collectors
 * are lossless and never flagged; an unresolved (`any` / error type) receiver fails closed and counts.
 */
import { join } from 'node:path'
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
import type { KeyedReadSpan } from './lossless-binding-scanners.ts'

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

/** Rule-8 findings of the given repo-relative files, each with its prefiltered reads (`keyedReadSpans`). */
export function scanSingleValueMapReads(
  rootDir: string,
  files: ReadonlyMap<string, readonly KeyedReadSpan[]>,
): KeyedReadFinding[] {
  const flagged = [...files]
    .map(([rel, spans]) => ({ rel, spans }))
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
