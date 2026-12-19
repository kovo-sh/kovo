/**
 * Type-body lowering (C73 Change 2): the statement-position children of a type body (Ruby class-body calls such as
 * a callback registration or `include`, Python class-body statements, Java static initializers) lower to
 * `type.bodyStmts`, and a grammar spec's `visibility` declaration tags each member method's declared visibility.
 * Syntax roles only: no framework, library, or authorization vocabulary.
 *
 * `type.members` is computed exactly as before by `./lower.ts`: every body child that is not a declaration stays an
 * `Opaque` member there, and this module lowers the same children a second time as statements. Section visibility
 * only ever adds the section call's own name to a method's `modifiers`; every other member is returned untouched.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { Decl, Stmt } from './polyglot-ir.ts'

/** How a language spells declaration visibility (the `visibility` member of every `./specs/*.ts` grammar spec). */
export type VisibilitySpec =
  /** Keyword tokens inside a grammar `modifier` node: already lowered into `modifiers` as written. */
  | { readonly kind: 'modifier_tokens'; readonly tokens: readonly string[] }
  /** Exported-ness is the identifier's case (Go): no declaration syntax to tag. */
  | { readonly kind: 'identifier_case' }
  /** A leading-underscore naming convention (Python): no declaration syntax to tag. */
  | { readonly kind: 'name_convention' }
  /**
   * Bare argument-less calls in a type body (`private`, `protected`, `public`) that set the visibility of every later
   * instance method in the same body until the next such call. A call that carries arguments (`private :name`,
   * `private def name`) never changes the section; singleton methods (a method with a receiver) are not affected.
   */
  | { readonly kind: 'section_call'; readonly calls: readonly string[] }

/** Grammar reads the type-body walk shares with `./lower.ts` member lowering (the CST type stays private there). */
export interface TypeBodyReader<N> {
  /** Named, non-comment children in source order. */
  readonly kids: (n: N) => readonly N[]
  /** Declaration or broken subtree: it lowers into `type.members`, never into `type.bodyStmts`. */
  readonly memberNode: (n: N) => boolean
  /** Block or grouping-only wrapper the member walk looks through. */
  readonly open: (n: N) => boolean
  /** Lower one statement-position node (fail-closed: unmapped syntax lowers to `Opaque`). */
  readonly stmt: (n: N) => Stmt[]
}

/** Statement-position children of one type body, in source order, walking the same wrappers member lowering opens. */
export function typeBodyStmts<N>(root: N | null, reader: TypeBodyReader<N>): Stmt[] {
  if (root === null) return []
  const visit = (n: N): Stmt[] => {
    if (reader.memberNode(n)) return []
    return reader.open(n) ? reader.kids(n).flatMap(visit) : reader.stmt(n)
  }
  return reader.kids(root).flatMap(visit)
}

/** `members` with each method's declared visibility tagged per the language's visibility spelling. */
export function membersWithVisibility(
  spec: VisibilitySpec,
  members: readonly Decl[],
  bodyStmts: readonly Stmt[],
): readonly Decl[] {
  switch (spec.kind) {
    case 'modifier_tokens':
    case 'identifier_case':
    case 'name_convention':
      return members
    case 'section_call':
      return sectionVisibility(spec.calls, members, bodyStmts)
    default:
      return assertNever(spec)
  }
}

interface Section {
  readonly at: number
  readonly word: string
}

function sectionVisibility(
  calls: readonly string[],
  members: readonly Decl[],
  bodyStmts: readonly Stmt[],
): readonly Decl[] {
  const sections = bodyStmts.flatMap((s): Section[] => {
    const word = sectionWord(s, calls)
    return word === null ? [] : [{ at: s.span.startOffset, word }]
  })
  if (sections.length === 0) return members
  return members.map(d => {
    if (d.kind !== 'function' || d.receiver !== null) return d
    const word = sections.findLast(s => s.at < d.span.startOffset)?.word
    return word === undefined ? d : { ...d, modifiers: [word, ...d.modifiers] }
  })
}

/** Name of a bare, argument-less section call statement (`private`, `private()`), else `null`. */
function sectionWord(s: Stmt, calls: readonly string[]): string | null {
  if (s.kind !== 'expr') return null
  const e = s.expr
  const callee = e.kind === 'call' && e.args.length === 0 ? e.callee : e
  return callee.kind === 'ident' && calls.includes(callee.name) ? callee.name : null
}
