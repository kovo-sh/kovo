/**
 * Pure helpers of the polyglot policy-model extractor (`policy-model-extractor.ts`), free of regexes and role
 * wordlists: sibling group scope, the extension -> language table, IR guard facts read structurally from the polyglot
 * IR (`if` statements, PHP literal / variable shapes, Python inline arms, `Opaque` lines, static calls), the extraction
 * input shape, the advisory cohort ranking of guard-level leads, and the sibling RBAC divergence premise / lead shapes.
 */
import { alwaysExits, walkDecl, walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'
import { deniesOnMatch } from './policy-callee-guards.ts'
import type { NextServerActionBinding } from './policy-schema-premises.ts'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import type { PolicyModelScanOverrides } from '../../run-safety-budgets.ts'
import type {
  GuardLevelLead,
  ExtractedRolePremise,
  MissingRoleGuardLead,
  PolicyLanguage,
  PolicySyntaxCoverage,
  PolicySyntaxSource,
  Unit,
} from './policy-model-types.ts'
import {
  trpcRouterDirInfo,
  type GuardStrengthTier,
  type SurfaceCohortLead,
} from './policy-surface-cohorts.ts'
import { fnv } from './policy-guard-tiers.ts'

// ---- sibling grouping, languages, syntax coverage ----------------------------------------------------------

/** Sibling-divergence group scope: a class-less TS unit groups by its router directory (when under one), else its file. */
export const siblingGroupScopeOf = (
  lang: PolicyLanguage,
  cls: string | undefined,
  file: string,
): string => (lang === 'typescript' && !cls ? (trpcRouterDirInfo(file)?.dir ?? file) : file)

export const LANG_BY_EXT: Readonly<Record<string, PolicyLanguage>> = {
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.js': 'typescript',
  '.jsx': 'typescript',
  '.mjs': 'typescript',
  '.cjs': 'typescript',
  '.py': 'python',
  '.rb': 'ruby',
  '.go': 'go',
  '.php': 'php',
  '.java': 'java',
  '.cs': 'csharp',
  '.rs': 'rust',
}
export const NO_SYNTAX_COVERAGE: PolicySyntaxCoverage = Object.freeze({
  parsed: 0,
  lineGrammar: 0,
  'unparsed.unsupported_language': 0,
  'unparsed.budget_exceeded': 0,
  'unparsed.parse_fault': 0,
})

// ---- IR guard facts (PHP principal guards, Python inline arms) ---------------------------------------------------

type IfStmt = Extract<Stmt, { kind: 'if' }>
/**
 * Every `if` of a parsed file: nested blocks and function / method bodies; closure bodies only with `intoClosures` (a
 * closure's `if` guards the closure, never the handler enclosing it). `Set`: decls may also sit in `topLevel`.
 */
export function ifStatements(sf: ParsedSyntaxFile, intoClosures: boolean): IfStmt[] {
  const out = new Set<IfStmt>()
  const decl = (d: Decl): void => {
    if (d.kind === 'function' && d.body) block(d.body)
    else if (d.kind === 'type') d.members.forEach(decl)
  }
  const block = (ss: readonly Stmt[]): void =>
    ss.forEach(s => {
      if (s.kind === 'if') {
        out.add(s)
        block(s.then)
        block(s.otherwise)
      } else if (s.kind === 'loop') block(s.body)
      else if (s.kind === 'try') [s.body, ...s.handlers, s.finalizer].forEach(block)
      else if (s.kind === 'decl') decl(s.decl)
    })
  block(sf.topLevel)
  sf.decls.forEach(decl)
  if (!intoClosures) return [...out]
  const visit = {
    expr: (e: Expr) => (e.kind === 'func' ? block(e.body) : undefined),
    decl: (d: Decl) => (d.kind === 'function' && d.body ? block(d.body) : undefined),
  }
  walkStmts(sf.topLevel, visit)
  for (const d of sf.decls) walkDecl(d, visit)
  return [...out]
}
export const isPhpVar = (e: Expr): boolean => e.kind === 'ident' && e.name.startsWith('$')
/** PHP value-test builtins (`!isset($x)`, `!empty($x)`, `!is_array($x)`): they test a value, never a principal. */
export const PHP_VALUE_TESTS: ReadonlySet<string> = new Set(['isset', 'empty'])
/** Literal argument: scalar, bare / class constant (`ROLE_X`, `Role::ADMIN`), or a negated number. */
export const phpLiteralArg = (e: Expr): boolean =>
  ['string', 'number', 'bool', 'null'].includes(e.kind) ||
  (e.kind === 'ident' && !isPhpVar(e)) ||
  (e.kind === 'member' && e.object.kind === 'ident' && !isPhpVar(e.object)) ||
  (e.kind === 'unary' && e.operand.kind === 'number')
export interface IrGuardSite {
  readonly line: number
  readonly col: number
  readonly member: string
}
/**
 * Python `if <cond>: <stmt>` headers whose inline arm neither exits (`return` / `raise`) nor denies (shared deny grammar):
 * the condition is no guard (`if role != 'admin': log(...)` falls through), so its column span is blanked per line.
 */
export function pyNonDenyingInlineTests(
  sf: ParsedSyntaxFile,
  text: string,
): Map<number, Array<readonly [number, number]>> {
  const out = new Map<number, Array<readonly [number, number]>>()
  for (const s of ifStatements(sf, true)) {
    const arm = s.then[0],
      t = s.test.span
    if (!arm || arm.span.startLine !== t.endLine || alwaysExits(s.then, () => false)) continue
    if (deniesOnMatch('', '', text.slice(arm.span.startOffset, arm.span.endOffset))) continue
    for (let k = t.startLine; k <= t.endLine; k += 1)
      out.set(k, [
        ...(out.get(k) ?? []),
        [k === t.startLine ? t.startCol - 1 : 0, k === t.endLine ? t.endCol - 1 : Infinity],
      ])
  }
  return out
}
export const blankSpans = (
  text: string,
  spans: readonly (readonly [number, number])[] = [],
): string =>
  spans.reduce(
    (t, [a, z]) =>
      t.slice(0, a) +
      ' '.repeat(Math.max(0, Math.min(z, t.length) - a)) +
      t.slice(Math.min(z, t.length)),
    text,
  )
/** 1-based lines inside `Opaque` statements / declarations of a parsed file (no IR structure to read there). */
export function opaqueLines(sf: ParsedSyntaxFile): Set<number> {
  const out = new Set<number>(),
    mark = (a: number, z: number): void => {
      for (let k = a; k <= z; k += 1) out.add(k)
    }
  const block = (ss: readonly Stmt[]): void =>
    ss.forEach(s => {
      if (s.kind === 'opaque') mark(s.span.startLine, s.span.endLine)
      else if (s.kind === 'if') {
        block(s.then)
        block(s.otherwise)
      } else if (s.kind === 'loop') block(s.body)
      else if (s.kind === 'try') [s.body, ...s.handlers, s.finalizer].forEach(block)
    })
  const visit = {
    expr: (e: Expr) => (e.kind === 'func' ? block(e.body) : undefined),
    decl: (d: Decl) =>
      d.kind === 'opaque'
        ? mark(d.span.startLine, d.span.endLine)
        : d.kind === 'function' && d.body
          ? block(d.body)
          : undefined,
  }
  block(sf.topLevel)
  walkStmts(sf.topLevel, visit)
  for (const d of sf.decls) walkDecl(d, visit)
  return out
}
/** `Facade::method` static call: the PHP IR spells it `member(ident(Facade), method)`; a namespace prefix is dropped. */
export const isStaticCall = (e: Expr, owner: string, method: string): boolean =>
  e.kind === 'member' &&
  e.property === method &&
  e.object.kind === 'ident' &&
  (e.object.name.split('\\').at(-1) ?? '') === owner

// ---- extraction input & advisory lead ranking --------------------------------------------------------------------

export interface PolicyModelInput {
  readonly repoRoot?: string
  readonly index?: RepoSourceIndex
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Explicit caps (clamped to the hard ceilings in `run-safety-budgets.ts`); otherwise `KOVO_POLICY_*` env, then defaults. */
  readonly limits?: PolicyModelScanOverrides
  /** Optional Phase-0 Next.js Server Actions (`pageRoute` + `Next-Action` ID) to bind onto matching `'use server'` leads & premises. */
  readonly runtimeServerActions?: readonly NextServerActionBinding[]
  /** The run's shared polyglot IR index; absent = one bounded extraction-scoped phase (`withPolicySyntaxPhase`). */
  readonly syntax?: PolicySyntaxSource
}
/**
 * Advisory cohort leads drive the guard-level ranking (never `rolePremises` / `missingGuardLeads`): cohort-flagged
 * handlers rank first, and one the sensitivity grammar skipped joins (divergence: own tier; amplification: weak_perm).
 */
export function cohortRankedLeads(
  ranked: readonly GuardLevelLead[],
  cohortLeads: readonly SurfaceCohortLead[],
  leadIds: ReadonlySet<string>,
  unitAt: ReadonlyMap<string, Unit>,
  levelLead: (
    u: Unit,
    tier: GuardStrengthTier,
    sensitivity: GuardLevelLead['sensitivity'],
  ) => GuardLevelLead,
): GuardLevelLead[] {
  const atKey = (l: { readonly file: string; readonly line: number }): string =>
    `${l.file}:${l.line}`
  const cohortAt = new Map(cohortLeads.map(l => [atKey(l), l] as const))
  const covered = new Set([...ranked.map(atKey), ...leadIds])
  const joinable = [...cohortAt.values()].filter(
    l => !covered.has(atKey(l)) && unitAt.has(atKey(l)),
  )
  const joined = joinable.map(l =>
    levelLead(
      unitAt.get(atKey(l))!,
      l.kind === 'cohort_guard_divergence' ? l.guardStrengthTier : 'weak_perm',
      l.read ? 'privileged_read' : 'mutation',
    ),
  )
  return [
    ...joined,
    ...ranked.filter(l => cohortAt.has(atKey(l))),
    ...ranked.filter(l => !cohortAt.has(atKey(l))),
  ]
}

// ---- sibling RBAC divergence premise & lead ---------------------------------------------------------------------

type SiblingLeadFields = Pick<
  MissingRoleGuardLead,
  'operationHint' | 'requiredRoles' | 'guardedSiblings' | 'confidence' | 'reason'
>
/** `sibling_handler_premise` of an unguarded candidate `c` whose `siblings` role-guarded siblings enforce `requiredRoles`. */
export function siblingHandlerPremise(
  c: Unit,
  siblings: number,
  f: SiblingLeadFields,
): ExtractedRolePremise {
  return {
    kind: 'sibling_handler_premise',
    resource: c.resource,
    operationHint: f.operationHint,
    requiredRoles: f.requiredRoles,
    file: c.file,
    line: c.start,
    evidenceSummary:
      `${siblings} sibling handler(s) on ${c.resource} (${f.guardedSiblings.join(', ')}) enforce ${f.requiredRoles.join('|')}; ` +
      `${c.name} enforces no role guard${c.mutatesRole ? ' and performs a role-defining mutation' : ''}`,
    mutatesRole: c.mutatesRole,
    targetHandler: c.name,
  }
}
/** Sibling RBAC divergence lead of candidate `c`, carrying its recorded `rolePremise`. */
export function siblingDivergenceLead(
  c: Unit,
  f: SiblingLeadFields,
  rolePremise: ExtractedRolePremise,
): MissingRoleGuardLead {
  return {
    guardStrengthTier: 'none',
    id: `rbac_${fnv(`${c.file}:${c.start}:${c.name}`)}`,
    language: c.lang,
    resource: c.resource,
    file: c.file,
    line: c.start,
    enclosingSymbol: c.name,
    operationHint: f.operationHint,
    requiredRoles: f.requiredRoles,
    guardedSiblings: f.guardedSiblings,
    confidence: f.confidence,
    reason: f.reason,
    ...(c.routeHint ? { routeHint: c.routeHint } : {}),
    ...(c.nextActionId ? { nextActionId: c.nextActionId } : {}),
    rolePremise,
  }
}
