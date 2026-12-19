/**
 * Guard-strength tiering and lead ids of the policy model (`policy-model-extractor.ts`): per-handler strength tier
 * (strongest resolved guard wins), the authentication-only marker lift, and the stable FNV-1a lead-id hash.
 */
import ts from 'typescript-v6'
import { enclosingSymbolAt, type SymbolStyle } from './data-access-obligations.ts'
import { classDecoratorGroupStart } from './policy-decorator-spans.ts'
import type { PolicyGuardKind, Unit } from './policy-model-types.ts'
import type { GuardStrengthTier } from './policy-surface-cohorts.ts'

const OWNER_ONLY_ROLES: ReadonlySet<string> = new Set(['owner', 'superadmin'])
interface ClassHeader {
  readonly firstLine: number
  readonly lastLine: number
  readonly identifiers: readonly string[]
}

// File-line arrays are owned by the extraction. Release each index with its source.
const classHeaderCache = new WeakMap<
  readonly string[],
  ReadonlyMap<string, readonly ClassHeader[]>
>()

function classHeaders(
  lines: readonly string[],
  file: string,
): ReadonlyMap<string, readonly ClassHeader[]> {
  const cached = classHeaderCache.get(lines)
  if (cached) return cached
  const sf = ts.createSourceFile(file, lines.join('\n'), ts.ScriptTarget.Latest, false)
  const headers = new Map<string, ClassHeader[]>()
  const line = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1
  const visit = (node: ts.Node): void => {
    if (ts.isClassLike(node) && node.name) {
      const identifiers: string[] = []
      const collect = (part: ts.Node): void => {
        if (ts.isIdentifier(part)) identifiers.push(part.text)
        ts.forEachChild(part, collect)
      }
      for (const decorator of ts.getDecorators(node) ?? []) collect(decorator)
      for (const heritage of node.heritageClauses ?? []) collect(heritage)
      const header = {
        firstLine: line(node.getStart(sf)),
        lastLine: line(node.end),
        identifiers,
      }
      const name = node.name.text
      const sameName = headers.get(name)
      if (sameName) sameName.push(header)
      else headers.set(name, [header])
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  classHeaderCache.set(lines, headers)
  return headers
}

/** True when the handler or its enclosing class header carries an authentication-only marker. */
export function hasAuthnMarker(
  AUTHN_MARKER_RE: RegExp,
  lines: readonly string[] | undefined,
  u: Pick<Unit, 'deco' | 'start' | 'end' | 'cls' | 'lang' | 'file'>,
): boolean {
  if (!lines) return false
  const from = Math.max(0, Math.min(u.deco, u.start) - 1),
    to = Math.min(lines.length, u.end)
  for (let i = from; i < to; i += 1) if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  if (!u.cls) return false
  if (u.lang === 'typescript') {
    const header = classHeaders(lines, u.file)
      .get(u.cls)
      ?.findLast(cls => cls.firstLine <= u.start && cls.lastLine >= u.end)
    return header?.identifiers.some(id => AUTHN_MARKER_RE.test(id)) ?? false
  }
  const classIdx = lines.findLastIndex((line, i) => i < from && line.includes(`class ${u.cls}`))
  if (classIdx < 0) return false
  const styles = {
    python: 'py',
    ruby: 'rb',
    php: 'php',
    go: 'go',
    java: 'java',
    csharp: 'java',
    rust: 'java',
  } as const satisfies Record<Exclude<Unit['lang'], 'typescript'>, SymbolStyle>
  const style = styles[u.lang]
  const brace = style !== 'py' && style !== 'rb'
  for (let i = classDecoratorGroupStart(lines, classIdx, brace, style); i <= classIdx; i += 1)
    if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  for (let i = classIdx + 1; i < from; i += 1) {
    const line = lines[i] ?? ''
    if (line.trimStart().startsWith('@') || enclosingSymbolAt([line], 1, style).name !== '(module)')
      break
    if (AUTHN_MARKER_RE.test(line)) return true
  }
  return false
}
/** Guard strength of one handler's resolved guards (strongest guard wins). */
export function guardStrengthTierOf(
  privRoles: (roles: readonly string[]) => string[],
  guards: readonly { readonly kind: PolicyGuardKind; readonly roles: readonly string[] }[],
): GuardStrengthTier {
  if (guards.length === 0) return 'none'
  const priv = privRoles(guards.flatMap(g => g.roles))
  if (priv.length > 0) return priv.every(r => OWNER_ONLY_ROLES.has(r)) ? 'owner_only' : 'role_perm'
  if (
    guards.some(
      g =>
        g.roles.length > 0 ||
        g.kind === 'permission_decorator' ||
        g.kind === 'permission_class' ||
        g.kind === 'ability_check' ||
        g.kind === 'policy_authorize' ||
        g.kind === 'policy_method',
    )
  )
    return 'weak_perm'
  return 'authn_only'
}
export const fnv = (s: string): string => {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(16).padStart(8, '0')
}
