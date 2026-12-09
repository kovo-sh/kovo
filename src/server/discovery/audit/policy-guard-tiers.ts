/**
 * Guard-strength tiering and lead ids of the policy model (`policy-model-extractor.ts`): per-handler strength tier
 * (strongest resolved guard wins), the authentication-only marker lift, and the stable FNV-1a lead-id hash.
 */
import { classDecoratorGroupStart } from './policy-decorator-spans.ts'
import type { PolicyGuardKind, Unit } from './policy-model-types.ts'
import type { GuardStrengthTier } from './policy-surface-cohorts.ts'

export const emptyTierCounts = (): Record<GuardStrengthTier, number> => ({
  none: 0,
  authn_only: 0,
  weak_perm: 0,
  role_perm: 0,
  owner_only: 0,
})
const OWNER_ONLY_ROLES: ReadonlySet<string> = new Set(['owner', 'superadmin'])
const CLASS_MEMBER_START_RE =
  /^\s+@|^\s+(?:async\s+)?def\s|^\s+(?:(?:public|private|protected|static|async)\s+)*\w+\s*\([^)]*\)\s*(?::[^={]+)?\{\s*$/
/** True when the handler (its decorators / body) or its enclosing class header carries an authentication-only marker. */
export function hasAuthnMarker(
  AUTHN_MARKER_RE: RegExp,
  lines: readonly string[] | undefined,
  u: Pick<Unit, 'deco' | 'start' | 'end' | 'cls'>,
): boolean {
  if (!lines) return false
  const from = Math.max(0, Math.min(u.deco, u.start) - 1),
    to = Math.min(lines.length, u.end)
  for (let i = from; i < to; i += 1) if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  if (!u.cls) return false
  const classIdx = lines.findIndex(l => l.includes(`class ${u.cls}`))
  if (classIdx < 0) return false
  for (let i = classDecoratorGroupStart(lines, classIdx, true); i < classIdx; i += 1)
    if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
  for (let i = classIdx; i < Math.min(lines.length, from, classIdx + 40); i += 1) {
    if (i > classIdx && CLASS_MEMBER_START_RE.test(lines[i] ?? '')) break
    if (AUTHN_MARKER_RE.test(lines[i] ?? '')) return true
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
