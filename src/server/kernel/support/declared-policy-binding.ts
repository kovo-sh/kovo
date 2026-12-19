/**
 * EXP-B4 + Track 4B (R3-05): the operator-declared `kovo.role-policy/v1` rule grammar and its structural binding to the
 * probe's operation identity. One predicate, shared by the kernel premise check and the host policy loader.
 *
 * A rule binds only a single-operation exchange whose canonical operation key carries no `#opId` suffix
 * (`operationKeySuffixOf === ''`, non-empty `opId`) and that is not a batch. A non-REST (path-encoded procedure) probe
 * additionally needs the pattern's final segment to be a literal (never `*`, `:p`, `{p}` or `**`): the literal names the
 * one procedure the operator declared, so a wildcard or batch can never bind a multiplexed endpoint.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { operationKeySuffixOf } from '../../protocol/operation-key-serializer.ts'

/** EXP-B4: host SHA-256 policy digest (lowercase hex) and declared rule id (no wildcard, whitespace or empty id). */
const wellFormedPolicyRef = (digest: unknown, ruleId: unknown): boolean =>
  typeof digest === 'string' &&
  typeof ruleId === 'string' &&
  // @syntactic-regex: kovo.role-policy/v1 wire grammar (64-hex digest, rule id token)
  /^[0-9a-f]{64}$/.test(digest) &&
  // @syntactic-regex: kovo.role-policy/v1 wire grammar (rule id token)
  /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(ruleId)
// @syntactic-regex: path-template slot name grammar (`\w+`)
const isWordToken = (s: string): boolean => /^\w+$/.test(s)
/** A path-template slot segment: `*`, `:name` or `{name}`. */
export const isSlotSegment = (s: string): boolean =>
  s === '*' ||
  (s.length > 1 && s.startsWith(':') && isWordToken(s.slice(1))) ||
  (s.length > 2 && s.startsWith('{') && s.endsWith('}') && isWordToken(s.slice(1, -1)))
/** EXP-B4: a declared path pattern names >= 1 literal segment and `**` only as its last segment. */
function isConcreteDeclaredPolicyPattern(pattern: string): boolean {
  const ps = pattern.split('/')
  return (
    pattern.startsWith('/') &&
    !pattern.includes('?') &&
    !pattern.includes('#') &&
    ps.some(s => s !== '' && s !== '**' && !isSlotSegment(s)) &&
    ps.every((s, i) => (s === '**' ? i === ps.length - 1 : !s.includes('*') || s === '*'))
  )
}
/** EXP-B4: `*` / `:p` / `{p}` = one non-empty segment, trailing `**` = >= 1 more; literals match exactly. */
function declaredPolicyPathMatches(pattern: string, pathAndQuery: string): boolean {
  if (!isConcreteDeclaredPolicyPattern(pattern)) return false
  const ps = pattern.split('/'),
    xs = pathAndQuery.split('?')[0]!.split('/')
  for (let i = 0; i < ps.length; i++) {
    const p = ps[i]!,
      x = xs[i]
    if (p === '**') return xs.length > i && xs.slice(i).every(Boolean)
    if (x === undefined || (isSlotSegment(p) ? !x : p !== x)) return false
  }
  return ps.length === xs.length
}
/** Track 4B: the pattern's final segment is one non-empty literal (no slot, `*` or `**`). */
function endsInLiteralSegment(pattern: string): boolean {
  const last = pattern.slice(pattern.lastIndexOf('/') + 1)
  return last !== '' && last !== '**' && !isSlotSegment(last)
}
/** EXP-B4: the operator-declared `kovo.role-policy/v1` rule fields the host matched to the probe. */
export interface DeclaredPolicyRule {
  readonly operationKey: string
  readonly policyRuleId: string
  readonly policyDigest: string
  readonly pathPattern: string
  readonly effect: 'read' | 'write' | 'delete'
}
/** Track 4B: an exchange's decoded operation identity (a `FactExchange` satisfies it). */
export interface OperationIdentity {
  readonly transport: string
  readonly opId: string
  readonly isBatch: boolean
}
/**
 * Track 4B: one decoded operation addressed by its own `METHOD /path` key: a non-empty `opId` the canonical key elides
 * (`operationKeySuffixOf === ''`: REST, or a path-encoded procedure), never a batch. Multiplexed `#opId` keys (GraphQL,
 * JSON-RPC, framed transports) and the oversized-body sentinel never qualify.
 */
export const isSingleOperation = (op: OperationIdentity): boolean =>
  op.opId !== '' && operationKeySuffixOf(op.transport, op.opId) === '' && !op.isBatch
/**
 * EXP-B4 + Track 4B: a host digest + concrete rule bound to the (already probe-bound) single-operation `operationKey`
 * route (`METHOD /path`) and the probe's read / write effect class (`write` and `delete` both bind any non-read
 * effect); `null` = bound. `probeIsRead` is the oracle's credited read class (decoded read, or a proven read-only query).
 */
export function declaredPolicyRuleFailure(
  rule: DeclaredPolicyRule,
  probe: OperationIdentity,
  probeIsRead: boolean,
): { readonly code: string; readonly reason: string } | null {
  const { policyRuleId: id, policyDigest: dg, pathPattern: pp, effect } = rule
  if (
    !wellFormedPolicyRef(dg, id) ||
    typeof pp !== 'string' ||
    !isConcreteDeclaredPolicyPattern(pp) ||
    (effect !== 'read' && effect !== 'write' && effect !== 'delete')
  )
    return {
      code: 'unverified_role_restriction_premise',
      reason: 'declared rule lacks host digest/concrete rule',
    }
  // @syntactic-regex: canonical operation key wire grammar (`METHOD /path`, no `#opId` suffix)
  const route = /^[A-Za-z]+ (\/[^\s#]*)$/.exec(rule.operationKey)
  if (
    !isSingleOperation(probe) ||
    !route ||
    !declaredPolicyPathMatches(pp, route[1]!) ||
    (probe.transport !== 'rest' && !endsInLiteralSegment(pp)) ||
    (effect === 'read') !== probeIsRead
  )
    return {
      code: 'premise_operation_mismatch',
      reason: 'declared rule must bind the probe single-operation route + effect',
    }
  return null
}
