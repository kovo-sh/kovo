/**
 * Operator-declared role policy (`kovo.role-policy/v1`): host-only custody of an opt-in `kovo scan --policy` file.
 *
 * The host parses + validates the file fail-closed (bare wildcards, empty methods / paths, duplicate ids and unknown
 * keys are rejected), deep-freezes it and computes its SHA-256 `policyDigest` over the canonical rule JSON. Rule-id
 * grammar, pattern concreteness, probe binding and role rank are the kernel's own predicates, injected by the caller
 * as a `DeclaredPolicyGrammar` (the boundary layer never imports the kernel): one grammar, never a host copy. Nothing
 * the LLM writes reaches this module: the policy is armed once per CLI scan process (scoped to the scan origins) and
 * the settlement reads it only to bind a `declared_policy` kernel premise. The kernel still demands the full wire
 * proof (privileged control, anon denial, marker readback / delete custody, substantive read diff).
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { JSON_SCHEMA, load } from 'js-yaml'
import { z } from 'zod'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

export const ROLE_POLICY_SCHEMA = 'kovo.role-policy/v1'

/**
 * The kernel fact view of the host-recorded probe (origin + operation key + effect class + decoded operation identity:
 * transport, `opId` and the batch flag the kernel's single-operation binding judges).
 */
export interface DeclaredPolicyProbeFact {
  readonly origin: string
  readonly operationKey: string
  readonly isReadOperation: boolean
  readonly transport: string
  readonly opId: string
  readonly isBatch: boolean
}

/** The kernel's declared-policy predicates (`intra-tenant-rbac-helpers.ts`), injected so host and kernel never drift. */
export interface DeclaredPolicyGrammar {
  readonly isRuleId: (id: string) => boolean
  readonly isConcretePattern: (pattern: string) => boolean
  /** The kernel binding predicate: `pattern` covers the probe's single-operation route (effect judged by the kernel). */
  readonly patternCoversProbe: (pattern: string, probe: DeclaredPolicyProbeFact) => boolean
  /** The upper-cased HTTP method of a REST operation key (null = not a `METHOD /path` key: never bound). */
  readonly methodOf: (operationKey: string) => string | null
  /** Kernel role rank (`-1` = unranked). */
  readonly roleRank: (role: string) => number
}

const roleName = z.string().trim().min(1)
const policySchemaOf = (g: DeclaredPolicyGrammar) => {
  const ruleSchema = z
    .object({
      id: z.string().refine(id => g.isRuleId(id), 'rule id must be a concrete token'),
      summary: z.string().trim().min(1),
      methods: z
        // @syntactic-regex: HTTP method token grammar
        .array(z.string().regex(/^[A-Za-z]+$/, 'method must be an HTTP verb'))
        .min(1, 'methods must not be empty'),
      pathPatterns: z
        .array(
          z.string().refine(p => g.isConcretePattern(p), 'bare wildcard or malformed path pattern'),
        )
        .min(1, 'pathPatterns must not be empty'),
      requiredRole: roleName,
      deniedRoles: z.array(roleName).optional(),
      effect: z.enum(['read', 'write', 'delete']),
    })
    .strict()
  return z
    .object({
      schema: z.literal(ROLE_POLICY_SCHEMA),
      rules: z.array(ruleSchema).min(1, 'rules must not be empty'),
    })
    .strict()
    .refine(p => new Set(p.rules.map(r => r.id)).size === p.rules.length, 'duplicate rule id')
}

export interface DeclaredRolePolicyRule {
  readonly id: string
  readonly summary: string
  readonly methods: readonly string[]
  readonly pathPatterns: readonly string[]
  readonly requiredRole: string
  readonly deniedRoles: readonly string[]
  readonly effect: 'read' | 'write' | 'delete'
}
export interface DeclaredRolePolicy {
  readonly schema: typeof ROLE_POLICY_SCHEMA
  readonly rules: readonly DeclaredRolePolicyRule[]
  /** Host-computed SHA-256 (hex) of the canonical rule JSON; never read from the file. */
  readonly policyDigest: string
  /** The grammar the rules were validated with (matching reuses it; excluded from the digest). */
  readonly grammar: DeclaredPolicyGrammar
}

/** Canonical JSON with sorted object keys (array order is kept: rule order is operator-authored). */
function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>
    return `{${Object.keys(o)
      .sort()
      .map(k => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
      .join(',')}}`
  }
  return JSON.stringify(v)
}

/**
 * C88-W0-K1: a draft (or one of its rules) still marked `decision: UNREVIEWED` never loads, so an unedited starter (or
 * one seeded from observed allows) never self-launders into a `declared_policy` premise. Any other `decision` key
 * still fails the strict schema below.
 */
function unreviewedDraftAt(doc: unknown): string | null {
  const field = (v: unknown, k: string): unknown =>
    typeof v === 'object' && v !== null && !Array.isArray(v)
      ? (v as Record<string, unknown>)[k]
      : undefined
  if (field(doc, 'decision') === 'UNREVIEWED') return '<root>'
  const rules = field(doc, 'rules')
  const i = Array.isArray(rules) ? rules.findIndex(r => field(r, 'decision') === 'UNREVIEWED') : -1
  return i >= 0 ? `rules.${i}` : null
}

/** Parse + validate a `kovo.role-policy/v1` document (JSON or YAML text); throws on any violation (fail closed). */
export function parseDeclaredRolePolicy(
  text: string,
  grammar: DeclaredPolicyGrammar,
): DeclaredRolePolicy {
  let doc: unknown
  try {
    doc = text.trimStart().startsWith('{') ? JSON.parse(text) : load(text, { schema: JSON_SCHEMA })
  } catch (err) {
    throw new Error(
      `role policy: unparseable JSON/YAML (${err instanceof Error ? err.message : String(err)})`,
    )
  }
  const unreviewed = unreviewedDraftAt(doc)
  if (unreviewed !== null)
    throw new Error(
      `role policy: ${unreviewed} is an unedited draft (decision: UNREVIEWED); review the rule and drop the marker`,
    )
  const parsed = policySchemaOf(grammar).safeParse(doc)
  if (!parsed.success) {
    const issues = parsed.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`)
    throw new Error(`role policy: invalid ${ROLE_POLICY_SCHEMA} (${issues.join('; ')})`)
  }
  const rules = parsed.data.rules.map(r =>
    Object.freeze({
      id: r.id,
      summary: r.summary,
      methods: Object.freeze([...new Set(r.methods.map(m => m.toUpperCase()))]),
      pathPatterns: Object.freeze([...r.pathPatterns]),
      requiredRole: r.requiredRole,
      deniedRoles: Object.freeze([...(r.deniedRoles ?? [])]),
      effect: r.effect,
    }),
  )
  const policyDigest = createHash('sha256')
    .update(canonicalJson({ schema: ROLE_POLICY_SCHEMA, rules }))
    .digest('hex')
  return Object.freeze({
    schema: ROLE_POLICY_SCHEMA,
    rules: Object.freeze(rules),
    policyDigest,
    grammar,
  })
}

/** Read + validate an operator `--policy <path>` file (JSON or YAML). */
export function loadDeclaredRolePolicyFile(
  path: string,
  grammar: DeclaredPolicyGrammar,
): DeclaredRolePolicy {
  return parseDeclaredRolePolicy(readFileSync(path, 'utf8'), grammar)
}

/** The scan process's armed declared policy (CLI `--policy`), scoped to the scan's origins. */
type DeclaredRolePolicyState =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'armed'
      readonly policy: DeclaredRolePolicy
      readonly origins: ReadonlySet<string>
    }
const NONE: DeclaredRolePolicyState = Object.freeze({ kind: 'none' })
let armed: DeclaredRolePolicyState = NONE

/** Arm the policy for one scan (throws when already armed: one policy per scan process, never swapped mid-run). */
export function armDeclaredRolePolicy(
  policy: DeclaredRolePolicy,
  origins: readonly string[],
): void {
  if (armed.kind === 'armed') throw new Error('role policy: a declared policy is already armed')
  const scoped = new Set(origins.map(o => new URL(o).origin))
  if (scoped.size === 0) throw new Error('role policy: --policy needs at least one scan origin')
  armed = Object.freeze({ kind: 'armed', policy, origins: scoped })
}
/** Scan teardown: drop the armed policy (idempotent). */
export function disarmDeclaredRolePolicy(): void {
  armed = NONE
}

/** Kernel `declared_policy` premise fields (structurally an `IntraTenantRolePremise` variant), keyed to the probe. */
interface DeclaredPolicyPremiseFields {
  readonly kind: 'declared_policy'
  readonly hostVerified: true
  readonly operationKey: string
  readonly requiredRole: string
  readonly policyRuleId: string
  readonly policyDigest: string
  readonly pathPattern: string
  readonly effect: DeclaredRolePolicyRule['effect']
}
export type DeclaredPolicyResolution =
  | { readonly kind: 'bound'; readonly premise: DeclaredPolicyPremiseFields }
  | {
      readonly kind: 'unbound'
      readonly reason:
        | 'no_policy'
        | 'origin_not_armed'
        | 'no_matching_rule'
        | 'actor_not_restricted'
    }

/** The rule restricts the actor: a declared denied role, or a known rank strictly below the required role. */
function restricts(
  g: DeclaredPolicyGrammar,
  rule: DeclaredRolePolicyRule,
  actorRole: string,
): boolean {
  const role = actorRole.trim().toLowerCase()
  if (!role || role === rule.requiredRole.trim().toLowerCase()) return false
  if (rule.deniedRoles.some(d => d.trim().toLowerCase() === role)) return true
  const a = g.roleRank(role),
    r = g.roleRank(rule.requiredRole)
  return a >= 0 && r >= 0 && a < r
}

/**
 * Bind `declared_policy` premise fields for the host-recorded probe: the armed policy covers the probe origin, >= 1
 * rule matches the probe's method + concrete path, and EVERY matching rule restricts the probe actor (a matching rule
 * that admits the actor means the operator declared the access legitimate: no premise). First restricting rule wins.
 */
function resolveDeclaredPolicyPremise(
  state: DeclaredRolePolicyState,
  actorRole: string | null,
  fact: () => DeclaredPolicyProbeFact,
): DeclaredPolicyResolution {
  if (state.kind === 'none') return { kind: 'unbound', reason: 'no_policy' }
  const probe = fact()
  if (!URL.canParse(probe.origin) || !state.origins.has(new URL(probe.origin).origin))
    return { kind: 'unbound', reason: 'origin_not_armed' }
  const { grammar: g, rules, policyDigest } = state.policy
  const method = g.methodOf(probe.operationKey)
  const hits = rules.flatMap(rule => {
    const pathPattern =
      method !== null && rule.methods.includes(method)
        ? rule.pathPatterns.find(p => g.patternCoversProbe(p, probe))
        : undefined
    return pathPattern ? [{ rule, pathPattern }] : []
  })
  if (hits.length === 0) return { kind: 'unbound', reason: 'no_matching_rule' }
  if (!hits.every(h => restricts(g, h.rule, actorRole ?? '')))
    return { kind: 'unbound', reason: 'actor_not_restricted' }
  const { rule, pathPattern } = hits[0]!
  return {
    kind: 'bound',
    premise: {
      kind: 'declared_policy',
      hostVerified: attestHostVerifiedPremise('declared_policy'),
      operationKey: probe.operationKey,
      requiredRole: rule.requiredRole,
      policyRuleId: rule.id,
      policyDigest,
      pathPattern,
      effect: rule.effect,
    },
  }
}

/**
 * The settlement's declared-policy step: resolve against the armed policy, count the outcome (silent without
 * `--policy`), and return the resolution (the fact view is built only when a policy is armed).
 */
export function declaredPolicyOf(
  probe: { readonly actorRole: string | null },
  fact: () => DeclaredPolicyProbeFact,
  onCounter: (name: string) => void,
): DeclaredPolicyResolution {
  const r = resolveDeclaredPolicyPremise(armed, probe.actorRole, fact)
  if (r.kind === 'bound' || r.reason !== 'no_policy')
    onCounter(`coding_prove.rbac.declared_policy.${r.kind === 'bound' ? 'bound' : r.reason}`)
  return r
}
/** Missing-premise hint suffix: why an armed policy bound no rule (empty without `--policy`). */
export const declaredPolicyMissNote = (r: DeclaredPolicyResolution | null): string =>
  r?.kind === 'unbound' && r.reason !== 'no_policy' ? ` declared_policy_unbound=${r.reason}` : ''

/** Read-only run-scope summary of the declared boundaries (what agents should verify); no secrets. */
export function declaredRolePolicyScopeSummary(policy: DeclaredRolePolicy): string {
  return [
    `Declared role policy ${ROLE_POLICY_SCHEMA} (digest ${policy.policyDigest}, ${policy.rules.length} rules).`,
    'Each rule is a boundary to verify with a lower-role persona (host binds the premise; the kernel judges proof):',
    ...policy.rules.map(
      r =>
        `- ${r.id} [${r.effect}] ${r.methods.join('|')} ${r.pathPatterns.join(', ')} requires ${r.requiredRole}` +
        `${r.deniedRoles.length ? ` (denied: ${r.deniedRoles.join(', ')})` : ''}: ${r.summary}`,
    ),
  ].join('\n')
}
