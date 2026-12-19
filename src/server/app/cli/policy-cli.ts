/**
 * `kovo policy draft` + the opt-in `kovo scan --policy <path>` plumbing.
 *
 * `draft` projects the repo's own policy model (`extractPolicyModel`: the polyglot role-guard extractor every run
 * already uses; no new crawler) onto a human-reviewable `kovo.role-policy/v1` starter file, re-validated through the
 * same fail-closed loader `scan --policy` uses before it is written. `--personas` contributes role names only (never
 * credentials). Without `--policy` a scan is untouched: `loadScanPolicy(undefined)` is `null` and nothing is armed.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { extractPolicyModel } from '../../discovery/audit/policy-model-extractor.ts'
import {
  declaredPolicyRuleFailure,
  type DeclaredPolicyRule,
  type OperationIdentity,
} from '../../kernel/support/declared-policy-binding.ts'
import { intraTenantRoleRank } from '../../kernel/support/rbac-role-rank.ts'
import {
  armDeclaredRolePolicy,
  declaredRolePolicyScopeSummary,
  loadDeclaredRolePolicyFile,
  parseDeclaredRolePolicy,
  ROLE_POLICY_SCHEMA,
  type DeclaredPolicyGrammar,
  type DeclaredPolicyProbeFact,
  type DeclaredRolePolicy,
} from '../../boundary/policy/declared-role-policy.ts'

/** A well-formed probe-free rule the kernel predicate is asked about one field at a time. */
const SHAPE_RULE: DeclaredPolicyRule = Object.freeze({
  operationKey: '',
  policyRuleId: 'shape',
  policyDigest: '0'.repeat(64),
  pathPattern: '/shape',
  effect: 'read',
})
/** A single REST operation: the shape check never reaches the probe-binding stage it would judge. */
const SHAPE_PROBE: OperationIdentity = Object.freeze({
  transport: 'rest',
  opId: 'GET /shape',
  isBatch: false,
})
/** The kernel's verdict on a rule's own shape (digest / rule id / concrete pattern), before any probe binding. */
const kernelShapeOk = (rule: Partial<DeclaredPolicyRule>): boolean =>
  declaredPolicyRuleFailure({ ...SHAPE_RULE, ...rule }, SHAPE_PROBE, true)?.code !==
  'unverified_role_restriction_premise'

/** The kernel's own declared-policy predicate: the one grammar the host loader validates and matches with. */
const KERNEL_POLICY_GRAMMAR: DeclaredPolicyGrammar = Object.freeze({
  isRuleId: (policyRuleId: string) => kernelShapeOk({ policyRuleId }),
  isConcretePattern: (pathPattern: string) => kernelShapeOk({ pathPattern }),
  patternCoversProbe: (pathPattern: string, probe: DeclaredPolicyProbeFact) =>
    declaredPolicyRuleFailure(
      {
        ...SHAPE_RULE,
        operationKey: probe.operationKey,
        pathPattern,
        effect: probe.isReadOperation ? 'read' : 'write',
      },
      probe,
      probe.isReadOperation,
    ) === null,
  methodOf: (operationKey: string) => {
    const sp = operationKey.indexOf(' ')
    return sp > 0 ? operationKey.slice(0, sp).toUpperCase() : null
  },
  roleRank: intraTenantRoleRank,
})

const POLICY_HELP = [
  'Usage: kovo policy draft --repo <dir> [--personas <path>] --out <path>',
  '',
  `draft: writes a human-reviewable ${ROLE_POLICY_SCHEMA} starter file from the repo's discovered role guards.`,
  'Review every rule, then pass it to a scan with: kovo scan ... --policy <path>',
].join('\n')

/** Load the scan's `--policy` file fail-fast (before SQLite); null without `--policy`. */
export function loadScanPolicy(policyPath: string | undefined): DeclaredRolePolicy | null {
  if (policyPath === undefined) return null
  return loadRolePolicySource({ kind: 'file', path: policyPath, label: `--policy ${policyPath}` })
}

/** Where a `kovo.role-policy/v1` document comes from: a JSON / YAML file, or an already-parsed inline object. */
export type RolePolicySource =
  | { readonly kind: 'file'; readonly path: string; readonly label: string }
  | { readonly kind: 'inline'; readonly doc: unknown; readonly label: string }

/** The one fail-closed `kovo.role-policy/v1` validation (kernel grammar) for every source; `label` prefixes errors. */
export function loadRolePolicySource(source: RolePolicySource): DeclaredRolePolicy {
  try {
    switch (source.kind) {
      case 'file':
        return loadDeclaredRolePolicyFile(source.path, KERNEL_POLICY_GRAMMAR)
      case 'inline':
        return parseDeclaredRolePolicy(JSON.stringify(source.doc) ?? '', KERNEL_POLICY_GRAMMAR)
      default:
        return assertNever(source, 'RolePolicySource')
    }
  } catch (err) {
    throw new Error(`${source.label}: ${err instanceof Error ? err.message : String(err)}`)
  }
}

/** Arm the loaded policy for the scan origins and surface its read-only rule summary as a run scope note. */
export function armScanPolicy(
  policy: DeclaredRolePolicy,
  origins: readonly string[],
  writeScopeNote: (name: string, content: string) => void,
): void {
  armDeclaredRolePolicy(policy, origins)
  writeScopeNote('declared-role-policy', declaredRolePolicyScopeSummary(policy))
}

interface DraftOpts {
  readonly repo: string
  readonly out: string
  readonly personas: string | null
}

function parseDraftArgs(argv: readonly string[]): DraftOpts {
  const vals = new Map<string, string>()
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!
    if (flag !== '--repo' && flag !== '--out' && flag !== '--personas')
      throw new Error(`unknown argument ${flag}`)
    const val = argv[++i]
    if (!val || val.startsWith('--')) throw new Error(`${flag} requires a value`)
    vals.set(flag, val)
  }
  const repo = vals.get('--repo'),
    out = vals.get('--out')
  if (!repo || !out) throw new Error('--repo <dir> and --out <path> are required')
  return { repo, out, personas: vals.get('--personas') ?? null }
}

/** Persona role names (never credentials) from a persona JSON array or `{ personas: [...] }`. */
function personaRoles(path: string): string[] {
  const doc: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const list = Array.isArray(doc)
    ? doc
    : doc && typeof doc === 'object' && Array.isArray((doc as { personas?: unknown }).personas)
      ? (doc as { personas: unknown[] }).personas
      : []
  const roles = list.flatMap(p => {
    const r = p && typeof p === 'object' ? (p as { role?: unknown }).role : undefined
    return typeof r === 'string' && r.trim() ? [r.trim()] : []
  })
  return [...new Set(roles)].sort()
}

/** A route template as a declared pattern: `:p` / `{p}` kept, other dynamic segments (`[id]`, `<id>`) -> `*`. */
const patternOf = (template: string): string =>
  template
    .split('?')[0]!
    .split('/')
    .map(s =>
      // @syntactic-regex: path-template segment grammar (literal token, `:name`, `{name}`)
      s === '' || /^[\w.~-]+$/.test(s) || /^:\w+$/.test(s) || /^\{\w+\}$/.test(s) ? s : '*',
    )
    .join('/')

const effectOf = (method: string): 'read' | 'write' | 'delete' =>
  method === 'GET' || method === 'HEAD' ? 'read' : method === 'DELETE' ? 'delete' : 'write'

/** The least-privileged of a guard's admitted roles by known rank (first listed when none is ranked). */
function minRole(roles: readonly string[]): string {
  const ranked = roles.filter(r => intraTenantRoleRank(r) >= 0)
  ranked.sort((a, b) => intraTenantRoleRank(a) - intraTenantRoleRank(b))
  return ranked[0] ?? roles[0]!
}

function draftText(repo: string, roles: readonly string[]): { text: string; rules: number } {
  const model = extractPolicyModel({ repoRoot: resolve(repo) })
  const byKey = new Map<string, Record<string, unknown>>()
  for (const p of model.rolePremises) {
    // @syntactic-regex: REST operation key wire grammar (`METHOD /path`)
    const m = /^([A-Za-z]+)\s+(\/\S*)$/.exec(p.operationHint.trim())
    if (!m || p.requiredRoles.length === 0) continue
    const method = m[1]!.toUpperCase(),
      pattern = patternOf(m[2]!),
      requiredRole = minRole(p.requiredRoles)
    const key = `${method} ${pattern} ${requiredRole}`
    if (!KERNEL_POLICY_GRAMMAR.isConcretePattern(pattern) || byKey.has(key)) continue
    byKey.set(key, {
      id: `r${byKey.size + 1}-${method.toLowerCase()}`,
      summary: `Drafted from ${p.file}:${p.line} (${p.kind}); review before use.`,
      methods: [method],
      pathPatterns: [pattern],
      requiredRole,
      effect: effectOf(method),
    })
  }
  const header = [
    `# ${ROLE_POLICY_SCHEMA} starter drafted by \`kovo policy draft\` (${model.filesScanned} files scanned` +
      `${model.truncated ? ', TRUNCATED' : ''}).`,
    '# Review every rule: kovo binds a declared_policy premise only for probes these rules restrict.',
    ...(roles.length ? [`# Persona roles: ${roles.join(', ')}`] : []),
  ]
  // YAML block lists with JSON-quoted scalars (valid YAML; re-validated by the loader below).
  const body = [`schema: ${ROLE_POLICY_SCHEMA}`, 'rules:']
  for (const r of byKey.values())
    Object.entries(r).forEach(([k, v], i) =>
      body.push(`${i ? '   ' : '  -'} ${k}: ${JSON.stringify(v)}`),
    )
  return { text: `${[...header, ...body].join('\n')}\n`, rules: byKey.size }
}

/** `kovo policy <draft|help>`: exit 0 on success, 8 on usage, 1 on error. */
export async function runPolicyCli(argv: readonly string[]): Promise<0 | 1 | 8> {
  if (!argv.length || argv[0] === 'help' || argv[0] === '--help' || argv[0] === '-h') {
    console.log(POLICY_HELP)
    return argv.length ? 0 : 8
  }
  if (argv[0] !== 'draft') {
    console.error(`[kovo] policy: unknown subcommand ${argv[0]}\n${POLICY_HELP}`)
    return 8
  }
  let opts: DraftOpts
  try {
    opts = parseDraftArgs(argv.slice(1))
  } catch (err) {
    console.error(`[kovo] policy draft: ${err instanceof Error ? err.message : String(err)}`)
    return 8
  }
  try {
    const { text, rules } = draftText(opts.repo, opts.personas ? personaRoles(opts.personas) : [])
    if (rules === 0)
      throw new Error('no role-guarded HTTP routes discovered; write the policy by hand')
    // The starter must load through the same fail-closed loader `scan --policy` uses.
    const policy = parseDeclaredRolePolicy(text, KERNEL_POLICY_GRAMMAR)
    writeFileSync(opts.out, text, { mode: 0o600 })
    console.log(JSON.stringify({ out: opts.out, rules, policyDigest: policy.policyDigest }))
    return 0
  } catch (err) {
    console.error(`[kovo] policy draft: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }
}
