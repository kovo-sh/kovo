/**
 * Confirmation-consistency audit (precision integrity). Two modes:
 *
 * 1. Evaluation denominator manifest (C100 F0-C; default when no store root is given):
 *      node scripts/audit-confirmation-consistency.ts [--check] [--json] [--write|--out <path>]
 *        [--compare <baseline.json>] [--root <repo dir>]
 *    Dynamically discovers and classifies every pinned TP/FP parity case under `tests/parity/**` (no committed
 *    manifest: Tenet 8 zero-contention). Duplicate ids, unclassified / invalid-enum cases, unrecognized parity shapes,
 *    and orphan pin signatures fail. `--write` saves the deterministic manifest to an arbitrary path and `--compare`
 *    reports drift of the live corpus against such a snapshot. See the section comment above `discoverParityCases`.
 *
 * 2. Persisted-store audit:
 * Reads persisted Kovo store(s) read-only and asserts the product invariant:
 *   every finding persisted `runtime_confirmed` / `confirmed` must have persisted evidence that
 *   satisfies its oracle — its linked replay spec's `last_verification_diff.verdict === 'confirmed'`,
 *   an OOB ProofReceipt (`finding.verification` starts with `ProofReceipt` / an
 *   `oob.receipt_confirmed` event), a baseline review, or a legacy floor confirmation with no
 *   contradicting spec verdict.
 *
 * Prints structured rows only (ids, classes, verdicts, statuses) — never bodies or probe strings.
 *
 * Usage:
 *   node scripts/audit-confirmation-consistency.ts --data-dir /tmp/heldout-.../data
 *   node scripts/audit-confirmation-consistency.ts /tmp/cell/data/app-seed1-grey-box
 * Store discovery is an unbounded, cycle-safe walk (directories are keyed by `realpath`, so symlink loops terminate).
 * It fails closed: an unreadable subtree, a missing root, a supplied root that yields 0 stores, or an unparseable
 * persisted JSON field is an audit error, never a silently smaller (and therefore vacuously clean) audit.
 *
 * Exit code 1 when any confirmed finding is contradicted by its persisted evidence; exit code 2 on usage or audit
 * errors (unreadable subtree / root without stores / unparseable rows).
 */
import { DatabaseSync } from 'node:sqlite'
import { readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { CvssV31Severity } from '../src/shared/cvss-v31.ts'
import { assertNever } from '../src/shared/run-status.ts'
import { lookupVulnTaxonomy } from '../src/vuln-taxonomy.ts'
import { deriveVerifiedCvss31, type CvssActorTier } from '../src/server/verify/cvss-v31.ts'
import { decodeTpScenarioBytes, formatTpScenarioDecodeError } from './lib/tp-scenario.ts'
import './lib/script-beacon.mts' // [stale-watch]

interface AuditRow {
  db: string
  findingId: string
  checkId: string
  title: string
  verificationClass: string | null
  status: string | null
  linkedSpecId: string | null
  specVerdict: string | null
  evidenceKind: 'spec' | 'receipt' | 'baseline' | 'floor_artifact' | 'none'
  ok: boolean
  conflictEvent: boolean
}

const STORE_FILE = 'kovo.sqlite'

const errorMessage = (err: unknown): string =>
  (err as NodeJS.ErrnoException)?.code ?? (err instanceof Error ? err.message : String(err))

/** Every `kovo.sqlite` under `root` (cycle-safe, no depth cutoff); each unreadable path is reported in `errors`. */
function dbsUnder(root: string, errors: string[]): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  const stack: string[] = []
  try {
    if (statSync(root).isFile()) {
      if (root.endsWith(STORE_FILE)) return [root]
      errors.push(`root is not a ${STORE_FILE} store: ${root}`)
      return out
    }
    stack.push(root)
  } catch (err) {
    errors.push(`unreadable root ${root}: ${errorMessage(err)}`)
    return out
  }
  while (stack.length > 0) {
    const dir = stack.pop()!
    let entries: string[]
    try {
      const real = realpathSync(dir)
      if (seen.has(real)) continue
      seen.add(real)
      entries = readdirSync(dir)
    } catch (err) {
      errors.push(`unreadable subtree ${dir}: ${errorMessage(err)}`)
      continue
    }
    for (const name of entries.sort()) {
      const path = join(dir, name)
      let isDir: boolean
      try {
        isDir = statSync(path).isDirectory()
      } catch (err) {
        errors.push(`unreadable entry ${path}: ${errorMessage(err)}`)
        continue
      }
      if (isDir) {
        if (name !== 'node_modules') stack.push(path)
      } else if (name === STORE_FILE) out.push(path)
    }
  }
  if (out.length === 0) errors.push(`root yielded 0 ${STORE_FILE} stores: ${root}`)
  return out.sort()
}

function auditDb(dbPath: string, errors: string[]): AuditRow[] {
  const db = new DatabaseSync(dbPath, { readOnly: true })
  const rows: AuditRow[] = []
  /** Parse one persisted JSON field; an unparseable field is an audit error (fail closed), never skipped silently. */
  const parse = (text: unknown, where: string): Record<string, unknown> | null => {
    try {
      const parsed = JSON.parse(String(text)) as unknown
      if (parsed !== null && typeof parsed === 'object') return parsed as Record<string, unknown>
      errors.push(`${dbPath}: ${where} is not a JSON object`)
    } catch (err) {
      errors.push(`${dbPath}: unparseable ${where}: ${errorMessage(err)}`)
    }
    return null
  }
  const eventFindingIds = (kind: string): Set<string> => {
    const ids = new Set<string>()
    const events = db.prepare(`select id, detail from events where kind = ?`).all(kind) as Array<{ id: unknown; detail: string }>
    for (const event of events) {
      const detail = parse(event.detail, `${kind} event ${String(event.id)} detail`)
      if (detail) ids.add(String(detail.findingId))
    }
    return ids
  }
  try {
    const findings = db.prepare(
      `select id, check_id, finding_kind, verification_class, verification_tier, replay_spec_id, provenance, finding from findings`,
    ).all() as Array<Record<string, unknown>>
    const specs = new Map<string, Record<string, unknown>>()
    for (const spec of db.prepare(`select id, last_verification_diff from replay_specs`).all() as Array<Record<string, unknown>>) {
      specs.set(String(spec.id), spec)
    }
    const receiptFindings = eventFindingIds('oob.receipt_confirmed')
    const conflictFindings = eventFindingIds('finding.confirmation_conflict')
    const floorConfirmed = eventFindingIds('deterministic_engine.confirmed')

    for (const row of findings) {
      if (row.verification_class !== 'runtime_confirmed') continue
      const finding = parse(row.finding, `finding ${String(row.id)}`)
      if (finding === null || finding.status !== 'confirmed') continue
      const specId = row.replay_spec_id ? String(row.replay_spec_id) : null
      const spec = specId ? specs.get(specId) : undefined
      let verdict: string | null = null
      if (spec?.last_verification_diff) {
        const parsed = parse(spec.last_verification_diff, `replay spec ${specId} last_verification_diff`)
        if (parsed === null) continue
        verdict = typeof parsed.verdict === 'string' ? parsed.verdict : null
      }
      const baseline = row.finding_kind === 'baseline_check' || row.verification_tier === 'baseline_confirmed'
      const receipt = receiptFindings.has(String(row.id))
        || (typeof finding.verification === 'string' && finding.verification.startsWith('ProofReceipt'))
      let evidenceKind: AuditRow['evidenceKind'] = 'none'
      let ok = false
      if (baseline) { evidenceKind = 'baseline'; ok = true }
      else if (verdict === 'confirmed') { evidenceKind = 'spec'; ok = true }
      else if (receipt) { evidenceKind = 'receipt'; ok = true }
      else if (verdict === null && floorConfirmed.has(String(row.id))) { evidenceKind = 'floor_artifact'; ok = true }
      rows.push({
        db: dbPath,
        findingId: String(row.id),
        checkId: String(row.check_id),
        title: String(finding.title ?? '').slice(0, 100),
        verificationClass: row.verification_class ? String(row.verification_class) : null,
        status: finding.status ? String(finding.status) : null,
        linkedSpecId: specId,
        specVerdict: verdict,
        evidenceKind,
        ok,
        conflictEvent: conflictFindings.has(String(row.id)),
      })
    }
  } finally {
    db.close()
  }
  return rows
}

// ---------------------------------------------------------------------------------------------------------------
// C100 F0-C: live evaluation denominator manifest (`--check` default; `--write <path>` / `--compare <path>` opt-in).
// Nothing is committed: the manifest is regenerated from the corpus on every run so concurrent pin landings never
// contend on a shared JSON (Golden Architecture Tenet 8).
//
// Every verdict-bearing parity case under `tests/parity/**` is discovered structurally (no hand-kept registry):
//   - corpus cases (`id` + `side` + boolean `expected.confirmed` + `exchanges`), plus each verdict-bearing variant in
//     a top-level pin array (an object element carrying `side` or a boolean `expected.confirmed`), keyed
//     `<caseId>::<pinKey>/<pinId | [index]>` and classified like its parent case;
//   - golden OSS transcript fixtures (`side` + boolean `expectedCurrentConfirm`);
//   - OSS TP pairs (`vulnerable` -> confirmed TP, `cleanTwin` -> rejected FP twin `<id>::cleanTwin`).
// Pin signatures (`{ id, signature }`) must each name a discovered case; ledgers (`{ version, legend, entries }`)
// are metadata. TP scenario records (`tests/parity/tp-scenarios/<bodyHash16>.json`) are generator inputs, not
// verdict-bearing transcripts: they are admitted only through `decodeTpScenarioBytes` (the sole codec authority) and
// never enter the denominator. Any other JSON shape fails closed so a new suite can never silently drop out of it.
//
// Classification is derived from shared primitives, never a wordlist: severity is the production CVSS v3.1
// calibrator (`deriveVerifiedCvss31`, `unknown` when the class has no calibrated profile), authz-ness is the canonical
// taxonomy OWASP cell (falling back to the structural principal count when the class is unregistered).
// ---------------------------------------------------------------------------------------------------------------

const PARITY_REL = 'tests/parity'
const TP_SCENARIO_PREFIX = `${PARITY_REL}/tp-scenarios/`
const MANIFEST_SCHEMA_VERSION = 1

type ExpectedVerdict = 'confirmed' | 'rejected'
type CaseSide = 'tp' | 'fp' | 'retest'
type ManifestSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
type PolicyDependency = 'wire_only' | 'requires_offwire_policy' | 'lab_attached'
type CustodyKind = 'live_host_order' | 'offline_snapshot'
type MigrationTarget = 'w1_non_authz' | 'w2_authz_wire' | 'w3_monolith_purge' | 'offwire_c101_pending'

interface ManifestEntry {
  readonly caseId: string
  readonly sourceFile: string
  readonly side: CaseSide
  readonly expectedVerdict: ExpectedVerdict
  readonly oracleFamily: string
  readonly severity: ManifestSeverity
  readonly policyDependency: PolicyDependency
  readonly custodyKind: CustodyKind
  readonly migrationTarget: MigrationTarget
}

type Classification = Omit<ManifestEntry, 'caseId' | 'sourceFile' | 'side' | 'expectedVerdict'>

interface Discovery {
  readonly entries: ManifestEntry[]
  readonly errors: string[]
  readonly pinSignatureIds: Map<string, string>
}

type Json = Record<string, unknown>

const isObj = (v: unknown): v is Json => v !== null && typeof v === 'object' && !Array.isArray(v)
const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null)
const sideOf = (v: unknown): CaseSide | null => (v === 'tp' || v === 'fp' || v === 'retest' ? v : null)
const verdictOf = (confirmed: boolean): ExpectedVerdict => (confirmed ? 'confirmed' : 'rejected')

function severityOf(cvss: CvssV31Severity | null): ManifestSeverity {
  switch (cvss) {
    case null:
      return 'unknown'
    case 'critical':
    case 'high':
    case 'medium':
    case 'low':
      return cvss
    case 'informational':
      return 'low'
    default:
      return assertNever(cvss, 'cvss severity')
  }
}

/** Closed host role enum -> CVSS actor tier (mirrors the confirmed-finding copy; unknown roles stay `PR:L`). */
function actorTierOf(persona: Json | null): CvssActorTier {
  if (persona === null) return 'unauthenticated'
  return persona.role === 'admin' || persona.role === 'owner' ? 'high_privilege' : 'low_privilege'
}

/** Every distinct value of `persona` / `ownerPersona` anywhere in the case (`null` persona = anonymous principal). */
function principalsOf(value: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(value)) for (const item of value) principalsOf(item, out)
  else if (isObj(value)) {
    for (const [key, v] of Object.entries(value)) {
      if (key === 'persona' || key === 'ownerPersona') out.add(typeof v === 'string' ? v : '<anonymous>')
      else principalsOf(v, out)
    }
  }
  return out
}

/** True when any exchange-like object carries a host-attested sequence or clock (causal host order custody). */
function carriesHostOrder(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(carriesHostOrder)
  if (!isObj(value)) return false
  if (value.hostClocks === true) return true
  for (const key of ['seq', 'hostSeq', 'startedAtOffsetMs', 'endedAtOffsetMs', 'raceBatchId']) {
    if (typeof value[key] === 'number' || (key === 'raceBatchId' && str(value[key]) !== null)) return true
  }
  return Object.values(value).some(carriesHostOrder)
}

/** True when any object in the case declares a `requiredRole` premise (an authorization policy, not a wire fact). */
function declaresRolePremise(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(declaresRolePremise)
  if (!isObj(value)) return false
  return str(value.requiredRole) !== null || Object.values(value).some(declaresRolePremise)
}

/**
 * Off-wire policy dependency: a declared role premise, or a single-tenant case whose principals differ only by role
 * (which actor may act is a policy fact; cross-tenant isolation is decidable from the wire alone).
 */
function needsOffwirePolicy(personas: readonly Json[], raw: Json): boolean {
  if (declaresRolePremise(raw)) return true
  const tenants = new Set(personas.map(p => String(p.tenant ?? '')))
  const roles = new Set(personas.map(p => String(p.role ?? '')))
  return personas.length >= 2 && tenants.size === 1 && roles.size >= 2
}

function classify(input: {
  readonly vulnClass: string | null
  readonly declaredFamily: string | null
  readonly method: string
  readonly actor: Json | null
  readonly personas: readonly Json[]
  readonly raw: Json
  readonly labAttached: boolean
}): Classification {
  const { vulnClass, declaredFamily, personas, raw } = input
  const taxonomy = lookupVulnTaxonomy(declaredFamily) ?? lookupVulnTaxonomy(vulnClass)
  const oracleFamily = declaredFamily ?? taxonomy?.id ?? vulnClass ?? 'unclassified'
  const actorTenant = input.actor ? String(input.actor.tenant ?? '') : null
  const tenants = new Set(personas.map(p => String(p.tenant ?? '')))
  const crossTenant = actorTenant === null ? tenants.size > 1 : [...tenants].some(t => t !== actorTenant)
  const cvss = vulnClass
    ? deriveVerifiedCvss31({ vulnClass, method: input.method, actorTier: actorTierOf(input.actor), crossTenant })
    : null
  const policyDependency: PolicyDependency = input.labAttached
    ? 'lab_attached'
    : needsOffwirePolicy(personas, raw) ? 'requires_offwire_policy' : 'wire_only'
  const authz = taxonomy
    ? taxonomy.owaspCategory === 'broken-access-control' || taxonomy.owaspCategory === 'auth-identity'
    : principalsOf(raw).size >= 2
  let migrationTarget: MigrationTarget
  switch (policyDependency) {
    case 'requires_offwire_policy':
      migrationTarget = 'offwire_c101_pending'
      break
    case 'lab_attached':
      migrationTarget = 'w3_monolith_purge'
      break
    case 'wire_only':
      migrationTarget = authz ? 'w2_authz_wire' : 'w1_non_authz'
      break
    default:
      migrationTarget = assertNever(policyDependency, 'policy dependency')
  }
  return {
    oracleFamily,
    severity: severityOf(cvss?.severity ?? null),
    policyDependency,
    custodyKind: carriesHostOrder(raw) ? 'live_host_order' : 'offline_snapshot',
    migrationTarget,
  }
}

function corpusEntries(rel: string, raw: Json, out: ManifestEntry[]): void {
  const caseId = String(raw.id)
  const side = sideOf(raw.side)
  const expected = raw.expected as Json
  if (side === null) throw new Error(`${rel}: corpus case side must be tp | fp | retest`)
  const personas = Array.isArray(raw.personas) ? raw.personas.filter(isObj) : []
  const exchanges = Array.isArray(raw.exchanges) ? raw.exchanges.filter(isObj) : []
  const composite = isObj(raw.composite) ? raw.composite : {}
  const receipt = isObj(raw.proofReceipt) ? raw.proofReceipt : {}
  const label = isObj(raw.canonicalLabel) ? raw.canonicalLabel : {}
  const v8 = isObj(composite.v8OracleInput) ? composite.v8OracleInput : {}
  const declared = str(composite.oracleFamily) ?? str(v8.family)
  const terminal = exchanges.find(x => x.id === composite.terminalExchangeId)
    ?? exchanges.filter(x => x.arm === 'probe').at(-1)
    ?? exchanges.at(-1)
  const actorHandle = terminal ? str(terminal.persona) : null
  const paths = isObj(raw.paths) ? raw.paths : {}
  const cls = classify({
    vulnClass: str(receipt.vulnClass) ?? str(composite.terminalVulnClass) ?? str(label.vulnClass),
    declaredFamily: declared === 'none' ? null : declared,
    method: str(receipt.targetMethod) ?? str(terminal?.method) ?? 'GET',
    actor: actorHandle === null ? null : (personas.find(p => p.handle === actorHandle) ?? {}),
    personas,
    raw,
    labAttached: paths.modernSaas === true,
  })
  out.push({ caseId, sourceFile: rel, side, expectedVerdict: verdictOf(expected.confirmed === true), ...cls })
  for (const [pinKey, pins] of Object.entries(raw)) {
    if (!Array.isArray(pins)) continue
    pins.forEach((pin: unknown, index) => {
      if (!isObj(pin)) return
      const pinExpected = isObj(pin.expected) ? pin.expected.confirmed : undefined
      const pinSide = sideOf(pin.side)
      if (pinSide === null && typeof pinExpected !== 'boolean') return
      const confirmed = typeof pinExpected === 'boolean' ? pinExpected : pinSide === 'tp'
      out.push({
        caseId: `${caseId}::${pinKey}/${str(pin.id) ?? `[${index}]`}`,
        sourceFile: rel,
        side: pinSide ?? (confirmed ? 'tp' : 'fp'),
        expectedVerdict: verdictOf(confirmed),
        ...cls,
      })
    })
  }
}

function goldenEntry(rel: string, raw: Json, out: ManifestEntry[]): void {
  const personas = Array.isArray(raw.personas) ? raw.personas.filter(isObj) : []
  const side = sideOf(raw.side)
  if (side === null) throw new Error(`${rel}: golden fixture side must be tp | fp | retest`)
  const cls = classify({
    vulnClass: null,
    declaredFamily: str(raw.oracle),
    method: 'GET',
    actor: null,
    personas,
    raw,
    labAttached: false,
  })
  out.push({ caseId: String(raw.id), sourceFile: rel, side, expectedVerdict: verdictOf(raw.expectedCurrentConfirm === true), ...cls })
}

function ossPairEntries(rel: string, raw: Json, out: ManifestEntry[]): void {
  const cls = classify({
    vulnClass: null,
    declaredFamily: str(raw.oracle),
    method: 'GET',
    actor: null,
    personas: [],
    raw,
    labAttached: false,
  })
  const id = String(raw.id)
  out.push({ caseId: id, sourceFile: rel, side: 'tp', expectedVerdict: 'confirmed', ...cls })
  out.push({ caseId: `${id}::cleanTwin`, sourceFile: rel, side: 'fp', expectedVerdict: 'rejected', ...cls })
}

function jsonFilesUnder(dir: string, errors: string[]): string[] {
  const out: string[] = []
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch (err) {
    errors.push(`unreadable parity directory ${dir}: ${errorMessage(err)}`)
    return out
  }
  for (const name of names) {
    const path = join(dir, name)
    let isDir: boolean
    try {
      isDir = statSync(path).isDirectory()
    } catch (err) {
      errors.push(`unreadable parity entry ${path}: ${errorMessage(err)}`)
      continue
    }
    if (isDir) out.push(...jsonFilesUnder(path, errors))
    else if (name.endsWith('.json')) out.push(path)
  }
  return out
}

function discoverParityCases(root: string): Discovery {
  const errors: string[] = []
  const entries: ManifestEntry[] = []
  const pinSignatureIds = new Map<string, string>()
  for (const path of jsonFilesUnder(join(root, PARITY_REL), errors)) {
    const rel = relative(root, path).split(sep).join('/')
    if (rel.startsWith(TP_SCENARIO_PREFIX)) {
      const decoded = decodeTpScenarioBytes(rel.slice(TP_SCENARIO_PREFIX.length, -'.json'.length), readFileSync(path))
      if (!decoded.ok) errors.push(`${rel}: ${formatTpScenarioDecodeError(decoded.error)}`)
      continue
    }
    let raw: unknown
    try {
      raw = JSON.parse(readFileSync(path, 'utf8'))
    } catch (err) {
      errors.push(`${rel}: unparseable JSON: ${errorMessage(err)}`)
      continue
    }
    try {
      if (!isObj(raw)) throw new Error(`${rel}: parity JSON is not an object`)
      const id = str(raw.id)
      if (id && 'side' in raw && isObj(raw.expected) && typeof raw.expected.confirmed === 'boolean' && Array.isArray(raw.exchanges)) {
        corpusEntries(rel, raw, entries)
      } else if (id && 'side' in raw && typeof raw.expectedCurrentConfirm === 'boolean') {
        goldenEntry(rel, raw, entries)
      } else if (id && isObj(raw.vulnerable) && isObj(raw.cleanTwin)) {
        ossPairEntries(rel, raw, entries)
      } else if (id && str(raw.signature) && Object.keys(raw).length === 2) {
        pinSignatureIds.set(id, rel)
      } else if (typeof raw.version === 'number' && isObj(raw.legend) && 'entries' in raw) {
        continue
      } else {
        throw new Error(`${rel}: unrecognized parity JSON shape (not a case, pin signature, or ledger)`)
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err))
    }
  }
  entries.sort((a, b) => (a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : 0))
  return { entries, errors, pinSignatureIds }
}

const ENTRY_KEYS = [
  'caseId', 'sourceFile', 'side', 'expectedVerdict', 'oracleFamily', 'severity', 'policyDependency', 'custodyKind',
  'migrationTarget',
] as const satisfies readonly (keyof ManifestEntry)[]

type Totals = Record<string, Record<string, { tp: number; fp: number; retest: number }>>

function totalsOf(entries: readonly ManifestEntry[]): Totals {
  const dims = ['expectedVerdict', 'oracleFamily', 'severity', 'policyDependency', 'custodyKind', 'migrationTarget'] as const
  const totals: Totals = { all: { cases: { tp: 0, fp: 0, retest: 0 } } }
  for (const dim of dims) totals[dim] = {}
  for (const entry of entries) {
    totals.all.cases[entry.side] += 1
    for (const dim of dims) {
      const bucket = (totals[dim][entry[dim]] ??= { tp: 0, fp: 0, retest: 0 })
      bucket[entry.side] += 1
    }
  }
  for (const dim of dims) {
    totals[dim] = Object.fromEntries(Object.entries(totals[dim]).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
  }
  return totals
}

/** Deterministic rendering: fixed key order, sorted cases, one case per line, no clocks or machine paths. */
function renderManifest(entries: readonly ManifestEntry[]): string {
  const header = JSON.stringify({
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    generator: 'node scripts/audit-confirmation-consistency.ts --write <path>',
    totals: totalsOf(entries),
  }, null, 2)
  const lines = entries.map(entry => `    ${JSON.stringify(Object.fromEntries(ENTRY_KEYS.map(key => [key, entry[key]])))}`)
  return `${header.slice(0, -2)},\n  "cases": [\n${lines.join(',\n')}\n  ]\n}\n`
}

function printSummary(entries: readonly ManifestEntry[]): void {
  const totals = totalsOf(entries)
  const all = totals.all.cases
  console.log(`evaluation manifest: ${entries.length} cases (tp ${all.tp}, fp ${all.fp}, retest ${all.retest})`)
  for (const [dim, buckets] of Object.entries(totals)) {
    if (dim === 'all') continue
    console.log(`\n${dim}`)
    const width = Math.max(...Object.keys(buckets).map(k => k.length), 8)
    console.log(`  ${'value'.padEnd(width)}  ${'tp'.padStart(6)}  ${'fp'.padStart(6)}  ${'retest'.padStart(6)}`)
    for (const [value, n] of Object.entries(buckets)) {
      console.log(`  ${value.padEnd(width)}  ${String(n.tp).padStart(6)}  ${String(n.fp).padStart(6)}  ${String(n.retest).padStart(6)}`)
    }
  }
}

function duplicateIds(ids: readonly string[]): string[] {
  const seen = new Set<string>()
  const dups = new Set<string>()
  for (const id of ids) (seen.has(id) ? dups : seen).add(id)
  return [...dups].sort()
}

const MANIFEST_FLAGS = new Set(['--check', '--json', '--write', '--out', '--compare', '--root'])
const MANIFEST_USAGE =
  'usage: node scripts/audit-confirmation-consistency.ts [--check] [--json] [--write|--out <path>] ' +
  '[--compare <baseline.json>] [--root <repo dir>]'

function isEvaluationManifestInvocation(args: readonly string[]): boolean {
  return args.length === 0 || MANIFEST_FLAGS.has(args[0] ?? '')
}

type EnumKey = Exclude<(typeof ENTRY_KEYS)[number], 'caseId' | 'sourceFile' | 'oracleFamily'>
const ENUM_DOMAINS: Readonly<Record<EnumKey, ReadonlySet<string>>> = {
  side: new Set<CaseSide>(['tp', 'fp', 'retest']),
  expectedVerdict: new Set<ExpectedVerdict>(['confirmed', 'rejected']),
  severity: new Set<ManifestSeverity>(['critical', 'high', 'medium', 'low', 'unknown']),
  policyDependency: new Set<PolicyDependency>(['wire_only', 'requires_offwire_policy', 'lab_attached']),
  custodyKind: new Set<CustodyKind>(['live_host_order', 'offline_snapshot']),
  migrationTarget: new Set<MigrationTarget>(['w1_non_authz', 'w2_authz_wire', 'w3_monolith_purge', 'offwire_c101_pending']),
}

/** Every entry must carry a known verdict, valid enum values, and a resolved oracle family (never `unclassified`). */
function invalidEntries(entries: readonly ManifestEntry[]): string[] {
  const out: string[] = []
  for (const entry of entries) {
    for (const [key, domain] of Object.entries(ENUM_DOMAINS)) {
      const value = entry[key as EnumKey]
      if (!domain.has(value)) out.push(`${entry.caseId} (${entry.sourceFile}): invalid ${key} ${JSON.stringify(value)}`)
    }
    if (!entry.oracleFamily || entry.oracleFamily === 'unclassified') {
      out.push(`${entry.caseId} (${entry.sourceFile}): unclassified oracle family`)
    }
  }
  return out
}

/** Drift of the live corpus against an explicitly supplied snapshot (missing / stale / duplicated / reclassified). */
function compareToBaseline(entries: readonly ManifestEntry[], baselinePath: string): string[] {
  let baseline: ManifestEntry[]
  try {
    const parsed = JSON.parse(readFileSync(baselinePath, 'utf8')) as { cases?: unknown }
    if (!Array.isArray(parsed.cases)) throw new Error('`cases` is not an array')
    baseline = parsed.cases as ManifestEntry[]
  } catch (err) {
    return [`baseline ${baselinePath} unreadable or malformed (${errorMessage(err)})`]
  }
  const drift: string[] = []
  for (const id of duplicateIds(baseline.map(e => e.caseId))) drift.push(`duplicate case id in baseline: ${id}`)
  const baselineById = new Map(baseline.map(e => [e.caseId, e]))
  const liveIds = new Set(entries.map(e => e.caseId))
  for (const entry of entries) {
    const prior = baselineById.get(entry.caseId)
    if (!prior) drift.push(`live case missing from baseline: ${entry.caseId} (${entry.sourceFile})`)
    else {
      const changed = ENTRY_KEYS.filter(key => prior[key] !== entry[key])
      if (changed.length > 0) drift.push(`classification drift for ${entry.caseId}: ${changed.join(', ')}`)
    }
  }
  for (const prior of baseline) if (!liveIds.has(prior.caseId)) drift.push(`baseline case no longer on disk: ${prior.caseId}`)
  return drift
}

/**
 * Live-corpus check (default) [`--json`] [`--write|--out <path>`] [`--compare <baseline.json>`] [`--root <repo dir>`];
 * returns the exit code (0 clean, 1 invariant violation or baseline drift, 2 usage).
 */
function runEvaluationManifest(args: readonly string[]): number {
  let json = false
  let writePath: string | null = null
  let comparePath: string | null = null
  let root = resolve(fileURLToPath(new URL('..', import.meta.url)))
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    const value = args[i + 1]
    if (arg === '--check') continue
    if (arg === '--json') json = true
    else if ((arg === '--write' || arg === '--out') && value) writePath = resolve(args[++i] ?? '')
    else if (arg === '--compare' && value) comparePath = resolve(args[++i] ?? '')
    else if (arg === '--root' && value) root = resolve(args[++i] ?? '')
    else {
      console.error(MANIFEST_USAGE)
      return 2
    }
  }
  const { entries, errors, pinSignatureIds } = discoverParityCases(root)
  for (const id of duplicateIds(entries.map(e => e.caseId))) errors.push(`duplicate case id on disk: ${id}`)
  errors.push(...invalidEntries(entries))
  const caseIds = new Set(entries.map(e => e.caseId))
  for (const [id, rel] of [...pinSignatureIds].sort()) {
    if (!caseIds.has(id)) errors.push(`${rel}: pin signature names no discovered parity case: ${id}`)
  }
  if (comparePath) errors.push(...compareToBaseline(entries, comparePath))
  if (errors.length > 0) {
    for (const line of errors) console.error(`audit-confirmation-consistency: ERROR ${line}`)
    console.error(`audit-confirmation-consistency: ${errors.length} violation(s)`)
    return 1
  }
  const rendered = renderManifest(entries)
  if (writePath) writeFileSync(writePath, rendered)
  if (json) process.stdout.write(rendered)
  else {
    printSummary(entries)
    if (writePath) console.log(`\nwrote ${writePath}`)
    if (comparePath) console.log(`\n${comparePath}: 0 drift`)
    console.log(`\nlive parity corpus: ${entries.length} cases classified, 0 duplicates, 0 unclassified`)
  }
  return 0
}

function runStoreAudit(args: readonly string[]): never {
  const roots = args[0] === '--data-dir' ? [args[1] ?? ''] : args
  if (roots.length === 0 || roots.some(root => !root)) {
    console.error('usage: node scripts/audit-confirmation-consistency.ts [--data-dir] <dir-or-db> [...]')
    process.exit(2)
  }

  const errors: string[] = []
  const dbs = roots.flatMap(root => dbsUnder(resolve(root), errors))
  let confirmed = 0
  let conflicts = 0
  const rows: AuditRow[] = []
  for (const dbPath of dbs) {
    for (const row of auditDb(dbPath, errors)) {
      rows.push(row)
      confirmed += 1
      if (!row.ok) conflicts += 1
    }
  }
  for (const row of rows.filter(r => !r.ok)) {
    console.log(JSON.stringify({
      conflict: true,
      db: row.db,
      findingId: row.findingId,
      checkId: row.checkId,
      title: row.title,
      verificationClass: row.verificationClass,
      status: row.status,
      linkedSpecId: row.linkedSpecId,
      specVerdict: row.specVerdict,
      evidenceKind: row.evidenceKind,
      conflictEvent: row.conflictEvent,
    }))
  }
  const byKind = rows.reduce<Record<string, number>>((acc, row) => {
    acc[row.evidenceKind] = (acc[row.evidenceKind] ?? 0) + 1
    return acc
  }, {})
  for (const error of errors) console.error(`audit-confirmation-consistency: ERROR ${error}`)
  console.log(JSON.stringify({ dbs: dbs.length, confirmed, conflicts, auditErrors: errors.length, evidenceKinds: byKind }))
  process.exit(errors.length > 0 ? 2 : conflicts === 0 ? 0 : 1)
}

const cliArgs = process.argv.slice(2)
// exitCode (not process.exit) so a large piped `--json` manifest is fully flushed before the process ends.
if (isEvaluationManifestInvocation(cliArgs)) process.exitCode = runEvaluationManifest(cliArgs)
else runStoreAudit(cliArgs)
