/**
 * Confirmation-consistency audit (precision integrity).
 *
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
import { readdirSync, realpathSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'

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

const args = process.argv.slice(2)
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
