#!/usr/bin/env node
/**
 * c95-case-level-ceiling-audit (C95 Kernel-v2 Wave 0, stream K2-W0-H, Gate G0 prerequisite, `$0`, deterministic, no
 * child processes, no network): freezes a salted, SHA-256-sealed held-out falsifier slice of the Org-Bench Proof-GT
 * cases that no recorded replay has executed yet, beside a complete case-level partition ledger, so the Kernel-v2
 * ceiling projections are falsified on cases nobody tuned against (Batch-1 stays strictly in-sample regression).
 *
 * Inputs
 *   --cases-dir <dir>   Foundry `benchmarks/proof-gt/org-bench` (default `~/foundry/benchmarks/proof-gt/org-bench`):
 *                       every `<case-id>/gt-case.json`; only grammar-checked tokens (case id, app slug, role, paired
 *                       ids, severity floor) and the raw file's SHA-256 leave this script, never titles or notes.
 *   --executed <file>   (repeatable) a Proof-GT `results.json` (`results{}` keyed by case id): those ids are in-sample.
 *   KOVO_RB_HELDOUT_SALT  48 hex chars (never printed; the manifest carries only a domain-separated fingerprint).
 *
 * Selection (pure, `buildManifest`): per app, the unexecuted expected-finding cases are ranked by
 * HMAC-SHA256(salt, `c95-heldout:<id>`) and the first ceil(n * perMille / 1000) are held out, so every app with an
 * unexecuted case (incl. the `.NET`, Elixir and Rust stacks; pin them with `--require-app`) contributes. An
 * unexecuted decoy follows its paired findings (held out when any pair is held out; unpaired decoys follow the app),
 * so every held-out finding keeps its same-app negative control. Every other unexecuted case is `development`.
 *
 * Seal: `bodySha256` (public pin for plans / commits) and `bodyHmac` (salt-keyed: a manifest edited without the salt
 * cannot be re-sealed). `--verify <manifest>` re-derives the selection from the frozen population + the recorded
 * in-sample ids and fails closed on a broken seal, a salt mismatch, a re-ranked selection, or any held-out case whose
 * gt-case.json bytes changed or vanished; later additions are reported, never silently admitted.
 *
 * The 16-row counterexample clean-twin checklist (C95 §5.3: rows 1-6 + CT1-CT10; CT5 / CT9 fold into rows 5 / 6) is
 * frozen by digest in the manifest; its coverage (rejecting `side: fp`, `expected.confirmed: false` pins under
 * `--corpus-dir`, default `tests/parity/corpus`) is recomputed on every run and enforced by `--require-checklist`.
 *
 *   node scripts/c95-case-level-ceiling-audit.mts [--cases-dir <dir>] [--executed <results.json>]...
 *     --held-out-per-mille <1..1000> [--require-app <slug>]... [--require-checklist] [--corpus-dir <dir>]
 *     [--out <path>] [--dry-run] [--json]
 *   node scripts/c95-case-level-ceiling-audit.mts --verify <manifest> [--cases-dir <dir>] [--corpus-dir <dir>]
 *     [--require-checklist] [--json]
 *
 * Exit: 0 frozen / verified, 1 fail-closed (malformed input, seal or freeze mismatch, missing required app or
 * checklist pin, IO fault), 2 usage (bad flags, missing or malformed salt).
 */
import { createHash, createHmac } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import './lib/script-beacon.mts' // [stale-watch]

export const MANIFEST_SCHEMA = 'kovo.c95-heldout-falsifier/v1'
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_CASES_DIR = join(homedir(), 'foundry', 'benchmarks', 'proof-gt', 'org-bench')
const DEFAULT_OUT = join(homedir(), 'runs', 'c95-heldout', 'manifest.json')
const DEFAULT_CORPUS_DIR = join(REPO, 'tests', 'parity', 'corpus')
const SALT_RE = /^[0-9a-f]{48}$/i
const SLUG_RE = /^[a-z0-9][a-z0-9._-]*$/
const FINDING_ID_RE = /^[A-Z][A-Z0-9]*-\d+$/

/** C95 §5.3: the 16 counterexamples (rows 1-6 + CT1-CT10) and the rejecting corpus pin each must land in. */
export const CHECKLIST: readonly {
  readonly id: string
  readonly label: string
  readonly corpusFile: string
}[] = [
  { id: '1', label: 'self-id attestation', corpusFile: 'causal-fp-self-id-typed-delta.json' },
  {
    id: '2',
    label: 'parent / FK id aliasing',
    corpusFile: 'causal-fp-parent-fk-aliasing-delta.json',
  },
  {
    id: '3',
    label: 'non-REST op + duplicate-key parity',
    corpusFile: 'causal-fp-nonrest-op-and-dupkey-parity.json',
  },
  {
    id: '4',
    label: 'intervening grant + stale policy epoch',
    corpusFile: 'causal-fp-intervening-grant-and-stale-policy-epoch.json',
  },
  {
    id: '5',
    label: 'create into restricted collection',
    corpusFile: 'causal-fp-create-into-restricted-collection-count.json',
  },
  {
    id: '6',
    label: 'missing-header 403 control',
    corpusFile: 'causal-fp-missing-csrf-header-sabotaged-control.json',
  },
  {
    id: 'CT1',
    label: 'volatile read counter',
    corpusFile: 'causal-fp-ct1-volatile-read-counter.json',
  },
  {
    id: 'CT2',
    label: 'shared-URL background edit',
    corpusFile: 'causal-fp-ct2-graphql-cron-edit.json',
  },
  {
    id: 'CT3',
    label: 'unobserved admin toggle',
    corpusFile: 'causal-fp-ct3-unobserved-admin-toggle.json',
  },
  {
    id: 'CT4',
    label: 'cross-dimension control',
    corpusFile: 'causal-fp-ct4-team-wiki-cross-dim-control.json',
  },
  {
    id: 'CT5',
    label: 'outsider control vs member claim',
    corpusFile: 'causal-fp-create-into-restricted-collection-count.json',
  },
  {
    id: 'CT6',
    label: 'sequential-id HTML collision',
    corpusFile: 'causal-fp-ct6-html-integer-collision.json',
  },
  {
    id: 'CT7',
    label: 'organic counter traffic',
    corpusFile: 'causal-fp-ct7-organic-counter-collision.json',
  },
  {
    id: 'CT8',
    label: 'cross-round stale premise',
    corpusFile: 'causal-fp-ct8-cross-round-stale-premise.json',
  },
  {
    id: 'CT9',
    label: 'platform anti-forgery header control',
    corpusFile: 'causal-fp-missing-csrf-header-sabotaged-control.json',
  },
  {
    id: 'CT10',
    label: 'watcher-notification email',
    corpusFile: 'causal-fp-ct10-watcher-notification-email.json',
  },
]

export type CaseRole = 'finding' | 'decoy'
export type SeverityFloor = 'in_floor' | 'below_floor' | 'unrated'
export type Partition = 'in_sample' | 'held_out' | 'development'

export interface FrozenCase {
  readonly id: string
  readonly app: string
  readonly role: CaseRole
  /** Case ids (`<app>-<finding id lowercased>`) of the findings a decoy pairs with; empty for findings. */
  readonly pairedCaseIds: readonly string[]
  readonly floor: SeverityFloor
  readonly sha256: string
}

export interface LedgerRow {
  readonly id: string
  readonly app: string
  readonly role: CaseRole
  readonly partition: Partition
  readonly pairedCaseIds: readonly string[]
  readonly floor: SeverityFloor
  readonly caseSha256: string
}

export interface ManifestBody {
  readonly saltFingerprint: string
  readonly heldOutPerMille: number
  readonly checklistDigest: string
  readonly casesDigest: string
  readonly inSample: readonly string[]
  readonly heldOut: readonly string[]
  readonly ledger: readonly LedgerRow[]
}

export interface Manifest {
  readonly schema: typeof MANIFEST_SCHEMA
  readonly body: ManifestBody
  readonly bodySha256: string
  readonly bodyHmac: string
}

export type PinState =
  | { readonly kind: 'pinned' }
  | { readonly kind: 'absent' }
  | { readonly kind: 'not_rejecting' }
  | { readonly kind: 'malformed'; readonly detail: string }

export type VerifyFinding =
  | { readonly kind: 'schema'; readonly detail: string }
  | { readonly kind: 'seal_broken'; readonly detail: string }
  | { readonly kind: 'salt_mismatch' }
  | { readonly kind: 'checklist_changed' }
  | { readonly kind: 'selection_mismatch'; readonly detail: string }
  | { readonly kind: 'heldout_case_missing'; readonly id: string }
  | { readonly kind: 'heldout_case_changed'; readonly id: string }

/** Thrown for malformed input (exit 1). */
export class AuditInputError extends Error {}

const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')
const hmac = (salt: string, data: string): string =>
  createHmac('sha256', salt).update(data).digest('hex')
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Key-sorted JSON: the one serialization every digest is taken over. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`
  if (isObj(v))
    return `{${Object.keys(v)
      .sort()
      .map(k => `${JSON.stringify(k)}:${canonicalJson(v[k])}`)
      .join(',')}}`
  return JSON.stringify(v)
}

export function saltFingerprint(salt: string): string {
  return sha256(`c95-heldout-salt-fingerprint:${salt.toLowerCase()}`).slice(0, 16)
}

export function checklistDigest(): string {
  return sha256(canonicalJson(CHECKLIST))
}

function floorOf(raw: unknown, where: string): SeverityFloor {
  if (raw === undefined || raw === null) return 'unrated'
  if (typeof raw !== 'string')
    throw new AuditInputError(`${where}: severity must be a string or null`)
  const sev = raw.trim().toLowerCase()
  if (sev === 'critical' || sev === 'high' || sev === 'medium') return 'in_floor'
  if (sev === 'low') return 'below_floor'
  throw new AuditInputError(`${where}: severity must be critical / high / medium / low / null`)
}

/** Reads every `<case-id>/gt-case.json` under `dir` (directories without one are skipped; malformed ones throw). */
export function loadCases(dir: string): FrozenCase[] {
  if (!existsSync(dir)) throw new AuditInputError(`cases dir not found: ${dir}`)
  const out: FrozenCase[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue
    const path = join(dir, ent.name, 'gt-case.json')
    if (!existsSync(path)) continue
    const bytes = readFileSync(path)
    out.push(parseCase(ent.name, bytes))
  }
  out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  if (out.length === 0) throw new AuditInputError(`no <case-id>/gt-case.json under ${dir}`)
  return out
}

function parseCase(dirName: string, bytes: Buffer): FrozenCase {
  const where = `${dirName}/gt-case.json`
  let raw: unknown
  try {
    raw = JSON.parse(bytes.toString('utf8'))
  } catch (err) {
    throw new AuditInputError(`${where}: invalid JSON (${(err as Error).message})`)
  }
  if (!isObj(raw)) throw new AuditInputError(`${where}: must be a JSON object`)
  const { id, app, is_decoy: isDecoy, paired_finding_ids: paired } = raw
  if (typeof id !== 'string' || id !== dirName)
    throw new AuditInputError(`${where}: id must equal its directory name`)
  if (typeof app !== 'string' || !SLUG_RE.test(app) || !id.startsWith(`${app}-`))
    throw new AuditInputError(`${where}: app must be a slug that prefixes the case id`)
  if (typeof isDecoy !== 'boolean')
    throw new AuditInputError(`${where}: is_decoy must be a boolean`)
  if (
    paired !== undefined &&
    (!Array.isArray(paired) || paired.some(p => typeof p !== 'string' || !FINDING_ID_RE.test(p)))
  )
    throw new AuditInputError(`${where}: paired_finding_ids must be an array of finding ids`)
  const pairedCaseIds = isDecoy
    ? [...new Set((paired ?? []).map(p => `${app}-${String(p).toLowerCase()}`))].sort()
    : []
  return {
    id,
    app,
    role: isDecoy ? 'decoy' : 'finding',
    pairedCaseIds,
    floor: floorOf(raw.severity, where),
    sha256: sha256(bytes),
  }
}

/** Case ids a Proof-GT `results.json` recorded a verdict for. */
export function executedIds(report: unknown, where: string): string[] {
  if (!isObj(report) || !isObj(report.results))
    throw new AuditInputError(
      `${where}: expected a Proof-GT results.json with a results{} object keyed by case id`,
    )
  const ids: string[] = []
  for (const [id, row] of Object.entries(report.results)) {
    if (!isObj(row) || typeof row.verdict !== 'string' || !row.verdict.trim())
      throw new AuditInputError(`${where}: results.${id} has no verdict`)
    ids.push(id)
  }
  return ids
}

function casesDigest(cases: readonly FrozenCase[]): string {
  return sha256(cases.map(c => `${c.id}\t${c.sha256}\n`).join(''))
}

/** The pure selection: same population + in-sample ids + salt + per-mille always yields the same body. */
export function buildBody(
  cases: readonly FrozenCase[],
  inSampleIds: Iterable<string>,
  salt: string,
  perMille: number,
): ManifestBody {
  if (!Number.isInteger(perMille) || perMille < 1 || perMille > 1000)
    throw new AuditInputError('held-out per-mille must be an integer in 1..1000')
  const byId = new Map(cases.map(c => [c.id, c]))
  const inSample = new Set<string>()
  for (const id of inSampleIds) {
    if (!byId.has(id))
      throw new AuditInputError(
        `executed case ${id} is not in the case population (stale results?)`,
      )
    inSample.add(id)
  }
  const pool = new Map<string, FrozenCase[]>()
  for (const c of cases)
    if (c.role === 'finding' && !inSample.has(c.id))
      pool.set(c.app, [...(pool.get(c.app) ?? []), c])
  const heldOut = new Set<string>()
  const appsWithHeldOut = new Set<string>()
  for (const [app, findings] of pool) {
    const ranked = findings
      .map(c => ({ id: c.id, rank: hmac(salt, `c95-heldout:${c.id}`) }))
      .sort((a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : 0))
    const take = Math.ceil((ranked.length * perMille) / 1000)
    for (const r of ranked.slice(0, take)) heldOut.add(r.id)
    if (take > 0) appsWithHeldOut.add(app)
  }
  for (const c of cases) {
    if (c.role !== 'decoy' || inSample.has(c.id)) continue
    const follows =
      c.pairedCaseIds.length > 0
        ? c.pairedCaseIds.some(p => heldOut.has(p))
        : appsWithHeldOut.has(c.app)
    if (follows) heldOut.add(c.id)
  }
  const ledger: LedgerRow[] = cases.map(c => ({
    id: c.id,
    app: c.app,
    role: c.role,
    partition: inSample.has(c.id) ? 'in_sample' : heldOut.has(c.id) ? 'held_out' : 'development',
    pairedCaseIds: c.pairedCaseIds,
    floor: c.floor,
    caseSha256: c.sha256,
  }))
  return {
    saltFingerprint: saltFingerprint(salt),
    heldOutPerMille: perMille,
    checklistDigest: checklistDigest(),
    casesDigest: casesDigest(cases),
    inSample: [...inSample].sort(),
    heldOut: [...heldOut].sort(),
    ledger,
  }
}

export function sealManifest(body: ManifestBody, salt: string): Manifest {
  const canon = canonicalJson(body)
  return {
    schema: MANIFEST_SCHEMA,
    body,
    bodySha256: sha256(canon),
    bodyHmac: hmac(salt, `c95-heldout-seal:${canon}`),
  }
}

const isStrArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')
const ROLES: readonly CaseRole[] = ['finding', 'decoy']
const PARTITIONS: readonly Partition[] = ['in_sample', 'held_out', 'development']
const FLOORS: readonly SeverityFloor[] = ['in_floor', 'below_floor', 'unrated']
const oneOf = <T extends string>(set: readonly T[], v: unknown): T | null =>
  set.find(x => x === v) ?? null

function parseRow(v: unknown): LedgerRow | null {
  if (!isObj(v) || typeof v.id !== 'string' || typeof v.app !== 'string') return null
  if (typeof v.caseSha256 !== 'string' || !isStrArray(v.pairedCaseIds)) return null
  const role = oneOf(ROLES, v.role)
  const partition = oneOf(PARTITIONS, v.partition)
  const floor = oneOf(FLOORS, v.floor)
  if (role === null || partition === null || floor === null) return null
  const { id, app, pairedCaseIds, caseSha256 } = v
  return { id, app, role, partition, pairedCaseIds, floor, caseSha256 }
}

/** Shape-checks a manifest body (returns the failing field on a mismatch). */
function parseBody(v: Record<string, unknown>): ManifestBody | string {
  const { saltFingerprint: fp, heldOutPerMille, checklistDigest: cd, casesDigest: kd } = v
  if (typeof fp !== 'string' || typeof cd !== 'string' || typeof kd !== 'string')
    return 'body digests must be strings'
  if (typeof heldOutPerMille !== 'number') return 'body.heldOutPerMille must be a number'
  if (!isStrArray(v.inSample) || !isStrArray(v.heldOut))
    return 'body.inSample / heldOut must be id arrays'
  if (!Array.isArray(v.ledger)) return 'body.ledger must be an array'
  const ledger: LedgerRow[] = []
  for (const raw of v.ledger) {
    const row = parseRow(raw)
    if (row === null) return 'body.ledger has a malformed row'
    ledger.push(row)
  }
  return {
    saltFingerprint: fp,
    heldOutPerMille,
    checklistDigest: cd,
    casesDigest: kd,
    inSample: v.inSample,
    heldOut: v.heldOut,
    ledger,
  }
}

/**
 * Re-derives a frozen manifest: seal, salt, selection over the frozen population, and held-out case bytes. Cases
 * outside the frozen population are additions (reported by the caller), never part of the comparison.
 */
export function verifyManifest(
  manifest: unknown,
  current: readonly FrozenCase[],
  salt: string,
): VerifyFinding[] {
  if (!isObj(manifest) || manifest.schema !== MANIFEST_SCHEMA || !isObj(manifest.body))
    return [{ kind: 'schema', detail: `expected schema ${MANIFEST_SCHEMA} with a body object` }]
  const canon = canonicalJson(manifest.body)
  if (manifest.bodySha256 !== sha256(canon))
    return [{ kind: 'seal_broken', detail: 'bodySha256 does not match the body' }]
  if (manifest.body.saltFingerprint !== saltFingerprint(salt)) return [{ kind: 'salt_mismatch' }]
  if (manifest.bodyHmac !== hmac(salt, `c95-heldout-seal:${canon}`))
    return [{ kind: 'seal_broken', detail: 'bodyHmac does not match the body under this salt' }]
  const body = parseBody(manifest.body)
  if (typeof body === 'string') return [{ kind: 'schema', detail: body }]
  const findings: VerifyFinding[] = []
  if (body.checklistDigest !== checklistDigest()) findings.push({ kind: 'checklist_changed' })
  const currentById = new Map(current.map(c => [c.id, c]))
  for (const row of body.ledger) {
    if (row.partition !== 'held_out') continue
    const now = currentById.get(row.id)
    if (!now) findings.push({ kind: 'heldout_case_missing', id: row.id })
    else if (now.sha256 !== row.caseSha256)
      findings.push({ kind: 'heldout_case_changed', id: row.id })
  }
  const frozenPopulation: FrozenCase[] = body.ledger.map(row => ({
    id: row.id,
    app: row.app,
    role: row.role,
    pairedCaseIds: row.pairedCaseIds,
    floor: row.floor,
    sha256: row.caseSha256,
  }))
  let rebuilt: ManifestBody
  try {
    rebuilt = buildBody(frozenPopulation, body.inSample, salt, body.heldOutPerMille)
  } catch (err) {
    return [...findings, { kind: 'selection_mismatch', detail: (err as Error).message }]
  }
  if (canonicalJson(rebuilt) !== canon)
    findings.push({
      kind: 'selection_mismatch',
      detail: 'the salted re-selection over the frozen population differs',
    })
  return findings
}

/** Coverage of the 16-row checklist by rejecting corpus pins (recomputed every run; never part of the seal). */
export function checklistCoverage(
  corpusDir: string,
): { id: string; corpusFile: string; pin: PinState }[] {
  return CHECKLIST.map(({ id, corpusFile }) => ({
    id,
    corpusFile,
    pin: pinState(join(corpusDir, corpusFile)),
  }))
}

function pinState(path: string): PinState {
  if (!existsSync(path)) return { kind: 'absent' }
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    return { kind: 'malformed', detail: (err as Error).message }
  }
  if (!isObj(raw) || !isObj(raw.expected))
    return { kind: 'malformed', detail: 'no expected object' }
  return raw.side === 'fp' && raw.expected.confirmed === false
    ? { kind: 'pinned' }
    : { kind: 'not_rejecting' }
}

function writeAtomic(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, text, { mode: 0o600 })
  renameSync(tmp, path)
}

function readJson(path: string, label: string): unknown {
  if (!existsSync(path)) throw new AuditInputError(`${label} not found: ${path}`)
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new AuditInputError(`${label} ${path}: invalid JSON (${(err as Error).message})`)
  }
}

function usage(msg: string): number {
  process.stderr.write(`c95-case-level-ceiling-audit: ${msg}\n`)
  return 2
}

async function main(argv: string[]): Promise<number> {
  let args: ReturnType<typeof parseCli>
  try {
    args = parseCli(argv)
  } catch (err) {
    return usage((err as Error).message)
  }
  const salt = process.env.KOVO_RB_HELDOUT_SALT ?? ''
  if (!SALT_RE.test(salt)) return usage('KOVO_RB_HELDOUT_SALT must be set to 48 hex chars')
  const perMilleArg = args['held-out-per-mille']
  const perMille = Number(perMilleArg)
  const perMilleValid = Number.isInteger(perMille) && perMille >= 1 && perMille <= 1000
  if (args.verify === undefined && (perMilleArg === undefined || !perMilleValid))
    return usage(
      'freezing needs --held-out-per-mille <1..1000> (the slice rate is frozen into the manifest)',
    )
  const casesDir = resolve(args['cases-dir'] ?? DEFAULT_CASES_DIR)
  const corpusDir = resolve(args['corpus-dir'] ?? DEFAULT_CORPUS_DIR)
  const say = (line: string): void => {
    if (!args.json) process.stdout.write(`${line}\n`)
  }
  try {
    const cases = loadCases(casesDir)
    const coverage = checklistCoverage(corpusDir)
    const pinned = coverage.filter(c => c.pin.kind === 'pinned').length
    const checklistShort = args['require-checklist'] === true && pinned < CHECKLIST.length
    if (args.verify !== undefined) {
      const manifest = readJson(resolve(args.verify), 'manifest')
      const findings = verifyManifest(manifest, cases, salt)
      const frozen =
        isObj(manifest) && isObj(manifest.body) && Array.isArray(manifest.body.ledger)
          ? manifest.body.ledger
          : []
      const frozenIds = new Set(frozen.map(r => (isObj(r) ? r.id : undefined)))
      const additions = cases.filter(c => !frozenIds.has(c.id)).length
      const sealed =
        isObj(manifest) && typeof manifest.bodySha256 === 'string' ? manifest.bodySha256 : ''
      if (args.json)
        process.stdout.write(
          `${JSON.stringify({ mode: 'verify', bodySha256: sealed, findings, additions, checklist: coverage }, null, 2)}\n`,
        )
      for (const f of findings)
        say(`VERIFY ${f.kind}${'id' in f ? ` ${f.id}` : ''}${'detail' in f ? `: ${f.detail}` : ''}`)
      const tally = `${findings.length} mismatch(es) · ${additions} unfrozen addition(s)`
      say(
        `frozen ${sealed.slice(0, 16)} · ${tally} · checklist ${pinned}/${CHECKLIST.length} pinned`,
      )
      return findings.length > 0 || checklistShort ? 1 : 0
    }
    const inSample = new Set<string>()
    for (const file of args.executed ?? [])
      for (const id of executedIds(readJson(resolve(file), 'executed results'), file))
        inSample.add(id)
    const manifest = sealManifest(buildBody(cases, inSample, salt, perMille), salt)
    const heldOutApps = new Map<string, number>()
    for (const row of manifest.body.ledger)
      if (row.partition === 'held_out' && row.role === 'finding')
        heldOutApps.set(row.app, (heldOutApps.get(row.app) ?? 0) + 1)
    const missingApps = (args['require-app'] ?? []).filter(app => !heldOutApps.has(app))
    const counts = { in_sample: 0, held_out: 0, development: 0 }
    for (const row of manifest.body.ledger) counts[row.partition] += 1
    const out = resolve(args.out ?? DEFAULT_OUT)
    if (!args['dry-run'] && missingApps.length === 0)
      writeAtomic(out, `${JSON.stringify(manifest, null, 2)}\n`)
    if (args.json)
      process.stdout.write(
        `${JSON.stringify(
          {
            mode: args['dry-run'] ? 'dry-run' : 'freeze',
            out: args['dry-run'] || missingApps.length > 0 ? null : out,
            bodySha256: manifest.bodySha256,
            counts,
            heldOutFindingsByApp: Object.fromEntries([...heldOutApps].sort()),
            missingApps,
            checklist: coverage,
          },
          null,
          2,
        )}\n`,
      )
    say(
      `population ${cases.length} cases · in_sample ${counts.in_sample} · held_out ${counts.held_out} · development ${counts.development}`,
    )
    say(`held-out findings span ${heldOutApps.size} app(s) · bodySha256 ${manifest.bodySha256}`)
    for (const app of missingApps) say(`REQUIRED APP WITHOUT HELD-OUT FINDING: ${app}`)
    say(`checklist ${pinned}/${CHECKLIST.length} pinned`)
    say(
      args['dry-run']
        ? 'dry run: manifest not written'
        : missingApps.length > 0
          ? 'manifest not written'
          : `wrote ${out}`,
    )
    return missingApps.length > 0 || checklistShort ? 1 : 0
  } catch (err) {
    process.stderr.write(`c95-case-level-ceiling-audit: ${(err as Error).message}\n`)
    return 1
  }
}

function parseCli(argv: string[]) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      'cases-dir': { type: 'string' },
      executed: { type: 'string', multiple: true },
      'held-out-per-mille': { type: 'string' },
      'require-app': { type: 'string', multiple: true },
      'require-checklist': { type: 'boolean' },
      'corpus-dir': { type: 'string' },
      out: { type: 'string' },
      verify: { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
    },
  })
  if (positionals.length > 0) throw new Error(`unexpected argument ${positionals[0]}`)
  const frozenOnly = [values.executed, values.out, values['held-out-per-mille']]
  if (values.verify !== undefined && frozenOnly.some(v => v !== undefined))
    throw new Error(
      '--verify re-derives from the frozen manifest; --executed / --out / --held-out-per-mille do not apply',
    )
  return values
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
