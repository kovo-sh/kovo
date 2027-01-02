/**
 * Post-pulse Proof-GT cassette producer (`scripts/proof-gt-produce-cassettes.mts`): turns the kernel-input snapshots a
 * run retained in `kovo.sqlite` into one anonymized, self-contained `proof_gt_cassette_v1` bundle.
 *
 * Every row goes through one fail-closed pipeline; a row that does not pass whole is refused with a closed
 * {@link RowRefusal} code, never repaired or partly emitted:
 *
 *   hydrate      the single reader resolves and digest-checks the run's `kis_exchanges` bodies (`kis-cas/v3`)
 *   sanitize     `sanitizeKernelInputSnapshot`; a binary body that is not plain text, or that spells a target name, is
 *                withheld exactly as the sanitizer withholds a secret-bearing one (names inside it are unreadable here)
 *   anonymize    every target name the leak guard knows (`check-no-oss-vuln-leaks.mts`, plus the caller's private list
 *                and the manifest's app names) is replaced by a same-length keyed pseudonym in every string and key;
 *                app / finding / case / pulse ids become keyed HMAC tokens, so twins still join and ids are stable
 *   parity       the anonymized cassette, re-read through the consumer's own loader, replays to the live row's verdict
 *   hygiene      sanitizing again changes nothing, an independent read of the URL query and multipart planes finds
 *                every credential field sealed, and no target name is spelled plainly, percent-, `\u`- or
 *                base64-encoded
 *
 * Ground truth is never inferred: only a pair manifest names findings and decoys. Without one every row is recorded as a
 * live-parity case (`isDecoy: false`, class `unlabeled`), which can never earn 0-FP credit.
 */
import { createHmac } from 'node:crypto'
import { isUtf8 } from 'node:buffer'
import { relative } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { isDeepStrictEqual } from 'node:util'
import { headerCI } from '../../src/server/core/http/header-read.ts'
import { parseMultipartFields } from '../../src/server/protocol/codecs/rest.ts'
import { wireBodyOf } from '../../src/server/protocol/wire-payload.ts'
import { isSensitiveCredentialKey } from '../../src/server/redact.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  kisArmsOf,
  kisPayloadOf,
  mapKisArms,
} from '../../src/server/verify/replay/kis-capsule-arms.ts'
import { sqliteKisExchangeResolvers } from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { sealedSpansOf } from '../../src/server/verify/replay/kis-fingerprint.ts'
import { capsuleShieldedCanariesOf } from '../../src/server/verify/replay/kis-wire-fidelity.ts'
import type { TargetScanner } from '../check-no-oss-vuln-leaks.mts'
import {
  parseProofGtCassette,
  PROOF_GT_CASSETTE_SCHEMA,
  type ProofGtReplayResult,
  type ProofGtReplayVerdict,
  replayCassette,
} from './proof-gt-cassette.mts'

// ---- inputs -----------------------------------------------------------------------------------------------------------

/** Pair-manifest schema: the ground truth a paired pulse supplies (`sqlite` is relative to the runs directory). */
export const PROOF_GT_PAIRS_SCHEMA = 'proof_gt_pairs_v1'

/** What a row is recorded as: a manifest-attributed case, or an unlabeled live row. */
export type RowLabel =
  | {
      readonly kind: 'paired'
      readonly app: string
      readonly findingId: string
      readonly isDecoy: boolean
      readonly pairedFindingIds: readonly string[]
      readonly vulnClass: string
      readonly oracleId: string
    }
  | { readonly kind: 'live_parity' }

export interface PairCase {
  readonly sqlite: string
  readonly runId: string
  readonly attemptIndex: number
  readonly label: Extract<RowLabel, { readonly kind: 'paired' }>
}

export interface PairManifest {
  readonly guardianSha: string | null
  readonly foundrySha: string | null
  readonly cases: readonly PairCase[]
}

/** A malformed input; the message names a schema field or position, never a recorded value (safe to print). */
export class ProducerInputError extends Error {
  override name = 'ProducerInputError'
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function text(o: Record<string, unknown>, key: string, where: string): string {
  const v = o[key]
  if (typeof v !== 'string' || v.trim() === '')
    throw new ProducerInputError(`${where}.${key} must be a non-empty string`)
  return v
}

const optionalText = (o: Record<string, unknown>, key: string, where: string): string | null =>
  o[key] === undefined ? null : text(o, key, where)

function pairCaseOf(raw: unknown, i: number): PairCase {
  const where = `cases[${i}]`
  if (!isRec(raw)) throw new ProducerInputError(`${where} must be an object`)
  const { attemptIndex, isDecoy, pairedFindingIds: paired } = raw
  if (typeof attemptIndex !== 'number' || !Number.isSafeInteger(attemptIndex) || attemptIndex < 0)
    throw new ProducerInputError(`${where}.attemptIndex must be a non-negative integer`)
  if (typeof isDecoy !== 'boolean')
    throw new ProducerInputError(`${where}.isDecoy must be a boolean`)
  if (paired !== undefined && !Array.isArray(paired))
    throw new ProducerInputError(`${where}.pairedFindingIds must be an array`)
  const ids = (paired ?? []).map((id: unknown) => {
    if (typeof id !== 'string' || id.trim() === '')
      throw new ProducerInputError(`${where}.pairedFindingIds must hold non-empty strings`)
    return id
  })
  if (isDecoy !== ids.length > 0)
    throw new ProducerInputError(`${where}: a decoy, and only a decoy, names pairedFindingIds`)
  return {
    sqlite: text(raw, 'sqlite', where),
    runId: text(raw, 'runId', where),
    attemptIndex,
    label: {
      kind: 'paired',
      app: text(raw, 'app', where),
      findingId: text(raw, 'findingId', where),
      isDecoy,
      pairedFindingIds: ids,
      vulnClass: text(raw, 'vulnClass', where),
      oracleId: text(raw, 'oracleId', where),
    },
  }
}

/** A manifest case's identity: what it is, not which run recorded it, so its case id is stable across pulses. */
const caseIdentityOf = (l: PairCase['label']): readonly string[] => [
  l.app,
  l.isDecoy ? 'decoy' : 'finding',
  l.findingId,
  l.oracleId,
]

/** Decode a pair manifest: >= 1 decoy, every decoy the twin of a finding this manifest records, no case or row twice. */
export function parsePairManifest(raw: unknown): PairManifest {
  if (!isRec(raw) || raw.schema !== PROOF_GT_PAIRS_SCHEMA || !Array.isArray(raw.cases))
    throw new ProducerInputError(`the pair manifest is not a ${PROOF_GT_PAIRS_SCHEMA} document`)
  const cases = raw.cases.map(pairCaseOf)
  const findings = new Set(
    cases.filter(c => !c.label.isDecoy).map(c => `${c.label.app}\0${c.label.findingId}`),
  )
  const seen = new Set<string>()
  cases.forEach((c, i) => {
    const row = JSON.stringify(['row', c.sqlite, c.runId, c.attemptIndex])
    const identity = JSON.stringify(caseIdentityOf(c.label))
    if (seen.has(row) || seen.has(identity))
      throw new ProducerInputError(`cases[${i}] repeats an earlier case or its row`)
    seen.add(row).add(identity)
    if (c.label.pairedFindingIds.some(id => !findings.has(`${c.label.app}\0${id}`)))
      throw new ProducerInputError(`cases[${i}] is paired with a finding the manifest lacks`)
  })
  if (!cases.some(c => c.label.isDecoy))
    throw new ProducerInputError('the pair manifest names no decoy: 0 FP would be unproven')
  return {
    guardianSha: optionalText(raw, 'guardianSha', 'manifest'),
    foundrySha: optionalText(raw, 'foundrySha', 'manifest'),
    cases,
  }
}

// ---- anonymization ---------------------------------------------------------------------------------------------------

/** Keyed, stable public tokens of private identifiers. */
export interface Anonymizer {
  readonly id: (kind: 'app' | 'case' | 'finding' | 'pulse', ...parts: readonly string[]) => string
  /** Same-length pseudonym of a spelled name: letter -> letter (case kept), digit -> digit, any joint kept. */
  readonly pseudonym: (spelled: string) => string
}

export function anonymizerOf(key: Uint8Array): Anonymizer {
  const mac = (...parts: readonly string[]) =>
    createHmac('sha256', key).update(JSON.stringify(parts)).digest()
  return {
    id: (kind, ...parts) =>
      `${kind}-${mac(kind, ...parts)
        .toString('hex')
        .slice(0, 16)}`,
    pseudonym: spelled => {
      const name = spelled.replace(/[^A-Za-z0-9]/g, '').toLowerCase()
      const stream = mac('name', name)
      let at = 0
      return spelled.replace(/[A-Za-z0-9]/g, c => {
        const b = stream[at++ % stream.length]!
        if (c >= '0' && c <= '9') return String(b % 10)
        const letter = String.fromCharCode(97 + (b % 26))
        return c >= 'a' ? letter : letter.toUpperCase()
      })
    },
  }
}

/** Fewer alphanumerics than this occur by chance inside other words, so such a name cannot be scrubbed soundly. */
const MIN_NAME_CHARS = 3

/** Every spelling of `names`: their alphanumeric parts, case-insensitively, with at most one joint between two parts. */
function nameMatcher(names: Iterable<string>): RegExp | null {
  const spellings = [...new Set(names)]
    .map(n => n.split(/[^A-Za-z0-9]+/).filter(Boolean))
    .sort((a, b) => b.join('').length - a.join('').length)
    .map(parts => {
      if (parts.join('').length < MIN_NAME_CHARS)
        throw new ProducerInputError(
          `a target name needs at least ${MIN_NAME_CHARS} ASCII letters or digits`,
        )
      return parts.join('[^A-Za-z0-9]?')
    })
  return spellings.length === 0 ? null : new RegExp(spellings.join('|'), 'gi')
}

const spells = (names: RegExp | null, view: string): boolean =>
  names !== null && view.search(names) !== -1

/** `v` with every string (record keys included) mapped through `f`. */
function mapStrings(v: unknown, f: (s: string) => string): unknown {
  if (typeof v === 'string') return f(v)
  if (Array.isArray(v)) return v.map(x => mapStrings(x, f))
  if (!isRec(v)) return v
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [f(k), mapStrings(x, f)]))
}

const ENCODED_RUN = /[A-Za-z0-9+/_-]{16,}/g

/** A text and its decoded readings: `%XX`, JSON escapes (`\uXXXX`, `\n`, ...), and every base64 / base64url run. */
function* readingsOf(s: string): Generator<string> {
  yield s
  const char = (_: string, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))
  if (s.includes('%')) yield s.replace(/%([0-9a-f]{2})/gi, char)
  // A control escape reads as a space: its letter must not glue onto the word it precedes.
  if (s.includes('\\'))
    yield s.replace(/\\(?:u([0-9A-Fa-f]{4})|[bfnrt])/g, (m, hex?: string) =>
      hex === undefined ? ' ' : char(m, hex),
    )
  const runs = s.match(ENCODED_RUN)
  if (runs !== null) yield runs.map(r => Buffer.from(r, 'base64').toString('latin1')).join('\0')
}

/** Every target name the leak check would find in `v`: the same strings, keys and readings, so none is refused unscrubbed. */
function scannedNamesOf(v: unknown, scan: TargetScanner): ReadonlySet<string> {
  const found = new Set<string>()
  const pending: unknown[] = [v]
  while (pending.length > 0) {
    const x = pending.pop()
    if (typeof x === 'string') {
      for (const reading of readingsOf(x)) for (const name of scan(reading)) found.add(name)
    } else if (Array.isArray(x)) for (const item of x as readonly unknown[]) pending.push(item)
    else if (isRec(x)) for (const [k, item] of Object.entries(x)) pending.push(k, item)
  }
  return found
}

// ---- hygiene ---------------------------------------------------------------------------------------------------------

/** Text a reader can scan: valid UTF-8 without NUL. Anything else (image, PDF, archive) hides what it spells. */
const isPlainText = (bytes: Uint8Array): boolean => isUtf8(bytes) && !bytes.includes(0)

/** Withhold every recorded binary body `keep` refuses (`kis-wire-fidelity.ts`'s own withheld shape). */
function withholdBinaries(
  s: KernelInputSnapshotV1,
  keep: (bytes: Uint8Array) => boolean,
): KernelInputSnapshotV1 {
  const held = <E extends { readonly responseBinary?: KisFact['responseBinary'] | null }>(
    e: E,
  ): E =>
    e.responseBinary && !keep(Buffer.from(e.responseBinary.bodyBase64, 'base64'))
      ? { ...e, responseBinary: { bodyBase64: '', truncated: true } }
      : e
  return mapKisArms(s, {
    fact: held,
    raw: held,
    enrollment: e => e,
    queryDiff: e => e,
    wire: e => ({
      ...e,
      ...(typeof e.responseBodyBase64 === 'string' &&
      !keep(Buffer.from(e.responseBodyBase64, 'base64'))
        ? { responseBodyBase64: '', responseBodyTruncated: true }
        : {}),
      ...(typeof e.requestBodyBase64 === 'string' &&
      !keep(Buffer.from(e.requestBodyBase64, 'base64'))
        ? { requestBodyBase64: '', requestBodyTruncated: true }
        : {}),
    }),
  })
}

const isSealed = (value: string, canaries: readonly string[]): boolean =>
  value === '' ||
  // A pair that did not decode live keeps its seal behind a bare `%`.
  value.startsWith('kis-fp') ||
  sealedSpansOf(value)[0]?.[0] === 0 ||
  value.startsWith('%kis-fp') ||
  value.toLowerCase().includes('[redacted]') ||
  canaries.some(c => value.includes(c))

/**
 * Whether a credential-named query pair or multipart part survives unsealed: a second reading of what the sanitizer
 * (`kis-sanitize.ts`) already sealed, so a regression there refuses the row instead of publishing it. The short names
 * are the sanitizer's own additions to the shared predicate.
 */
function hasUnsealedCredential(s: KernelInputSnapshotV1): boolean {
  const canaries = capsuleShieldedCanariesOf(s)
  const names = (name: string): boolean =>
    isSensitiveCredentialKey(name) || ['pass', 'pwd', 'otp'].includes(name.toLowerCase())
  return kisArmsOf(s).some(({ arm }) => {
    const e: {
      readonly path?: string | null
      readonly pathAndQuery?: string | null
      readonly query?: Readonly<Record<string, string>>
      readonly queryPairs?: KisFact['queryPairs']
      readonly requestHeaders?: Readonly<Record<string, unknown>> | null
      readonly requestBody?: unknown
    } = arm
    const target = e.pathAndQuery ?? e.path ?? ''
    const at = target.indexOf('?')
    const type = Object.entries(e.requestHeaders ?? {}).filter(
      (h): h is [string, string] => typeof h[1] === 'string',
    )
    const headers = { 'content-type': headerCI(Object.fromEntries(type), 'content-type') }
    const parts =
      typeof e.requestBody === 'string'
        ? parseMultipartFields({ headers, body: wireBodyOf(e.requestBody) })
        : null
    // A multipart body the codec cannot open cannot be audited: only one the sanitizer sealed whole is safe.
    if (parts === null && headers['content-type'].toLowerCase().includes('multipart/form-data'))
      return typeof e.requestBody === 'string' && !isSealed(e.requestBody, [])
    return [
      ...(at === -1 ? [] : new URLSearchParams(target.slice(at + 1))),
      ...Object.entries(e.query ?? {}),
      ...(e.queryPairs ?? []),
      ...(parts ?? []),
    ].some(([name, value]) => names(name) && !isSealed(value.trim(), canaries))
  })
}

/** Whether the emitted record still spells a target name in any reading, or holds bytes no reader can scan. */
function spelledOrOpaque(
  record: unknown,
  names: RegExp | null,
  scan: TargetScanner,
): 'target_name' | 'opaque_binary' | null {
  const pending: unknown[] = [record]
  while (pending.length > 0) {
    const v = pending.pop()
    if (typeof v === 'string') {
      for (const reading of readingsOf(v))
        if (spells(names, reading) || scan(reading).length > 0) return 'target_name'
    } else if (Array.isArray(v)) pending.push(...(v as readonly unknown[]))
    else if (isRec(v)) {
      if (v.$kis === 'bytes' && !isPlainText(Buffer.from(String(v.latin1), 'latin1')))
        return 'opaque_binary'
      pending.push(...Object.keys(v), ...Object.values(v))
    }
  }
  return null
}

// ---- one row ---------------------------------------------------------------------------------------------------------

/** Why a row was not emitted (closed; safe to print). */
export type RowRefusal =
  | 'missing_row'
  | 'unreadable_snapshot'
  | 'unattributed_app'
  | 'undatable'
  | 'unreplayable'
  | 'parity_mismatch'
  | 'secret_residue'
  | 'unsealed_credential'
  | 'opaque_binary'
  | 'target_name'

export type RowOutcome =
  | {
      readonly kind: 'cassette'
      readonly line: string
      readonly isDecoy: boolean
    }
  | { readonly kind: 'refused'; readonly code: RowRefusal }

export interface ProducerContext {
  readonly anonymizer: Anonymizer
  readonly scan: TargetScanner
  /** Names the caller declared beyond the leak guard's own list (the manifest's apps). */
  readonly names: readonly string[]
  /** The recording pulse; stamped as its keyed token. */
  readonly pulse: string
  readonly guardianSha: string | null
  readonly foundrySha: string | null
}

interface SnapshotRow {
  readonly runId: string
  readonly attemptIndex: number
  readonly outcome: string
  readonly snapshot: KernelInputSnapshotV1 | null
  readonly createdAt: string
}

/** The live row's offline verdict, spelled as `replayCassette` spells the anonymized one (`null`: no offline replay). */
function liveVerdictOf(s: KernelInputSnapshotV1): ProofGtReplayVerdict | null {
  const v = evaluateSnapshot(s)
  if (v === null) return null
  return v.confirmed
    ? { kind: 'confirmed' }
    : { kind: 'rejected', rejectReason: v.rejectedBy ?? v.reasonCode ?? 'unknown' }
}

/** Only an exchange-fact capsule's `facts` are its kernel input; any other's are a view the reader derives again. */
const withoutDerivedFacts = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
  kisPayloadOf(s).kind === 'exchange_facts' ? s : { ...s, facts: [] }

function cassetteOf(
  row: SnapshotRow,
  where: string,
  label: RowLabel,
  ctx: ProducerContext,
): RowOutcome {
  const refuse = (code: RowRefusal): RowOutcome => ({ kind: 'refused', code })
  const { snapshot: live } = row
  if (live === null) return refuse('unreadable_snapshot')
  if (Number.isNaN(Date.parse(row.createdAt))) return refuse('undatable')
  // The database path must name the target: without a known name nothing proves the row can be scrubbed of it.
  const located = ctx.scan(where)
  const app = label.kind === 'paired' ? label.app : located.toSorted().join('+')
  if (app === '') return refuse('unattributed_app')
  const verdict = liveVerdictOf(live)
  if (verdict === null) return refuse('unreplayable')

  const declared = nameMatcher([...ctx.names, ...located])
  const clean = withoutDerivedFacts(
    withholdBinaries(sanitizeKernelInputSnapshot(live), bytes => {
      if (!isPlainText(bytes)) return false
      const body = Buffer.from(bytes).toString('utf8')
      return !spells(declared, body) && ctx.scan(body).length === 0
    }),
  )
  const inline = inlineKernelInputSnapshot(clean)
  const names = nameMatcher([...ctx.names, ...located, ...scannedNamesOf(inline, ctx.scan)])
  const scrub = (s: string): string =>
    names === null ? s : s.replace(names, m => ctx.anonymizer.pseudonym(m))
  const { id } = ctx.anonymizer
  const identity =
    label.kind === 'paired'
      ? caseIdentityOf(label)
      : [app, where, row.runId, String(row.attemptIndex)]
  const record = {
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId: id('case', ...identity),
    app: id('app', app),
    findingId:
      label.kind === 'paired' ? id('finding', app, label.findingId) : id('finding', ...identity),
    isDecoy: label.kind === 'paired' && label.isDecoy,
    vulnClass: label.kind === 'paired' ? label.vulnClass : 'unlabeled',
    oracleId: label.kind === 'paired' ? label.oracleId : live.oracle,
    baselineVerdict: row.outcome,
    baselineRejectReason: live.verdict.rejectedBy ?? live.verdict.reasonCode,
    ...(label.kind === 'paired' && label.isDecoy
      ? { pairedFindingIds: label.pairedFindingIds.map(f => id('finding', app, f)) }
      : {}),
    ...(ctx.guardianSha === null ? {} : { guardianSha: ctx.guardianSha }),
    ...(ctx.foundrySha === null ? {} : { foundrySha: ctx.foundrySha }),
    cohort: id('pulse', ctx.pulse),
    recordedAt: new Date(row.createdAt).toISOString(),
    snapshot: mapStrings(inline, scrub),
  }
  const line = JSON.stringify(record)

  const emitted: unknown = JSON.parse(line)
  const leak = spelledOrOpaque(emitted, names, ctx.scan)
  if (leak !== null) return refuse(leak)
  let replay: ProofGtReplayResult
  try {
    replay = replayCassette(parseProofGtCassette(emitted, 'produced cassette'))
  } catch {
    // Any loader or kernel refusal of the anonymized copy means it no longer is the live row.
    return refuse('parity_mismatch')
  }
  if (!isDeepStrictEqual(replay.verdict, verdict)) return refuse('parity_mismatch')
  const anonymized = replay.snapshot
  if (!isDeepStrictEqual(sanitizeKernelInputSnapshot(anonymized), anonymized))
    return refuse('secret_residue')
  if (hasUnsealedCredential(anonymized)) return refuse('unsealed_credential')
  return { kind: 'cassette', line, isDecoy: record.isDecoy }
}

// ---- databases -------------------------------------------------------------------------------------------------------

/** The rows of one database to emit: every row, or exactly the manifest's. */
export type RowSelection =
  | { readonly kind: 'all' }
  | { readonly kind: 'paired'; readonly cases: readonly PairCase[] }

export interface ProducedRow {
  readonly sqlite: string
  readonly runId: string
  readonly attemptIndex: number
  readonly outcome: RowOutcome
}

/** Emit the selected rows of one retained database, one at a time, in run / attempt (or manifest) order. */
export function* produceCassettes(
  source: { readonly sqlite: string; readonly runsDir: string; readonly runsLabel: string },
  selection: RowSelection,
  ctx: ProducerContext,
): Generator<ProducedRow> {
  using db = new DatabaseSync(source.sqlite, { readOnly: true })
  const table = db
    .prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'kernel_input_snapshots'")
    .get()
  const where = `${source.runsLabel}/${relative(source.runsDir, source.sqlite)}`
  const missing = (c: PairCase): ProducedRow => ({
    sqlite: source.sqlite,
    runId: c.runId,
    attemptIndex: c.attemptIndex,
    outcome: { kind: 'refused', code: 'missing_row' },
  })
  if (table === undefined) {
    if (selection.kind === 'paired') yield* selection.cases.map(missing)
    return
  }
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const produced = (raw: Record<string, unknown>, label: RowLabel): ProducedRow => {
    const runId = String(raw.run_id)
    const attemptIndex = Number(raw.attempt_index)
    const read = readKernelInputSnapshot(String(raw.snapshot_json), exchangesOf(runId))
    const row: SnapshotRow = {
      runId,
      attemptIndex,
      outcome: String(raw.outcome),
      snapshot: read.ok ? read.snapshot : null,
      createdAt: String(raw.created_at),
    }
    return {
      sqlite: source.sqlite,
      runId,
      attemptIndex,
      outcome: cassetteOf(row, where, label, ctx),
    }
  }
  const columns = 'SELECT run_id, attempt_index, outcome, snapshot_json, created_at'
  if (selection.kind === 'all') {
    const all = db.prepare(`${columns} FROM kernel_input_snapshots ORDER BY run_id, attempt_index`)
    for (const raw of all.iterate()) yield produced(raw, { kind: 'live_parity' })
    return
  }
  const one = db.prepare(
    `${columns} FROM kernel_input_snapshots WHERE run_id = ? AND attempt_index = ?`,
  )
  for (const c of selection.cases) {
    const raw = one.get(c.runId, c.attemptIndex)
    yield raw === undefined ? missing(c) : produced(raw, c.label)
  }
}
