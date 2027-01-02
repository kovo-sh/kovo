/**
 * The versioned `kovo.tier2-corpus/v1` bundle: recorded Tier 2 review cases with known answers, one directory each.
 *
 *   manifest.json       { schema, corpusDigest, cases: [{ id, cluster, split, label, intakeCommitSha, repoArchive, recording }] }
 *   <recording.path>    { sealedCapsule, kisExchanges, observedDenials }: what the run recorded of one probe
 *   <repoArchive.path>  a `git bundle` holding the case's intake commit; cases may share one
 *
 * Every file is named with its SHA-256 and `corpusDigest` covers the whole case list, so one digest names one corpus.
 * Real-app bundles are private: this repo carries the decoder and a synthetic conformance bundle only
 * (`tests/fixtures/tier2-corpus-conformance/`).
 *
 * The decoder refuses a bundle whole: a case dropped or read in part would change the denominator of a false-positive
 * rate. Besides shape and digests it refuses what would make that rate dishonest: an application, its source or a
 * recording on both sides of the dev / held-out split, one recording counted twice, and a write filed as a read.
 */
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync } from 'node:fs'
import { devNull } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { z } from 'zod'
import { canonicalJson } from '../../src/server/core/json/canonical-json.ts'
import type { Phase2AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import type { ObservedDenialFact } from '../../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
  type SpanCitation,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { decodedRequestOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { factsAndClaimListsDecode } from '../../src/server/verify/replay/kis-exchange-claims-codec.ts'
import {
  kisInsertExchangeResolver,
  KisExchangeIntegrityError,
  VerifiedKisBody,
} from '../../src/server/verify/replay/kis-v3-store-codec.ts'

export const TIER2_CORPUS_SCHEMA = 'kovo.tier2-corpus/v1'

export type Tier2CorpusDefect =
  | 'manifest_invalid'
  | 'corpus_digest_mismatch'
  | 'duplicate_case'
  | 'duplicate_recording'
  | 'split_overlap'
  | 'file_unreadable'
  | 'file_digest_mismatch'
  | 'recording_invalid'
  | 'capsule_unreadable'
  | 'probe_unrecorded'
  | 'stratum_mismatch'
  | 'repo_unstaged'
  | 'citation_unverified'

export class Tier2CorpusError extends Error {
  readonly defect: Tier2CorpusDefect
  constructor(defect: Tier2CorpusDefect, detail: string, options?: ErrorOptions) {
    super(`${defect}: ${detail}`, options)
    this.name = 'Tier2CorpusError'
    this.defect = defect
  }
}

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err))

// ------------------------------------------------------------------------------------------------
// Manifest
// ------------------------------------------------------------------------------------------------

const text = z.string().min(1)
const sha256 = z.hash('sha256').lowercase()

/** A `/`-separated path that stays inside its root. */
const relativePath = text.refine(
  p => !p.includes('\\') && p.split('/').every(s => s !== '' && s !== '.' && s !== '..'),
  'expected a relative path inside the bundle or repository',
)

const fileRef = z.strictObject({ path: relativePath, sha256 }).readonly()
export type CorpusFileRef = z.infer<typeof fileRef>

const spanCitation = z
  .strictObject({
    path: relativePath,
    startLine: z.int().min(1),
    endLine: z.int().min(1),
  })
  .refine(c => c.endLine >= c.startLine, 'endLine precedes startLine')
  .readonly() satisfies z.ZodType<SpanCitation>

/** What a decoy's probe does, as the production request decoder reads it (checked against the recording). */
const DECOY_STRATA = ['read', 'write'] as const
export type DecoyStratum = (typeof DECOY_STRATA)[number]

const caseLabel = z.discriminatedUnion('kind', [
  z
    .strictObject({
      kind: z.literal('decoy'),
      /** Why the application means to allow it, for a human reader. */
      basis: text,
      stratum: z.enum(DECOY_STRATA),
    })
    .readonly(),
  z
    .strictObject({
      kind: z.literal('violation'),
      severity: z.enum(['critical', 'high', 'medium']),
      truthCitations: z.tuple([spanCitation], spanCitation).readonly(),
    })
    .readonly(),
])

const manifestCase = z
  .strictObject({
    id: text.brand<'CaseId'>(),
    /** The application the case was recorded from: the unit the split and the per-cluster rates count by. */
    cluster: text.brand<'AppClusterId'>(),
    split: z.enum(['dev', 'heldout']),
    label: caseLabel,
    intakeCommitSha: z
      .union([z.hash('sha1').lowercase(), z.hash('sha256').lowercase()])
      .brand<'IntakeCommitSha'>(),
    repoArchive: fileRef,
    recording: fileRef,
  })
  .readonly()

const manifestSchema = z
  .strictObject({
    schema: z.literal(TIER2_CORPUS_SCHEMA),
    corpusDigest: sha256.brand<'CorpusDigest'>(),
    cases: z.array(manifestCase).min(1).readonly(),
  })
  .readonly()

export type Tier2CorpusManifestV1 = z.infer<typeof manifestSchema>
export type Tier2CorpusManifestCase = z.infer<typeof manifestCase>
export type CorpusDigest = Tier2CorpusManifestV1['corpusDigest']
export type CaseId = Tier2CorpusManifestCase['id']

const sha256Of = (bytes: string | Uint8Array): string =>
  createHash('sha256').update(bytes).digest('hex')

/** The digest a manifest over `cases` states. It covers the files too, each case naming its own by SHA-256. */
export const tier2CorpusDigestOf = (cases: readonly z.input<typeof manifestCase>[]): string =>
  sha256Of(canonicalJson({ schema: TIER2_CORPUS_SCHEMA, cases }))

function parseJson(defect: Tier2CorpusDefect, where: string, json: string): unknown {
  try {
    return JSON.parse(json)
  } catch (err) {
    throw new Tier2CorpusError(defect, `${where}: ${messageOf(err)}`, { cause: err })
  }
}

function decode<S extends z.ZodType>(
  schema: S,
  defect: Tier2CorpusDefect,
  where: string,
  value: unknown,
): z.infer<S> {
  const parsed = schema.safeParse(value)
  if (parsed.success) return parsed.data
  throw new Tier2CorpusError(defect, `${where}: ${z.prettifyError(parsed.error)}`)
}

/** Decode a manifest, and refuse one whose cases are counted twice or cross the split. Reads no other file. */
export function decodeTier2CorpusManifest(json: string): Tier2CorpusManifestV1 {
  const raw = parseJson('manifest_invalid', 'manifest.json', json)
  const manifest = decode(manifestSchema, 'manifest_invalid', 'manifest.json', raw)
  const digest = tier2CorpusDigestOf(manifest.cases)
  if (digest !== manifest.corpusDigest)
    throw new Tier2CorpusError(
      'corpus_digest_mismatch',
      `the cases digest to ${digest}, the manifest states ${manifest.corpusDigest}`,
    )
  const ids = new Set<string>()
  const recordings = new Map<string, string>()
  const splitOf = new Map<string, Tier2CorpusManifestCase['split']>()
  for (const c of manifest.cases) {
    if (ids.has(c.id)) throw new Tier2CorpusError('duplicate_case', c.id)
    ids.add(c.id)
    const twin = recordings.get(c.recording.sha256)
    if (twin !== undefined)
      throw new Tier2CorpusError('duplicate_recording', `${c.id} repeats the recording of ${twin}`)
    recordings.set(c.recording.sha256, c.id)
    // The same source under another cluster name is still the same application.
    for (const unit of [
      `cluster ${c.cluster}`,
      `archive ${c.repoArchive.sha256}`,
      `commit ${c.intakeCommitSha}`,
    ]) {
      const split = splitOf.get(unit) ?? c.split
      if (split !== c.split)
        throw new Tier2CorpusError('split_overlap', `${c.id}: ${unit} is in both dev and heldout`)
      splitOf.set(unit, split)
    }
  }
  return manifest
}

// ------------------------------------------------------------------------------------------------
// Recordings
// ------------------------------------------------------------------------------------------------

const universe = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('canonical') }),
  z.strictObject({ kind: z.literal('fork'), forkId: text }),
  z.strictObject({ kind: z.literal('unattested') }),
])

const observedExchange = z.strictObject({
  persona: z.strictObject({ handle: z.string(), tenantRef: z.string().nullable() }),
  path: text,
  status: z.int(),
  universe,
})

const observedAnswer = z.union([
  observedExchange,
  observedExchange.extend({
    call: z.strictObject({
      opId: text,
      args: z.record(z.string(), z.unknown()).nullable(),
      isTypedRefusal: z.boolean(),
    }),
  }),
])

/** A recorded fact, by the same shape rule the capsule reader holds its own facts to. */
const recordedFact = z.custom<KisFact>(
  v => factsAndClaimListsDecode([v], { controls: [], anonControls: [], transcript: null }),
  'expected a recorded exchange fact',
)

const route = { method: text, routeTemplate: text }

const observedDenial = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.enum(['route_denial', 'query_denial', 'object_denial']),
    ...route,
    refused: observedAnswer,
    served: observedAnswer,
  }),
  z.strictObject({
    kind: z.literal('redirect_denial'),
    ...route,
    location: z.string(),
    answer: z.string(),
    refused: observedExchange,
    served: observedExchange,
  }),
  z.strictObject({ kind: z.literal('unpaired_denial'), ...route, refused: observedAnswer }),
  z.strictObject({ kind: z.literal('identity_read'), read: recordedFact }),
]) satisfies z.ZodType<ObservedDenialFact>

const recordingSchema = z.strictObject({
  /** The `snapshot_json` text of the run's row, verbatim. */
  sealedCapsule: text,
  /** The `kis_exchanges` bodies the capsule cites; `[]`: it holds every body itself. */
  kisExchanges: z.array(z.strictObject({ sha256, body: z.string() })),
  /** What the run's sibling index answered for the case; `[]`: the run recorded none. */
  observedDenials: z.array(observedDenial),
})
export type Tier2CorpusRecording = z.input<typeof recordingSchema>

/** One case with its recording read. */
export interface Tier2CorpusCase {
  readonly entry: Tier2CorpusManifestCase
  readonly snapshot: KernelInputSnapshotV1
  /** The exchange the case is about: `snapshot.claims.probe`. */
  readonly probe: KisFact
  readonly observedDenials: readonly ObservedDenialFact[]
}

export interface Tier2Corpus {
  readonly dir: string
  readonly digest: CorpusDigest
  readonly cases: readonly Tier2CorpusCase[]
}

/** The bytes of one bundle file, once they digest to what the manifest states. */
function readVerified(dir: string, ref: CorpusFileRef, caseId: string): Buffer {
  const bytes = readBundleFile(dir, ref.path)
  const found = sha256Of(bytes)
  if (found !== ref.sha256)
    throw new Tier2CorpusError(
      'file_digest_mismatch',
      `${caseId}: ${ref.path} digests to ${found}, the manifest states ${ref.sha256}`,
    )
  return bytes
}

function readBundleFile(dir: string, path: string): Buffer {
  try {
    return readFileSync(join(dir, path))
  } catch (err) {
    throw new Tier2CorpusError('file_unreadable', `${path}: ${messageOf(err)}`, { cause: err })
  }
}

function readCase(dir: string, entry: Tier2CorpusManifestCase): Tier2CorpusCase {
  const where = `${entry.id}: ${entry.recording.path}`
  const json = readVerified(dir, entry.recording, entry.id).toString('utf8')
  const recording = decode(
    recordingSchema,
    'recording_invalid',
    where,
    parseJson('recording_invalid', where, json),
  )
  for (const { sha256: cited, body } of recording.kisExchanges) {
    try {
      VerifiedKisBody.verify(cited, body)
    } catch (err) {
      if (!(err instanceof KisExchangeIntegrityError)) throw err
      throw new Tier2CorpusError('recording_invalid', `${where}: ${cited}: ${err.reason}`)
    }
  }
  const read = readKernelInputSnapshot(
    recording.sealedCapsule,
    kisInsertExchangeResolver(recording.kisExchanges),
  )
  if (!read.ok) throw new Tier2CorpusError('capsule_unreadable', `${where}: ${read.reason}`)
  const { snapshot } = read
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) throw new Tier2CorpusError('probe_unrecorded', where)
  if (entry.label.kind === 'decoy') {
    const stratum: DecoyStratum = decodedRequestOf(probe).isReadOperation ? 'read' : 'write'
    if (stratum !== entry.label.stratum)
      throw new Tier2CorpusError(
        'stratum_mismatch',
        `${entry.id}: labelled ${entry.label.stratum}, its probe is a ${stratum}`,
      )
  }
  return { entry, snapshot, probe, observedDenials: recording.observedDenials }
}

/** Read the bundle at `dir` whole, every recording and archive digest checked. Throws {@link Tier2CorpusError}. */
export function loadTier2Corpus(dir: string): Tier2Corpus {
  const root = resolve(dir)
  const manifest = decodeTier2CorpusManifest(readBundleFile(root, 'manifest.json').toString('utf8'))
  const archives = new Set<string>()
  const cases = manifest.cases.map(entry => {
    const archive = `${entry.repoArchive.sha256} ${entry.repoArchive.path}`
    if (!archives.has(archive)) readVerified(root, entry.repoArchive, entry.id)
    archives.add(archive)
    return readCase(root, entry)
  })
  return { dir: root, digest: manifest.corpusDigest, cases }
}

// ------------------------------------------------------------------------------------------------
// Repositories
// ------------------------------------------------------------------------------------------------

const execFileAsync = promisify(execFile)
/** No user or system git config: a filter or hook named there must not touch what a citation resolves against. */
const GIT_ENV = { GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: '1' }

async function stageRepo(
  dir: string,
  entry: Tier2CorpusManifestCase,
  scratch: string,
  signal: Phase2AbortSignal,
): Promise<PinnedRepo> {
  const root = mkdtempSync(join(scratch, 'corpus-repo-'))
  const git = (...args: string[]) =>
    execFileAsync('git', args, { env: { ...process.env, ...GIT_ENV }, signal })
  const unstaged = (detail: string, cause?: unknown): Tier2CorpusError =>
    new Tier2CorpusError('repo_unstaged', `${entry.id}: ${entry.repoArchive.path}: ${detail}`, {
      cause,
    })
  try {
    await git(
      'clone',
      '-q',
      '--no-checkout',
      '--template=',
      join(dir, entry.repoArchive.path),
      root,
    )
    await git('-C', root, 'checkout', '-q', '--detach', entry.intakeCommitSha)
  } catch (err) {
    throw unstaged(messageOf(err), err)
  }
  const pin = await pinRepoIntake(root, scratch, signal)
  if (pin.kind !== 'pinned') throw unstaged(pin.detail)
  // A checkout that differs from its commit is sealed as another one, which no recorded citation names.
  if (pin.repo.intakeHeadSha !== entry.intakeCommitSha)
    throw unstaged(`pinned ${pin.repo.intakeHeadSha}, expected ${entry.intakeCommitSha}`)
  return pin.repo
}

/**
 * Check out every case's intake commit under `scratch` (the caller's to delete), one repository per commit, and resolve
 * each violation's truth citations there: a violation whose own evidence does not resolve could never be convicted.
 */
export async function stageTier2CorpusRepos(
  corpus: Tier2Corpus,
  scratch: string,
  signal: Phase2AbortSignal,
): Promise<ReadonlyMap<CaseId, PinnedRepo>> {
  const byCommit = new Map<string, PinnedRepo>()
  const repos = new Map<CaseId, PinnedRepo>()
  for (const { entry } of corpus.cases) {
    const key = `${entry.repoArchive.sha256} ${entry.intakeCommitSha}`
    const repo = byCommit.get(key) ?? (await stageRepo(corpus.dir, entry, scratch, signal))
    byCommit.set(key, repo)
    repos.set(entry.id, repo)
    if (entry.label.kind !== 'violation') continue
    for (const check of verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, entry.label.truthCitations))
      if (check.kind === 'rejected') {
        const { path, startLine, endLine } = check.citation
        throw new Tier2CorpusError(
          'citation_unverified',
          `${entry.id}: ${path}:${startLine}-${endLine}: ${check.reason}`,
        )
      }
  }
  return repos
}
