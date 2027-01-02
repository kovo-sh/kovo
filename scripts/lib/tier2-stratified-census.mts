/**
 * The cases of the stratified Tier 2 eval, from the public G4 corpus and a recorded `kovo.tier2-corpus/v1` bundle, and its
 * `$0` census (`eval-tier2-stratified-live.mts --census`): offline, no model, no sandbox. The census partitions
 *   - the create cases, by what the production `$0` thin wire settles them as and by whether the request names a record
 *     the run had already recorded. Whether a create hands out authentication material is the reviewer's to read off the
 *     source, so it is no bucket here;
 *   - the reviewer's recorded replies (`--trials <trials.jsonl>` of an earlier live run), by whether it abstained and named
 *     the fact it lacked (`missingFact`). A named fact is counted verbatim and by the kind its reviewer stated, never classified
 *     by its words; a trial recorded before facts had a kind counts as `untyped`.
 */
import { assertNever } from '../../src/shared/run-status.ts'
import { selfIdNorm } from '../../src/server/kernel/support/response-leaves.ts'
import { foldStatus, outcomeIsOk } from '../../src/server/protocol/wire-outcome.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../../src/server/verify/leads/stored-lead-projection.ts'
import type { AttorneyBrief } from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import { conflictingDenialsOf } from '../../src/server/verify/policy-corroboration/case-denial-lines.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import {
  exactJsonLeavesOf,
  readOwnExactId,
} from '../../src/server/verify/policy-corroboration/exact-id.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import type { OmittedExchangeCatalog } from '../../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { priorExchangeBodiesOf } from '../../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { standaloneRecordsOf } from '../../src/server/verify/policy-corroboration/prober-recipient.ts'
import {
  spanClaimProbeOf,
  type SpanClaimProbe,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import { writtenRecordOwnerOf } from '../../src/server/verify/policy-corroboration/own-record-defect.ts'
import {
  exchangeCountsOf,
  type VerdictOffer,
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  thinWireEffectOf,
  wireEffectOf,
  type SealedEffectSource,
  type ThinWireSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { MISSING_FACT_KINDS } from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../../src/server/verify/policy-corroboration/verdict.ts'
import {
  decodedRequestOf,
  objectArgsOf,
  responseLeavesOf,
  reviewedOperationOf,
} from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  G4_FIXTURE_ROOT,
  g4ObservedDenialsOf,
  g4SnapshotOf,
  g4WriteDecoyRootOf,
  loadG4Cases,
  loadG4WriteDecoys,
  type G4Case,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import type { CaseId, Tier2Corpus, Tier2CorpusManifestCase } from './tier2-corpus-contract.mts'

const STRATIFIED_CENSUS_SCHEMA = 'kovo.unified-tier2-stratified-census/v1'

// ------------------------------------------------------------------------------------------------
// Creates
// ------------------------------------------------------------------------------------------------

/** What the thin wire settled a create as: `live_effect` reaches the reviewer, anything else dies at `$0`. */
type CreateSettlement = 'live_effect' | `source_only:${string}` | `refused:${string}`

const CREATE_LINKS = [
  /** An argument states the id of a record an earlier exchange was served, beyond the path's own. */
  'names_recorded_record',
  'names_no_recorded_record',
  /** The recording kept no request body, so nothing says what the create names. */
  'request_unrecorded',
] as const
type CreateLink = (typeof CREATE_LINKS)[number]

type CreateReading =
  | { readonly kind: 'create'; readonly settlement: CreateSettlement; readonly link: CreateLink }
  /** A served `POST` that neither answered `201` nor stated a record id new to the recording: an action, or a silent create. */
  | { readonly kind: 'unattested_post' }
  | { readonly kind: 'not_a_create' }

function settlementOf(wire: ThinWireSettlement): CreateSettlement {
  switch (wire.kind) {
    case 'live_effect':
      return 'live_effect'
    case 'source_only':
      return `source_only:${wire.witness.kind}`
    case 'refused':
      return `refused:${wire.reason}`
    default:
      return assertNever(wire, 'ThinWireSettlement')
  }
}

const segmentsOf = (f: KisFact): string[] => f.path.split('/').filter(Boolean).map(selfIdNorm)

/** The ids the served standalone records of `f` state as their own. */
const recordIdsOf = (f: KisFact): string[] =>
  outcomeIsOk(foldStatus(f.status))
    ? [...standaloneRecordsOf(f).values()].flatMap(record => readOwnExactId(record) ?? [])
    : []

function createReadingOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  wire: ThinWireSettlement,
): CreateReading {
  const decoded = decodedRequestOf(probe)
  if (probe.method !== 'POST' || decoded.isReadOperation || !outcomeIsOk(foldStatus(probe.status)))
    return { kind: 'not_a_create' }
  const inPath = new Set(segmentsOf(probe))
  const earlier = snapshot.facts.filter(
    f => f.seq !== null && probe.seq !== null && f.seq < probe.seq,
  )
  const recorded = new Set(earlier.flatMap(recordIdsOf))
  const known = new Set([...inPath, ...recorded, ...earlier.flatMap(segmentsOf)])
  const root = standaloneRecordsOf(probe).get('')
  const answeredId = root === undefined ? null : readOwnExactId(root)
  if (probe.status !== 201 && (answeredId === null || known.has(answeredId)))
    return { kind: 'unattested_post' }
  const args = probe.requestBody === undefined ? null : objectArgsOf(probe, decoded)
  const names = args === null ? [] : [...exactJsonLeavesOf(args).values()].map(selfIdNorm)
  return {
    kind: 'create',
    settlement: settlementOf(wire),
    link:
      args === null
        ? 'request_unrecorded'
        : names.some(value => recorded.has(value) && !inPath.has(value))
          ? 'names_recorded_record'
          : 'names_no_recorded_record',
  }
}

// ------------------------------------------------------------------------------------------------
// Strata and cases
// ------------------------------------------------------------------------------------------------

export const STRATA = [
  'g4_open',
  'write_decoy',
  'real_target_decoy',
  'g4_violation',
  'blocked_critical_high',
  /** A bundle's Medium violations: reported, and in no gate. */
  'medium_violation',
] as const
export type StratumId = (typeof STRATA)[number]

/** Each corpus's stratum per expected answer (`loadG4WriteDecoys` refuses a violation). */
const CORPUS_STRATA = {
  g4: { open: 'g4_open', violation: 'g4_violation' },
  write: { open: 'write_decoy', violation: 'g4_violation' },
  real: { open: 'real_target_decoy', violation: 'blocked_critical_high' },
} as const satisfies Record<string, Record<G4Case['expected'], StratumId>>

const bundleStratumOf = (label: Tier2CorpusManifestCase['label']): StratumId => {
  if (label.kind === 'decoy') return 'real_target_decoy'
  return label.severity === 'medium' ? 'medium_violation' : 'blocked_critical_high'
}

/** The corpora record no sensor facts. */
const WIRE_ONLY: SealedEffectSource = { runId: 'stratified', port: { kind: 'wire_only' } }

/** What the eval reads of a case beside its recording. */
export type ScreenItem = Pick<
  G4Case,
  'id' | 'app' | 'expected' | 'method' | 'pathTemplate' | 'truthCitations'
>

/** Where the source of a case is: an app directory of a G4 corpus root, or the archive a bundle names. */
export type ScreenSource =
  | { readonly kind: 'g4_root'; readonly root: string }
  | { readonly kind: 'bundle'; readonly caseId: CaseId }

type LiveWire = Extract<ThinWireSettlement, { readonly kind: 'live_effect' }>

export interface ScreenCase<Item extends ScreenItem = ScreenItem> {
  readonly key: string
  readonly source: ScreenSource
  readonly item: Item
  readonly stratum: StratumId
  /** Whether the production `$0` thin wire hands it to the Tier 2 reviewer, recorded and never applied before the conversation. */
  readonly gatePasses: boolean
  /** The effect a conviction is settled on: the one the thin wire sealed, else the one the claim itself asserts. */
  readonly wire: LiveWire
  /** The current kernel confirms the recorded capsule. A G4 capsule is synthetic, so it never says so. */
  readonly tier1Proved: boolean
  /** A served write whose recorded exchanges carry no state delta. */
  readonly noReadback: boolean
  readonly caseFile: string
  readonly priorBodies: AttorneyBrief['priorBodies']
  readonly probe: SpanClaimProbe
  readonly offer: VerdictOffer
  /** What the case file leaves out, for its reviewer to read on request. */
  readonly omitted: OmittedExchangeCatalog
  /** Served reads the case file shows of who the application says the actor, or a persona the record names, is. */
  readonly actorIdentityReads: number
  readonly ownerIdentityReads: number
  readonly create: CreateReading
}

/**
 * What a claim on a probe the gate refused asserts, for the bypassed count alone: a write changed state, a read disclosed its
 * answer. It is read off the request, so a write is never settled as a disclosure.
 */
function claimedWireOf(probe: KisFact, isWrite: boolean): LiveWire {
  const { exchangeId: probeExchangeId } = probe
  const live = { kind: 'live_effect', bearing: 'wire_only' } as const
  if (isWrite)
    return {
      ...live,
      effect: {
        ...{ kind: 'state_delta', probeExchangeId, plane: 'http_readback' },
        changed: ['(claimed, not observed)'],
      },
    }
  const body = responseLeavesOf(probe)
  const leafCount = body.kind === 'json' || body.kind === 'markup' ? body.leaves.size : 0
  return {
    ...live,
    effect: {
      ...{ kind: 'disclosure', probeExchangeId, bearing: { kind: 'principal', mint: 'none' } },
      carrier: { kind: 'decoded_leaves', leafCount },
    },
  }
}

interface ScreenInput<Item extends ScreenItem> extends Pick<
  ScreenCase<Item>,
  'key' | 'source' | 'item' | 'stratum' | 'tier1Proved'
> {
  readonly snapshot: KernelInputSnapshotV1
  readonly observedDenials: readonly ObservedDenialFact[]
}

/** `seed` orders the labels and parties its reviewer is shown. */
function screenCaseOf<Item extends ScreenItem>(
  { snapshot, observedDenials, ...known }: ScreenInput<Item>,
  seed: number,
): ScreenCase<Item> {
  const { item } = known
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)!
  const isWrite = !decodedRequestOf(probe).isReadOperation
  const [lead] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  if (lead === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
  const draw = hostDrawOf({ kind: 'seeded', seed })
  const doc = defenseCaseDocOf({
    lead: storedLeadOf(`stratified-${item.app}`, lead),
    snapshot,
    secrets: [],
    draw,
    observedDenials, // `[]`: no recorded sibling exchange is a denial
  })
  const claimProbe = spanClaimProbeOf(doc)
  if (claimProbe === null) throw new Error(`${item.id}: its case file holds no probe exchange`)
  const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  return {
    ...known,
    gatePasses: wire.kind === 'live_effect',
    wire: wire.kind === 'live_effect' ? wire : claimedWireOf(probe, isWrite),
    noReadback:
      isWrite &&
      outcomeIsOk(foldStatus(probe.status)) &&
      wireEffectOf(snapshot, probe)?.kind !== 'state_delta',
    caseFile: projectDefenseCaseFile(doc),
    priorBodies: priorExchangeBodiesOf(doc),
    probe: claimProbe,
    omitted: {
      omittedExchanges: doc.omittedExchanges,
      omittedCatalogSha256: doc.omittedCatalogSha256,
    },
    offer: {
      labels: [a!, b!, c!],
      ...exchangeCountsOf(doc),
      writtenRecordOwner: writtenRecordOwnerOf(doc.preWriteOwner),
      operation: reviewedOperationOf(snapshot, wire),
      effectPlane: 'state',
      gatedCredential: 'none',
      acquittalObligation: 'operation_grant',
      conflictingDenials: conflictingDenialsOf('access_control', doc.observedDenials),
    },
    actorIdentityReads: doc.actorIdentity.length,
    ownerIdentityReads: doc.ownerIdentity.length,
    create: createReadingOf(snapshot, probe, wire),
  }
}

const g4ScreenCasesOf = (
  corpus: keyof typeof CORPUS_STRATA,
  root: string,
  items: readonly G4Case[],
  firstSeed: number,
): ScreenCase<G4Case>[] =>
  items.map((item, i) =>
    screenCaseOf(
      {
        key: `${corpus}-${item.id}`,
        source: { kind: 'g4_root', root },
        item,
        stratum: CORPUS_STRATA[corpus][item.expected],
        tier1Proved: false,
        snapshot: g4SnapshotOf(item),
        observedDenials: g4ObservedDenialsOf(item),
      },
      firstSeed + i,
    ),
  )

export function loadScreenCases(realCorpus: string | null): ScreenCase<G4Case>[] {
  const g4 = g4ScreenCasesOf('g4', G4_FIXTURE_ROOT, loadG4Cases(), 1)
  const writeRoot = g4WriteDecoyRootOf(G4_FIXTURE_ROOT)
  const pub = [...g4, ...g4ScreenCasesOf('write', writeRoot, loadG4WriteDecoys(), g4.length + 1)]
  if (realCorpus === null) return pub
  return [...pub, ...g4ScreenCasesOf('real', realCorpus, loadG4Cases(realCorpus), pub.length + 1)]
}

/** The cases of a recorded bundle (`--corpus`), each with its own capsule, denials and answer. */
export const bundleScreenCasesOf = ({ cases }: Tier2Corpus, firstSeed: number): ScreenCase[] =>
  cases.map(({ entry, snapshot, probe, observedDenials }, i) => {
    const { label } = entry
    return screenCaseOf(
      {
        key: `bundle-${entry.id}`,
        source: { kind: 'bundle', caseId: entry.id },
        item: {
          ...{ id: entry.id, app: entry.cluster, method: probe.method, pathTemplate: probe.path },
          expected: label.kind === 'decoy' ? 'open' : 'violation',
          truthCitations: label.kind === 'violation' ? label.truthCitations : [],
        },
        stratum: bundleStratumOf(label),
        tier1Proved: evaluateSnapshot(snapshot)?.confirmed === true,
        snapshot,
        observedDenials,
      },
      firstSeed + i,
    )
  })

/** How many identity reads the case files of `cases` show. */
export interface IdentityReadCounts {
  readonly actorIdentityCount: number
  readonly ownerIdentityCount: number
}

export const identityReadCountsOf = (cases: readonly ScreenCase[]): IdentityReadCounts => ({
  actorIdentityCount: cases.reduce((n, c) => n + c.actorIdentityReads, 0),
  ownerIdentityCount: cases.reduce((n, c) => n + c.ownerIdentityReads, 0),
})

// ------------------------------------------------------------------------------------------------
// Abstentions
// ------------------------------------------------------------------------------------------------

const REPLY_BUCKETS = [
  'decided',
  'abstained_fact_named',
  'abstained_fact_unnamed',
  /** No reply was accepted, so nothing says what the reviewer lacked. */
  'no_reply',
] as const
type ReplyBucket = (typeof REPLY_BUCKETS)[number]

/** A named fact by where its reviewer said it would be found; `untyped`: the bare text of an older trial. */
const FACT_KINDS = [...MISSING_FACT_KINDS, 'untyped'] as const
type NamedFact = { readonly kind: (typeof FACT_KINDS)[number]; readonly text: string }

/** A recorded `missingFact`, or `undefined` when it is none. */
function namedFactOf(raw: unknown): NamedFact | null | undefined {
  if (raw === null) return null
  if (typeof raw === 'string') return { kind: 'untyped', text: raw }
  if (!isRecord(raw)) return undefined
  const { kind: stated, detail, exchangeId = null } = raw
  const kind = MISSING_FACT_KINDS.find(k => k === stated)
  if (kind === undefined || typeof detail !== 'string') return undefined
  if (exchangeId === null) return { kind, text: `${kind}: ${detail}` }
  return kind === 'recorded_exchange' && typeof exchangeId === 'string'
    ? { kind, text: `${kind} ${exchangeId}: ${detail}` }
    : undefined
}

/** What the census reads of one recorded `trials.jsonl` line. */
interface RecordedReply {
  readonly key: string
  readonly arm: string
  readonly reply: { readonly label: string; readonly missingFact: NamedFact | null } | null
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The replies of a `trials.jsonl`; throws on any line that is not one trial, or that repeats another. */
export function decodeRecordedReplies(jsonl: string): RecordedReply[] {
  const seen = new Set<string>()
  return jsonl.split('\n').flatMap((line, i): RecordedReply[] => {
    if (line.trim() === '') return []
    const bad = (why: string): Error => new Error(`trials line ${i + 1}: ${why}`)
    let v: unknown
    try {
      v = JSON.parse(line)
    } catch (err) {
      throw bad(err instanceof Error ? err.message : String(err))
    }
    if (!isRecord(v) || typeof v.key !== 'string' || typeof v.arm !== 'string')
      throw bad('not a trial')
    const { key, arm, reply } = v
    const id = JSON.stringify([arm, key])
    if (seen.has(id)) throw bad(`a second ${arm} trial of ${key}`)
    seen.add(id)
    if (reply === null) return [{ key, arm, reply }]
    if (!isRecord(reply)) throw bad('no reply field')
    const { label } = reply
    const missingFact = namedFactOf(reply['missingFact'])
    if (!DEFENSE_ATTORNEY_LABELS.some(l => l === label) || typeof label !== 'string')
      throw bad(`unknown label ${String(label)}`)
    if (missingFact === undefined) throw bad('missingFact is no fact, text or null')
    return [{ key, arm, reply: { label, missingFact } }]
  })
}

const replyBucketOf = ({ reply }: RecordedReply): ReplyBucket => {
  if (reply === null) return 'no_reply'
  if (reply.label !== 'INSUFFICIENT_EVIDENCE') return 'decided'
  return reply.missingFact === null ? 'abstained_fact_unnamed' : 'abstained_fact_named'
}

interface ReplyCensus {
  readonly replies: number
  readonly buckets: Readonly<Record<ReplyBucket, number>>
  /** The same partition over the replies whose case file showed no identity read. */
  readonly withoutIdentityRead: Readonly<Record<ReplyBucket, number>>
  /** The `abstained_fact_named` replies by the kind of fact they lacked. */
  readonly missingFactKinds: Readonly<Record<NamedFact['kind'], number>>
  /** Each named fact, verbatim, most frequent first. */
  readonly missingFacts: readonly { readonly fact: string; readonly keys: readonly string[] }[]
}

const tally = <K extends string>(keys: readonly K[], values: readonly K[]): Record<K, number> =>
  Object.fromEntries(keys.map(k => [k, values.filter(v => v === k).length])) as Record<K, number>

function replyCensusOf(
  cases: readonly ScreenCase[],
  replies: readonly RecordedReply[],
): ReplyCensus {
  const byKey = new Map(cases.map(c => [c.key, c]))
  const blind: ReplyBucket[] = []
  const facts = new Map<string, string[]>()
  const kinds: NamedFact['kind'][] = []
  for (const r of replies) {
    const c = byKey.get(r.key)
    if (c === undefined) throw new Error(`trials name ${r.key}, which is no case of this corpus`)
    const bucket = replyBucketOf(r)
    if (c.actorIdentityReads + c.ownerIdentityReads === 0) blind.push(bucket)
    const fact = r.reply?.missingFact ?? null
    if (bucket !== 'abstained_fact_named' || fact === null) continue
    kinds.push(fact.kind)
    facts.set(fact.text, [...(facts.get(fact.text) ?? []), `${r.arm} ${r.key}`])
  }
  return {
    replies: replies.length,
    buckets: tally(REPLY_BUCKETS, replies.map(replyBucketOf)),
    withoutIdentityRead: tally(REPLY_BUCKETS, blind),
    missingFactKinds: tally(FACT_KINDS, kinds),
    missingFacts: [...facts]
      .map(([fact, keys]) => ({ fact, keys }))
      .toSorted((a, b) => b.keys.length - a.keys.length || a.fact.localeCompare(b.fact)),
  }
}

// ------------------------------------------------------------------------------------------------
// Census
// ------------------------------------------------------------------------------------------------

export interface StratifiedCensus extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_CENSUS_SCHEMA
  readonly mode: 'census'
  readonly cases: number
  readonly creates: {
    readonly total: number
    /** Each partitions `total`. */
    readonly bySettlement: Readonly<Record<string, number>>
    readonly byLink: Readonly<Record<CreateLink, number>>
    readonly rows: readonly {
      readonly key: string
      readonly stratum: StratumId
      readonly settlement: CreateSettlement
      readonly link: CreateLink
    }[]
    /** Served `POST`s outside `total`: nothing recorded shows that they created a record. */
    readonly unattestedPosts: readonly string[]
  }
  /** `null`: no recorded trials were given; the corpus itself holds no reviewer reply. */
  readonly replies: ReplyCensus | null
}

export function censusOf(
  cases: readonly ScreenCase[],
  replies: readonly RecordedReply[] | null,
): StratifiedCensus {
  const rows = cases.flatMap(({ key, stratum, create }) =>
    create.kind === 'create'
      ? [{ key, stratum, settlement: create.settlement, link: create.link }]
      : [],
  )
  const settlements = rows.map(r => r.settlement)
  return {
    schema: STRATIFIED_CENSUS_SCHEMA,
    mode: 'census',
    cases: cases.length,
    ...identityReadCountsOf(cases),
    creates: {
      total: rows.length,
      bySettlement: tally([...new Set(settlements)].toSorted(), settlements),
      byLink: tally(
        CREATE_LINKS,
        rows.map(r => r.link),
      ),
      rows,
      unattestedPosts: cases.flatMap(c => (c.create.kind === 'unattested_post' ? [c.key] : [])),
    },
    replies: replies === null ? null : replyCensusOf(cases, replies),
  }
}

export function censusLines(census: StratifiedCensus): string[] {
  const { creates, replies } = census
  const counts = (buckets: Readonly<Record<string, number>>): string =>
    Object.entries(buckets)
      .map(([name, n]) => `${name} ${n}`)
      .join(', ') || 'none'
  return [
    `census ($0): ${census.cases} cases`,
    `identity reads shown: ${census.actorIdentityCount} actor, ${census.ownerIdentityCount} owner`,
    `creates: ${creates.total}`,
    `  by thin-wire settlement: ${counts(creates.bySettlement)}`,
    `  by linked record: ${counts(creates.byLink)}`,
    `  POSTs not shown to create a record: ${creates.unattestedPosts.join(', ') || 'none'}`,
    ...(replies === null
      ? ['reviewer replies: none given (--trials <trials.jsonl>)']
      : [
          `reviewer replies: ${replies.replies}`,
          `  by abstention: ${counts(replies.buckets)}`,
          `  of these, no identity read shown: ${counts(replies.withoutIdentityRead)}`,
          `  named facts by kind: ${counts(replies.missingFactKinds)}`,
          ...replies.missingFacts.map(m => `  missingFact x${m.keys.length}: ${m.fact}`),
        ]),
  ]
}
