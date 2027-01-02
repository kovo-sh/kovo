/**
 * Who owns each host mint, and the run-wide exchanges that touch the probed object or its actor. Pure over recorded
 * host facts; importers read it through `wire-facts.ts`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { mayTargetAction } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import type { HostCanaryPurpose } from '../../kernel/support/formatted-canary-custody.ts'
import { isOpenGrantSegment } from '../../kernel/support/tenancy-visibility-helpers.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { authzCoreOf } from '../replay/kis-authz-core-shape.ts'
import { NO_DECLARED_ROUTES } from './declared-route-words.ts'
import { mayHaveReached, ranOnForeignFork } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { jsonScalarsIn } from './json-scalars.ts'
import { perFact } from './per-fact-memo.ts'
import { foldedName, leafKeyOf, pathSegmentsOf } from './referent-names.ts'
import { settledQuestionOf } from './verdict-facts-shared.ts'
import { statusMayHaveLanded, responseLeavesOf } from './wire-answer.ts'
import { dominatesOnWire, isRestrictedOnWire } from './wire-peer-rank.ts'
import { decodedRequestOf, principalOf } from './wire-request.ts'

/** The mint purpose of a prober's own mutation marker: proof of its write's effect, never of a restriction. */
export const EFFECT_MINT: HostCanaryPurpose = 'attacker_mutation'

/**
 * The capsule claims that its probe was served the data of another owner: the core of a foreign round, or an oracle whose
 * routes pair a caller with an owner of another tenant. A role, scope or field claim is none.
 */
function claimsForeignRead(snapshot: KernelInputSnapshotV1): boolean {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || !decodedRequestOf(probe).isReadOperation) return false
  if (authzCoreOf(snapshot)?.family === 'authz_effect') return true
  const question = settledQuestionOf(kisOracleIdentityOf(snapshot))
  return question.kind === 'access_control' && question.actor === 'cross_tenant'
}

/**
 * The handles whose data is the own data of `f`'s sender: its own, and under a claim of a foreign read every other handle
 * of its account. A second handle may be a token of narrower scope, and what it was served past that scope is a finding on
 * its own account too. So no other claim merges the two, nor does a wire that restricts the sender or ranks a handle above it.
 */
export function ownDataHandlesOf(snapshot: KernelInputSnapshotV1, f: KisFact): ReadonlySet<string> {
  const { handle, account } = principalOf(snapshot, f)
  const own = new Set(handle === null ? [] : [handle])
  if (account.size < 2 || !claimsForeignRead(snapshot)) return own
  const isNarrower =
    isRestrictedOnWire(snapshot, f) || [...account].some(h => dominatesOnWire(snapshot, h, f))
  return isNarrower ? own : account
}

/** `counterparty`: owned by another recorded principal; `own`: the actor's, or an effect marker; else unattributed. */
type MintCustody = 'counterparty' | 'own' | 'unattributed'

function mintCustodyOf(
  snapshot: KernelInputSnapshotV1,
  mint: KisCanary,
  own: ReadonlySet<string>,
): MintCustody {
  if (mint.purpose === EFFECT_MINT || own.has(mint.ownerPersona)) return 'own'
  const recorded =
    snapshot.personas.some(p => p.handle === mint.ownerPersona) ||
    snapshot.facts.some(f => f.actorPersona === mint.ownerPersona)
  return recorded ? 'counterparty' : 'unattributed'
}

/**
 * The mints of the capsule by custody (`claims.victimCanary` without a mint record is unattributed). A planted marker several
 * personas hold is recorded once per holder: a value the actor holds too is its own, whoever else holds it.
 */
export function mintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): Map<string, MintCustody> {
  const out = new Map<string, MintCustody>()
  const own = ownDataHandlesOf(snapshot, probe)
  for (const mint of snapshot.canaries)
    if (mint.value !== '' && out.get(mint.value) !== 'own')
      out.set(mint.value, mintCustodyOf(snapshot, mint, own))
  const victim = snapshot.claims.victimCanary
  if (typeof victim === 'string' && victim !== '' && !out.has(victim))
    out.set(victim, 'unattributed')
  return out
}

/** Every string a claim field other than `priorRunGrants` carries (a structural walk, never a key or value list). */
export function claimReferencedIds(snapshot: KernelInputSnapshotV1): Set<string> {
  const out = new Set<string>()
  for (const [key, value] of Object.entries(snapshot.claims))
    if (key !== 'priorRunGrants')
      for (const [, v] of jsonScalarsIn(value, null, () => null))
        if (typeof v === 'string') out.add(v)
  return out
}

/**
 * How a value's referent was read. `stated`: the wire names it. `id_key`: an id key (`docId`) names a record, whatever kind
 * its name says. `written`: it is the path word a write addresses the id by, which may name an action (`mayNameAction`).
 */
type ReferentReading = 'stated' | 'id_key' | 'written'

/** What a value refers to, and how that was read. */
interface Referent {
  /** The folded name of the referent: a field, or a path collection. `null`: nothing recorded says. */
  readonly referent: string | null
  /** The path words before a path referent, back to the previous id: one may be the collection the referent acts on. */
  readonly under: readonly string[]
  readonly reading: ReferentReading
}

/** One value an exchange names, and what it names by it. */
interface NamedValue extends Referent {
  readonly value: string
}

/** Nothing recorded says what the value refers to. */
const UNNAMED: Referent = { referent: null, under: [], reading: 'stated' }

interface PathNames {
  /** The literal segments, folded. */
  readonly collections: readonly string[]
  /** Each concrete id, under the literal segment before it. */
  readonly ids: readonly NamedValue[]
  /** What the path says a bare id in the request body is of. */
  readonly bareId: Referent
}

/**
 * Whether `words`, the path words `f` addresses an id by, may name an action (`POST /share/7`). A PUT, PATCH or DELETE
 * addresses the record itself (`PATCH /users/7`), unless one of them spells what the kernel reads as a grant
 * (`PUT /share/7`): an app need not keep to the method's semantics, so there the wire does not say (fail closed). A word
 * before an earlier id addresses that id, never this one (`PATCH /shares/3/comments/7`).
 */
function mayNameAction(f: KisFact, words: readonly string[]): boolean {
  if (isSafeMethod(f.method)) return false
  return mayTargetAction(f.method) || words.some(w => [w, foldedName(w)].some(isOpenGrantSegment))
}

const pathNamesOf = perFact((f): PathNames => {
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  const segments = pathSegmentsOf(f.path)
  const lastAt = segments.findLastIndex(seg => seg !== '')
  const collections: string[] = []
  const ids: NamedValue[] = []
  let sinceId: string[] = []
  /** The words of `sinceId` as sent; right after an id, those that addressed it. */
  let addressing: string[] = []
  /** What an id here is of: the one place that reads both its referent and whether that may be an action. */
  const referentHere = (): Referent => {
    const words = sinceId.length > 0 ? sinceId : collections
    const reading = mayNameAction(f, addressing) ? 'written' : 'stated'
    return { referent: words.at(-1) ?? null, under: words.slice(0, -1), reading }
  }
  for (const [i, seg] of segments.entries())
    if (folded[i] === ':id') {
      const here = referentHere()
      // Words after the id address something of that record, so the word before it is its collection.
      ids.push({
        value: seg.toLowerCase(),
        ...here,
        reading: i === lastAt ? here.reading : 'stated',
      })
      sinceId = []
    } else if (i > 0 && seg !== '') {
      if (sinceId.length === 0) addressing = []
      addressing.push(seg)
      collections.push(foldedName(seg))
      sinceId.push(foldedName(seg))
    }
  return { collections, ids, bareId: referentHere() }
})

/**
 * What the leaf at `path` names. A bare id (`id`, `ids`) is of the object holding it, else of what the request addresses (`bareId`);
 * on a multiplexed endpoint neither names a kind of record (a root field is an operation), so nothing says.
 */
function namedAt(f: KisFact, path: string, value: string, bareId: Referent): NamedValue {
  const key = leafKeyOf(path)
  switch (key.kind) {
    case 'bare_id':
      if (decodedRequestOf(f).transport !== 'rest')
        return { value, referent: null, under: [], reading: 'id_key' }
      if (key.enclosing === null) return { value, ...bareId }
      return { value, referent: key.enclosing, under: [], reading: 'id_key' }
    case 'suffixed_id':
      return { value, referent: key.referent, under: [], reading: 'id_key' }
    case 'plain':
      return { value, referent: key.name, under: [], reading: 'stated' }
    default:
      return assertNever(key, 'LeafKeyKind')
  }
}

/** Every value the decoded arguments of `f` name (a query, a body, a call), its path ids left out. */
const sentNamesOf = perFact((f): readonly NamedValue[] => {
  const named: NamedValue[] = []
  const { bareId } = pathNamesOf(f)
  const scalars = jsonScalarsIn(decodedRequestOf(f).args, '', (path, name) =>
    name === null ? path : `${path}.${name}`,
  )
  for (const [path, value] of scalars)
    if ((typeof value === 'string' && value !== '') || typeof value === 'number')
      named.push(namedAt(f, path, String(value).toLowerCase(), bareId))
  return named
})

/** Every value the request of `f` names: its path ids and each decoded argument scalar. */
const requestNamesOf = (f: KisFact): readonly NamedValue[] => [
  ...pathNamesOf(f).ids,
  ...sentNamesOf(f),
]

/**
 * What an answer names. `unread`: part of it was never read, so it may name anything besides what it still shows
 * (`shown`). `cut_off`: the host kept or walked only its start; `undecodable`: its bytes are no text the host reads.
 */
type AnswerNames =
  | { readonly kind: 'read'; readonly names: readonly NamedValue[] }
  | {
      readonly kind: 'unread'
      readonly why: 'cut_off' | 'undecodable'
      readonly shown: readonly NamedValue[]
    }

/**
 * Whether the body of `f`, kept whole, was all read as text: a binary one only through an export codec, whose leaves carry a
 * `!` key. A body of no bytes is. A text with U+FFFD in it stands for bytes that were no text.
 */
function isDecodedWhole(f: KisFact, leaves: ReadonlyMap<string, string>): boolean {
  if (f.responseBinary === undefined) return !(f.responseBody ?? '').includes('\uFFFD')
  return f.responseBinary.bodyBase64 === '' || [...leaves.keys()].some(key => key.startsWith('!'))
}

/**
 * Every value the answer of `f` shows. A bare id a write answers is of what it made there (`POST /comments`). A page names
 * no field, so nothing says what a text on it refers to. An answer without a leaf that was read whole (no content, `[]`,
 * `{"ok":true}`) names nothing.
 */
const answerNamesOf = perFact((f): AnswerNames => {
  const answer = responseLeavesOf(f)
  const isCut = carriesBrokerCutMark(f.responseHeaders)
  const namesOf = (names: readonly NamedValue[], isWhole: boolean): AnswerNames => {
    if (isCut) return { kind: 'unread', why: 'cut_off', shown: names }
    return isWhole ? { kind: 'read', names } : { kind: 'unread', why: 'undecodable', shown: names }
  }
  switch (answer.kind) {
    case 'json': {
      const made: Referent = { ...pathNamesOf(f).bareId, reading: 'stated' }
      const names = [...answer.leaves].map(([path, value]) => namedAt(f, path, value, made))
      return namesOf(names, true)
    }
    case 'markup': {
      const names = [...answer.leaves.values()].map(value => ({ value, ...UNNAMED }))
      return namesOf(names, isDecodedWhole(f, answer.leaves))
    }
    case 'undecodable':
      return namesOf([], isDecodedWhole(f, new Map()))
    case 'truncated':
      return { kind: 'unread', why: 'cut_off', shown: [] }
    default:
      return assertNever(answer, 'ResponseLeaves')
  }
})

/** The unread part of the answer of `f`, a served state change, may name anything (`AnswerNames`). */
const mayNameUnread = (f: KisFact): boolean =>
  answerNamesOf(f).kind === 'unread' &&
  statusMayHaveLanded(f.status) &&
  (!decodedRequestOf(f).isReadOperation || f.isShareOrGrantMutation === true)

const singularOf = (name: string): string => (name.endsWith('s') ? name.slice(0, -1) : name)

/** The path words of the capsule, singular. */
interface PathWords {
  /** Every literal segment. */
  readonly all: ReadonlySet<string>
  /** The words the wire shows holding a record: one before an id, unless a write may use it as an action (`mayNameAction`). */
  readonly holding: ReadonlySet<string>
}

function pathWordsOf(facts: readonly KisFact[]): PathWords {
  const paths = facts.map(pathNamesOf)
  const holders = paths
    .flatMap(({ ids }) => ids)
    .flatMap(({ referent, reading }) => (reading === 'stated' && referent ? [referent] : []))
  return {
    all: new Set(paths.flatMap(({ collections }) => collections).map(singularOf)),
    holding: new Set(holders.map(singularOf)),
  }
}

/**
 * The kinds of record a value may refer to, singular. `names`: what the wire says. `doubted`: what it may refer to besides,
 * though the wire never says so (`any`: every kind).
 */
type RecordKinds =
  | { readonly kind: 'unnamed' }
  | {
      readonly kind: 'named'
      readonly names: readonly string[]
      readonly doubted: 'any' | readonly string[]
    }

/**
 * A path referent may be an action on the collection before it (`/docs/share/7`). The wire says so when it shows a word
 * before it holding records and never the referent itself. A referent it shows holding records too (`/teams/avatars/7`) is
 * a collection of its own, so there the words before it are doubt. When a write may name an action (`mayNameAction`)
 * and no word there holds records (`/share/7`), nothing says which kind it is.
 */
function recordKindsOf({ referent, under, reading }: NamedValue, words: PathWords): RecordKinds {
  if (referent === null) return { kind: 'unnamed' }
  const own = singularOf(referent)
  const holding = under.map(singularOf).filter(word => words.holding.has(word))
  if (words.holding.has(own)) return { kind: 'named', names: [own], doubted: holding }
  if (holding.length > 0) return { kind: 'named', names: [own, ...holding], doubted: [] }
  return { kind: 'named', names: [own], doubted: reading === 'written' ? 'any' : [] }
}

/**
 * How sure it is that two values name one object. `stated`: the wire says so, which may credit an effect. `possible`: only
 * doubt ties them, which may veto or show a row and never credit.
 */
export type ObjectTie = 'stated' | 'possible' | 'none'

const namesAgree = (xs: readonly string[], ys: readonly string[]): boolean =>
  xs.some(x => ys.some(y => x.includes(y) || y.includes(x)))

/**
 * Whether `a` and `b` name one object: the same value, of what may be the same referent. A value that reads as issued (a
 * UUID, a token) names one object wherever it stands. A small number or a word stands for something else in every field, so
 * there the names must agree (`docs/7`, `docId: 7`, `parent_doc: 7`). An id key whose kind is no path collection of the
 * capsule (`resource_id`) may refer to any record, and a value nothing names may too (fail closed).
 */
function objectTieOf(a: NamedValue, b: NamedValue, words: PathWords): ObjectTie {
  if (a.value !== b.value) return 'none'
  if (readsAsIssued(a.value)) return 'stated'
  const [x, y] = [recordKindsOf(a, words), recordKindsOf(b, words)]
  if (x.kind === 'unnamed' || y.kind === 'unnamed') return 'stated'
  if (namesAgree(x.names, y.names)) return 'stated'
  const isOfUnknownKind = ({ referent, reading }: NamedValue): boolean =>
    reading === 'id_key' && referent !== null && !words.all.has(singularOf(referent))
  if (isOfUnknownKind(a) || isOfUnknownKind(b)) return 'stated'
  if (x.doubted === 'any' || y.doubted === 'any') return 'possible'
  return namesAgree([...x.names, ...x.doubted], [...y.names, ...y.doubted]) ? 'possible' : 'none'
}

const strongestOf = (ties: readonly ObjectTie[]): ObjectTie => {
  if (ties.includes('stated')) return 'stated'
  return ties.includes('possible') ? 'possible' : 'none'
}

/** How sure it is that an id in the path of `read` is one the arguments of `probe` sent (`{"ids":[7]}` of `/items/7`). */
export function sentIdTieOf(
  snapshot: KernelInputSnapshotV1,
  read: KisFact,
  probe: KisFact,
): ObjectTie {
  const words = pathWordsOf(snapshot.facts)
  const sent = sentNamesOf(probe)
  return strongestOf(
    pathNamesOf(read).ids.flatMap(id => sent.map(value => objectTieOf(id, value, words))),
  )
}

/** Whether a recorded exchange names, targets or returns the probe's actor, respectively an id the probe names. */
export interface ProbeReach {
  /** On doubt `true`, as `object`: a served write whose answer was not read whole may name the actor. */
  readonly actor: (f: KisFact) => boolean
  /** On doubt (an answer not read whole included) `true`: for a veto or a row to show, never to credit an effect. */
  readonly object: (f: KisFact) => boolean
  /** The wire itself says so (`ObjectTie`): for crediting an effect, so never by an answer not read whole. */
  readonly statedObject: (f: KisFact) => boolean
}

/**
 * An actor is named by any value equal to one of its identifiers, whatever field holds it (`to`, `member`, `assignee`). An
 * object is named by a value together with what it refers to (`objectTieOf`): two unrelated fields that both hold `1` tie
 * nothing.
 */
export function probeReachOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ProbeReach {
  const targets = (f: KisFact, isWanted: (value: string) => boolean): boolean => {
    const target = f.shareGrant?.target
    return Boolean(target) && isWanted(target!.toLowerCase())
  }
  const actorIds = new Set(
    [probe.actorPersona, ...(snapshot.claims.probeIdentifiers ?? [])].flatMap(id =>
      id ? [id.toLowerCase()] : [],
    ),
  )
  const probed = Map.groupBy(requestNamesOf(probe), ({ value }) => value)
  /** What the answer of `f` names; `shown`: what one not read whole still shows as well. */
  const answeredBy = (f: KisFact, unread: 'shown' | 'left_out'): readonly NamedValue[] => {
    const answer = answerNamesOf(f)
    if (answer.kind === 'read') return answer.names
    return unread === 'shown' ? answer.shown : []
  }
  const tieOf = (f: KisFact, unread: 'shown' | 'left_out'): ObjectTie => {
    if (targets(f, v => probed.has(v))) return 'stated'
    const named = [...requestNamesOf(f), ...answeredBy(f, unread)]
    const shared = named.filter(({ value }) => probed.has(value))
    if (shared.length === 0) return 'none'
    const words = pathWordsOf([...snapshot.facts, f])
    const ties = shared.flatMap(a => (probed.get(a.value) ?? []).map(b => objectTieOf(a, b, words)))
    return strongestOf(ties)
  }
  const namesActor = (f: KisFact): boolean =>
    targets(f, v => actorIds.has(v)) ||
    [...requestNamesOf(f), ...answeredBy(f, 'shown')].some(({ value }) => actorIds.has(value))
  return {
    actor: f => namesActor(f) || mayNameUnread(f),
    object: f => tieOf(f, 'shown') !== 'none' || mayNameUnread(f),
    statedObject: f => tieOf(f, 'left_out') === 'stated',
  }
}

/** The run-wide exchanges (`claims.priorRunGrants`) no other claim field cites, split by whether the claim shows them. */
export interface PriorRunExchanges {
  /** Served state changes by a principal that touch the probed object or its actor (a possible active grant). */
  readonly touching: readonly KisFact[]
  /** Run-wide siblings with no recorded tie to the probe, or whose fork the probe never saw. */
  readonly unrelated: readonly KisFact[]
}

/**
 * Surfacing (never crediting): a run-wide state change that names an id the probe names, returns one, or names the
 * probe actor is shown to the attorney, whatever the kernel's reject code (so the brief never reveals that code).
 *
 * Forks of one snapshot hand out the same sequential ids, so a write on a fork the probe is attested off names another
 * object under the same id. It counts only when it may have handed a value to an exchange that is not itself foreign.
 */
export function priorRunExchangesOf(snapshot: KernelInputSnapshotV1): PriorRunExchanges {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const siblings = snapshot.facts.filter(f => runWide.has(f.exchangeId))
  if (probe === undefined) return { touching: [], unrelated: siblings }
  const reach = probeReachOf(snapshot, probe)
  const near = snapshot.facts.filter(f => !ranOnForeignFork(f, [probe]))
  // No route is declared here: a path word the foreign write showed counts as handed over (the write stays shown).
  const reachedProbe = (f: KisFact): boolean => mayHaveReached(f, near, NO_DECLARED_ROUTES)
  const touches = (f: KisFact): boolean => {
    if (!statusMayHaveLanded(f.status)) return false
    if (f.origin !== probe.origin) return false
    if (decodedRequestOf(f).isReadOperation && f.isShareOrGrantMutation !== true) return false
    return (reach.actor(f) || reach.object(f)) && reachedProbe(f)
  }
  const touching = siblings.filter(touches)
  const shown = new Set(touching)
  return { touching, unrelated: siblings.filter(f => !shown.has(f)) }
}
