/**
 * One run's surface as raw facts: which operations something named, which the wire answered, how the kernel settled the
 * proves on them, and where mounts were seen. Every spelling of an operation joins on its `ScopedOperationKey`; an answer
 * recorded before a spec names its id-shaped literal route keeps the folded key it was recorded under, while one whose
 * request sent an action declared only later moves to that action's operation.
 * Re-observing a fact changes nothing (a repeated prove verdict only counts its round), and a malformed observation is
 * refused and counted, never guessed. A resumed run reads its prior run's facts back (`restore`), none of them `live`.
 */
import { posix } from 'node:path'
import { assertNever } from '../../run-status.ts'
import type { SurfaceOperation } from '../url/lead-operation-key.ts'
import type {
  ParamDeclarationSource,
  ParamName,
  SentParams,
} from '../../protocol/param-name-types.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../ports/floor-and-load.ts'
import {
  concreteIdentityOf,
  isQueryVariant,
  OperationTemplateIndex,
  sourceIdentityOf,
  templateIdentityOf,
  undeclaredActionOf,
  type OperationIdentity,
  type OperationIdentityResult,
  type OperationSpelling,
  type ScopedOperationKey,
} from './operation-identity.ts'
import {
  carrierNamesOf,
  claimNamesOf,
  surfaceOutcomeOf,
  type CredentialBearing,
  type DeclaredParamSlot,
  type DroppedProof,
  type MountObservation,
  type MountRecordResult,
  type ObservedMountFact,
  type OperationParams,
  type ParamEntry,
  type RunSurfaceSnapshot,
  type SightingUniverse,
  type SurfaceAnswer,
  type SurfaceDiscovery,
  type SurfaceDiscoverySource,
  type SurfaceExchange,
  type SurfaceExchangeResult,
  type SurfaceOperationRecord,
  type SurfacePhase,
  type SurfaceProof,
  type SurfaceProve,
  type SurfaceRecordResult,
  type SurfaceRejection,
  type CredentialLink,
} from './surface-ledger-types.ts'

interface OperationEntry {
  readonly identity: OperationIdentity
  readonly sources: Set<SurfaceDiscoverySource>
  spelledInSource: boolean
  readonly handlers: Set<string>
  readonly guardNotes: Set<string>
  /** First answer per `answerSlot`, with what any answer of that slot has to do with a credential (`addAnswer`). */
  readonly answers: Map<string, SurfaceAnswer>
  /** One row per `proofSlot`. */
  readonly proofs: Map<string, SurfaceProof>
  /** One slot per location and name. */
  readonly paramSlots: Map<string, DeclaredParamSlot>
  liveExemplar: string | null
  readonly mountPaths: Set<string>
}

const paramSlot = ({ plane, name }: ParamName): string => `${plane}:${name}`

const paramsOf = (e: ParamEntry | undefined): OperationParams => ({
  declaredParams: [...(e?.declared.values() ?? [])],
  sentParams: [...(e?.sent.values() ?? [])],
  unreadRequests: e?.unreadRequests ?? 0,
  undeclaredSentCount: e?.undeclaredSentCount ?? 0,
})

/** Facts read back from a checkpoint: an earlier session's, unless they were already another run's. */
const restoredPhaseOf = (phase: SurfacePhase): SurfacePhase =>
  phase === 'prior_run' ? 'prior_run' : 'resumed'

const universeSlot = (u: SightingUniverse): string => {
  switch (u.kind) {
    case 'canonical':
    case 'unattested':
      return u.kind
    case 'fork':
      return `fork:${u.forkId}`
    default:
      return assertNever(u)
  }
}

/**
 * `answers` split by the universe that drew them, first-seen order. Only answers of one universe met the same records: a
 * fork's state is not the live target's nor another fork's. Unattested answers belong to no known universe and are left out.
 */
export function answersByUniverse(
  answers: readonly SurfaceAnswer[],
): ReadonlyMap<string, readonly SurfaceAnswer[]> {
  const byUniverse = new Map<string, SurfaceAnswer[]>()
  for (const a of answers) {
    if (a.universe.kind === 'unattested') continue
    const slot = universeSlot(a.universe)
    byUniverse.set(slot, [...(byUniverse.get(slot) ?? []), a])
  }
  return byUniverse
}

/** The state an answer's universe started from: forks of one attested `S_0` share it, any other universe is its own. */
const baselineSlot = (u: SightingUniverse): string =>
  u.kind === 'fork' && u.baselineEpoch.kind === 'attested'
    ? `s0:${u.baselineEpoch.id}`
    : universeSlot(u)

/**
 * `answers` split by the state their universe started from, each distinct answer once, first-seen order. Each explore round
 * runs on its own fork, so this joins what personas drew on one route in different rounds. It only says that a persona was
 * served on a route: a record created in one fork does not exist in the next, so answers that must have met the same
 * records (a `404` beside a `200`) are compared by {@link answersByUniverse}.
 */
export function answersByBaseline(
  answers: readonly SurfaceAnswer[],
): ReadonlyMap<string, readonly SurfaceAnswer[]> {
  const byBaseline = new Map<string, Map<string, SurfaceAnswer>>()
  for (const a of answers) {
    if (a.universe.kind === 'unattested') continue
    const slot = baselineSlot(a.universe)
    const drawn = byBaseline.get(slot) ?? new Map<string, SurfaceAnswer>()
    byBaseline.set(slot, drawn)
    addAnswer(drawn, a, baselineSlot)
  }
  return new Map([...byBaseline].map(([slot, drawn]) => [slot, [...drawn.values()]]))
}

/**
 * A resumed answer never fills the slot of a live one (only this run's exchanges can be replayed), nor a fork's answer the
 * live target's.
 */
const answerSlot = (a: SurfaceAnswer, slotOf: (u: SightingUniverse) => string): string =>
  JSON.stringify([
    a.phase,
    slotOf(a.universe),
    a.persona,
    a.requestAuth ?? 'unattested',
    a.anonymousCarriers === undefined ? null : carrierNamesOf(a.anonymousCarriers),
    a.status,
    a.locationTemplate,
    a.locationCarriesValue === true,
    a.redirectTarget?.effect ?? null,
    a.graphqlErrors?.kind ?? null,
    a.graphqlErrors?.erroredFields.toSorted() ?? null,
    a.undeclaredAction ?? null,
    a.wireObservedServedIdParams,
    a.attestedOwners.toSorted(),
  ])

/** What two answers of one row have to do with a credential: one it issued outranks one it set a value of. */
function mergedBearing(first: CredentialBearing, next: CredentialBearing): CredentialBearing {
  if (first.kind === 'issued' && next.kind === 'issued')
    return first.carrier === next.carrier ? first : { kind: 'issued', carrier: 'both' }
  if (first.kind === 'none' || next.kind === 'issued') return next
  return first
}

/** Keep `answer` unless its slot has one, which then also takes `answer`'s {@link CredentialBearing}. `fresh`: it was kept. */
function addAnswer(
  answers: Map<string, SurfaceAnswer>,
  answer: SurfaceAnswer,
  slotOf: (u: SightingUniverse) => string = universeSlot,
): { readonly slot: string; readonly fresh: boolean } {
  const slot = answerSlot(answer, slotOf)
  const first = answers.get(slot)
  if (first === undefined) {
    answers.set(slot, answer)
    return { slot, fresh: true }
  }
  const credentialBearing = mergedBearing(first.credentialBearing, answer.credentialBearing)
  if (credentialBearing !== first.credentialBearing)
    answers.set(slot, { ...first, credentialBearing })
  return { slot, fresh: false }
}

const proofSlot = (p: SurfaceProof): string =>
  JSON.stringify([
    p.phase,
    p.oracle,
    p.persona,
    p.attestedOwners.toSorted(),
    p.undeclaredAction ?? null,
    p.wireObservedServedIdParams,
    p.anonymousCarriers === undefined ? null : carrierNamesOf(p.anonymousCarriers),
    p.verdict.kind === 'policy_sealed'
      ? [p.verdict.sealed.kind, claimNamesOf(p.verdict.sealed).toSorted()]
      : null,
    p.verdict.kind,
    surfaceOutcomeOf(p.verdict),
    p.verdict.kind === 'confirmed' ? p.verdict.receiptId : null,
    p.reasonCode,
    p.nonceReflection ?? 'unattested',
    p.probedInput?.kind === 'params' ? p.probedInput.params.map(paramSlot).toSorted() : null,
  ])

/** One more round (or `proof.attempts` of them) on the verdict's row. */
function addProof(proofs: Map<string, SurfaceProof>, proof: SurfaceProof): void {
  const slot = proofSlot(proof)
  const { attempts = 0, verdict: held } = proofs.get(slot) ?? {}
  const verdict =
    proof.verdict.kind === 'policy_sealed' && held?.kind === 'policy_sealed'
      ? { ...proof.verdict, rounds: [...held.rounds, ...proof.verdict.rounds] }
      : proof.verdict
  proofs.set(slot, { ...proof, verdict, attempts: attempts + proof.attempts })
}

/** Move each round a dropped case rested on to a row that settles nothing; the other rounds of its row stand. */
function splitDropped(
  proofs: Map<string, SurfaceProof>,
  dropped: ReadonlyMap<string, DroppedProof>,
): void {
  for (const [slot, { verdict, attempts, ...proof }] of [...proofs]) {
    if (verdict.kind !== 'policy_sealed') continue
    const rounds = verdict.rounds.filter(ids => !ids.some(id => dropped.has(id)))
    const lost = verdict.rounds.length - rounds.length
    if (lost === 0) continue
    proofs.delete(slot)
    if (attempts > lost)
      addProof(proofs, { ...proof, attempts: attempts - lost, verdict: { ...verdict, rounds } })
    const sealed = { kind: 'dropped', claims: claimNamesOf(verdict.sealed) } as const
    addProof(proofs, { ...proof, attempts: lost, verdict: { ...verdict, sealed, rounds: [] } })
  }
}

/** `fact` naming the action `request` sent that `readAs` leaves out. */
function withSentAction<F extends SurfaceAnswer | SurfaceProof>(
  fact: F,
  request: OperationSpelling,
  readAs: SurfaceOperation,
): F {
  const { undeclaredAction: _, ...rest } = fact
  const action = undeclaredActionOf(request, readAs)
  return { ...rest, ...(action === null ? {} : { undeclaredAction: action }) } as F
}

/**
 * Whether the dispatch query `now` still names all that `held` does: each of its pairs, and a value for each parameter it
 * names bare (a source branch). The bare path (`''`) names nothing to keep.
 */
const keepsDispatch = (held: string, now: string): boolean =>
  held === '' ||
  held
    .split('&')
    .every(part => now.split('&').some(pair => pair === part || pair.startsWith(`${part}=`)))

/** Whether a spec names the operation: the repo's own, or one the target served. */
const namedBySpec = ({ sources }: OperationEntry): boolean =>
  sources.has('declared_spec') || sources.has('served_spec')

const recordOf = (e: OperationEntry, params: OperationParams): SurfaceOperationRecord => ({
  identity: e.identity,
  sources: [...e.sources],
  spelledInSource: e.spelledInSource,
  handlers: [...e.handlers],
  guardNotes: [...e.guardNotes],
  answers: [...e.answers.values()],
  proofs: [...e.proofs.values()],
  paramSlots: [...e.paramSlots.values()],
  liveExemplar: e.liveExemplar,
  mountPaths: [...e.mountPaths],
  ...params,
})

/** Whether the source writes routes (source, a spec), or only names a path that was requested. */
function isDeclaring(source: SurfaceDiscovery['source']): boolean {
  switch (source) {
    case 'declared_spec':
    case 'served_spec':
    case 'source_attested':
      return true
    case 'wire_index':
    case 'auth_custody':
      return false
    default:
      return assertNever(source)
  }
}

export class RunSurfaceLedger {
  private readonly operations = new Map<ScopedOperationKey, OperationEntry>()
  /** Kept beside the operations: a form or a request may name one nothing else has recorded, which adds no operation. */
  private readonly params = new Map<ScopedOperationKey, ParamEntry>()
  /** Id-shaped literal templates per origin, which a concrete request is read against (`identityOf`). */
  private readonly templates = new Map<CanonicalOrigin, OperationTemplateIndex>()
  /** The row each exchange of this session stands on, the ones that showed nothing new included. */
  private readonly rowOf = new Map<
    string,
    { readonly key: ScopedOperationKey; readonly slot: string }
  >()
  /** Where each refused (`401` / `403`) exchange of this session was sent; `null`: the host holds no concrete path of it. */
  private readonly refusedPaths = new Map<string, string | null>()
  /** The issuing exchange per linked write, which may be told before the write's own round is recorded. */
  private readonly issuers = new Map<string, string>()
  /** By probe exchange: the review may drop a case before its round's verdict is recorded. */
  private readonly dropped = new Map<string, DroppedProof>()
  private readonly mounts = new Map<string, ObservedMountFact>()
  private answerMoves = 0
  /** The operations a spec or schema read this session declares no parameter on. */
  private readonly inputless = new Set<ScopedOperationKey>()
  /** The operations some spec read this session declares an input on that the host could not read. */
  private readonly unreadParams = new Set<ScopedOperationKey>()
  /** Repo-relative files holding at least one registered route. */
  private readonly routeFiles = new Set<string>()
  /** Every file (repo-relative) of each directory a route file sits in, listed once. */
  private readonly routeDirs = new Map<string, readonly string[]>()
  private readonly rejected: Record<SurfaceRejection, number> = {
    invalid_origin: 0,
    invalid_operation: 0,
    invalid_mount_path: 0,
    unbound_exchange: 0,
  }

  /**
   * Moves whenever an answer, a live path, a mount sighting, a source or spec route or a handler is added: what tells where
   * the app is mounted and which routes it declares.
   */
  get answerRevision(): number {
    return this.answerMoves
  }

  /** The operation a concrete request names, given every template recorded so far. */
  identityOf(
    request: OperationSpelling,
    formPairs: readonly string[] = [],
  ): OperationIdentityResult {
    return concreteIdentityOf(request, this.templates, formPairs)
  }

  /**
   * The query pairs of a page script's `path` that source or a spec declared, on any origin: a source route is recorded on
   * the target, whichever origin serves it.
   */
  declaredPairsOf(method: string, path: string): ReadonlySet<string> {
    return new Set([...this.templates.values()].flatMap(t => t.declaredPairsOf(method, path)))
  }

  /** A GraphQL schema discovery can carry the live path of its transport before an operation is sent there. */
  recordDiscovery(
    discovery: SurfaceDiscovery,
    liveExemplar: string | null = null,
  ): SurfaceRecordResult {
    const result = this.discoveredIdentityOf(discovery)
    if (result.kind === 'rejected') return this.reject(result.reason)
    const entry = this.entryOf(result.identity)
    if (isDeclaring(discovery.source) && !entry.sources.has(discovery.source)) this.answerMoves += 1
    this.addSource(entry, discovery.source)
    this.addLiveExemplar(entry, liveExemplar)
    return { kind: 'recorded', key: result.identity.key }
  }

  /** The request parameters a spec declares on an operation already recorded. */
  recordParamSlots(key: ScopedOperationKey, slots: readonly DeclaredParamSlot[]): void {
    const held = this.operations.get(key)?.paramSlots
    for (const { name, location } of slots) held?.set(`${location}:${name}`, { name, location })
  }

  /** A spec or schema read this session declares that the operation takes no parameter at all. */
  recordNoInput(key: ScopedOperationKey): void {
    this.inputless.add(key)
  }

  /** `false` for an operation nothing declares: an empty parameter list is no word that it takes none. */
  declaresNoInput(key: ScopedOperationKey): boolean {
    return this.inputless.has(key)
  }

  /** A spec read this session may declare an input on the operation that `recordParamSlots` was not given. */
  recordUnreadParams(key: ScopedOperationKey): void {
    this.unreadParams.add(key)
  }

  /** Whether what is declared on the operation is known to be incomplete, whatever another spec says of it. */
  hasUnreadParams(key: ScopedOperationKey): boolean {
    return this.unreadParams.has(key)
  }

  /** The parameters a GraphQL schema or a page's form declares on an operation, recorded or not. */
  recordDeclaredParams(
    key: ScopedOperationKey,
    names: readonly ParamName[],
    sources: readonly ParamDeclarationSource[],
  ): void {
    if (names.length === 0) return
    const { declared } = this.paramEntryOf(key)
    for (const { plane, name } of names) {
      const slot = paramSlot({ plane, name })
      const known = declared.get(slot)?.sources ?? []
      declared.set(slot, { plane, name, sources: [...new Set([...known, ...sources])] })
    }
  }

  /** The parameters one request sent an operation, recorded or not; `explored`: {@link SentParam.explored}. */
  recordSentParams(
    key: ScopedOperationKey,
    { names, unread }: Pick<SentParams, 'names' | 'unread'>,
    explored: boolean,
  ): void {
    if (names.length === 0 && !unread) return
    const entry = this.paramEntryOf(key)
    for (const { plane, name } of names) {
      const slot = paramSlot({ plane, name })
      const isExplored = explored || entry.sent.get(slot)?.explored === true
      entry.sent.set(slot, { plane, name, explored: isExplored })
    }
    if (unread) entry.unreadRequests += 1
  }

  /** The parameter names held on an operation, recorded or not. */
  paramsAt(key: ScopedOperationKey): OperationParams {
    return paramsOf(this.params.get(key))
  }

  /** The anchored source file spells the words of this `source_attested` route. */
  recordSourceSpelling(route: OperationSpelling): SurfaceRecordResult {
    const result = sourceIdentityOf(route)
    if (result.kind === 'rejected') return this.reject(result.reason)
    this.entryOf(result.identity).spelledInSource = true
    return { kind: 'recorded', key: result.identity.key }
  }

  /** The host-verified `path:line` a `source_attested` route was registered at, and its guard note (`''`: none). */
  recordSourceHandler(route: OperationSpelling, at: string, note: string): SurfaceRecordResult {
    const result = sourceIdentityOf(route)
    if (result.kind === 'rejected') return this.reject(result.reason)
    const { handlers, guardNotes } = this.entryOf(result.identity)
    if (!handlers.has(at) || (note !== '' && !guardNotes.has(note))) this.answerMoves += 1
    handlers.add(at)
    if (note !== '') guardNotes.add(note)
    return { kind: 'recorded', key: result.identity.key }
  }

  /**
   * `formPairs`: the declarable pairs of the request's form body (`declarableFormPairsOf`), read here and never kept.
   * `sentPath`: the concrete path it was sent on, kept for a refusal alone ({@link refusedPathsOf}).
   */
  recordExchange(
    exchange: SurfaceExchange,
    formPairs: readonly string[] = [],
    sentPath: string | null = null,
  ): SurfaceExchangeResult {
    const { origin: _o, method: _m, path: _p, liveExemplar, ...sighting } = exchange
    if (sighting.exchangeId.trim() === '') return this.reject('unbound_exchange')
    const result = this.identityOf(exchange, formPairs)
    if (result.kind === 'rejected') return this.reject(result.reason)
    const entry = this.entryOf(result.identity)
    this.addLiveExemplar(entry, liveExemplar)
    const { key, operation } = result.identity
    const answer: SurfaceAnswer = { phase: 'live', ...sighting }
    const { slot, fresh } = addAnswer(entry.answers, withSentAction(answer, exchange, operation))
    if (fresh) this.answerMoves += 1
    this.rowOf.set(sighting.exchangeId, { key, slot })
    if (sighting.status === 401 || sighting.status === 403)
      this.refusedPaths.set(sighting.exchangeId, sentPath)
    this.applyLink(sighting.exchangeId)
    return { kind: 'recorded', key, fresh }
  }

  /**
   * The concrete paths of every refused exchange on the answer row that `exchangeId` stands on. `null`: one of them has none
   * on record (an earlier session's has none), so the refusal may be about any object. In memory only, never exported.
   */
  refusedPathsOf(exchangeId: string): readonly string[] | null {
    const row = this.rowOf.get(exchangeId)
    if (row === undefined || !this.refusedPaths.has(exchangeId)) return null
    const paths = new Set<string>()
    for (const [id, path] of this.refusedPaths) {
      const at = this.rowOf.get(id)
      if (at?.key !== row.key || at.slot !== row.slot) continue
      if (path === null) return null
      paths.add(path)
    }
    return [...paths]
  }

  /** The first live path of an operation is kept. */
  private addLiveExemplar(entry: OperationEntry, liveExemplar: string | null): void {
    if (entry.liveExemplar !== null || liveExemplar === null) return
    entry.liveExemplar = liveExemplar
    this.answerMoves += 1
  }

  /** What one served path of a recorded operation shows of a numeric mount ({@link SurfaceOperationRecord.mountPaths}). */
  recordMountPath(key: ScopedOperationKey, path: string | null): void {
    const held = this.operations.get(key)?.mountPaths
    // Paths of one operation differ in the number alone, and a second number already proves it a record id.
    if (held === undefined || path === null || held.size > 1 || held.has(path)) return
    held.add(path)
    this.answerMoves += 1
  }

  /** A write set the value a later exchange was issued a credential for: its row says so, now or once it is recorded. */
  recordCredentialLink({ writeExchangeId, issuingExchangeId }: CredentialLink): void {
    if (!this.issuers.has(writeExchangeId)) this.issuers.set(writeExchangeId, issuingExchangeId)
    this.applyLink(writeExchangeId)
  }

  private applyLink(writeExchangeId: string): void {
    const exchangeId = this.issuers.get(writeExchangeId)
    const row = this.rowOf.get(writeExchangeId)
    const answers = row && this.operations.get(row.key)?.answers
    const answer = row && answers?.get(row.slot)
    if (exchangeId === undefined || !answers || !answer) return
    const link: CredentialBearing = { kind: 'issuing_exchange', exchangeId }
    const credentialBearing = mergedBearing(answer.credentialBearing, link)
    answers.set(row.slot, { ...answer, credentialBearing })
  }

  /** One settled kernel round. A `confirmed` verdict naming a blank host receipt is a caller bug. */
  recordProve(prove: SurfaceProve, formPairs: readonly string[] = []): SurfaceRecordResult {
    const { origin: _o, method: _m, path: _p, ...settled } = prove
    if (settled.verdict.kind === 'confirmed' && settled.verdict.receiptId.trim() === '')
      throw new Error('surface ledger: a confirmed prove carries a host receipt id')
    const result = this.identityOf(prove, formPairs)
    if (result.kind === 'rejected') return this.reject(result.reason)
    const { proofs } = this.entryOf(result.identity)
    const row: SurfaceProof = { phase: 'live', ...settled, attempts: 1 }
    addProof(proofs, withSentAction(row, prove, result.identity.operation))
    splitDropped(proofs, this.dropped)
    return { kind: 'recorded', key: result.identity.key }
  }

  /** The review dropped a case: the round it rested on settles nothing any more. `false`: told before. */
  recordDroppedProof(dropped: DroppedProof): boolean {
    if (this.dropped.has(dropped.probeExchangeId)) return false
    this.dropped.set(dropped.probeExchangeId, dropped)
    for (const { proofs } of this.operations.values()) splitDropped(proofs, this.dropped)
    return true
  }

  droppedProofs(): readonly DroppedProof[] {
    return [...this.dropped.values()]
  }

  recordMount({ kind, origin: rawOrigin, path: rawPath }: MountObservation): MountRecordResult {
    const origin = toCanonicalOrigin(rawOrigin)
    if (origin === null) return this.reject('invalid_origin')
    // `//host` and `/\host` resolve to another origin.
    const url =
      rawPath.startsWith('/') && URL.canParse(rawPath, origin) ? new URL(rawPath, origin) : null
    if (url === null || url.origin !== origin) return this.reject('invalid_mount_path')
    const fact: ObservedMountFact = { kind, origin, path: url.pathname }
    this.mounts.set(JSON.stringify([kind, origin, fact.path]), fact)
    this.answerMoves += 1
    return { kind: 'recorded', fact }
  }

  /**
   * A registered route's handler is in `file` (repo-relative). `filesIn` lists the files of its directory, asked only
   * for a directory not listed yet; when it throws, `file` stays recorded and the next route file there asks again.
   */
  recordRouteFile(file: string, filesIn: (dir: string) => readonly string[]): void {
    this.routeFiles.add(file)
    const dir = posix.dirname(file)
    if (!this.routeDirs.has(dir)) this.routeDirs.set(dir, filesIn(dir))
  }

  /** Read checkpointed facts back (`restoredPhaseOf`); their concrete paths are not carried over. */
  restore(prior: Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>): void {
    for (const {
      identity,
      sources,
      spelledInSource,
      handlers,
      guardNotes,
      answers,
      proofs,
      declaredParams,
      sentParams,
      unreadRequests,
      undeclaredSentCount,
    } of prior.operations) {
      const entry = this.entryOf(identity)
      for (const param of declaredParams)
        this.recordDeclaredParams(identity.key, [param], param.sources)
      for (const param of sentParams)
        this.recordSentParams(identity.key, { names: [param], unread: false }, param.explored)
      if (unreadRequests > 0) this.paramEntryOf(identity.key).unreadRequests += unreadRequests
      if (undeclaredSentCount > 0)
        this.paramEntryOf(identity.key).undeclaredSentCount += undeclaredSentCount
      for (const at of handlers) entry.handlers.add(at)
      for (const note of guardNotes) entry.guardNotes.add(note)
      for (const s of sources) this.addSource(entry, s)
      entry.spelledInSource ||= spelledInSource
      for (const a of answers) addAnswer(entry.answers, { ...a, phase: restoredPhaseOf(a.phase) })
      for (const p of proofs) addProof(entry.proofs, { ...p, phase: restoredPhaseOf(p.phase) })
    }
    for (const m of prior.mounts) this.mounts.set(JSON.stringify([m.kind, m.origin, m.path]), m)
    this.answerMoves += 1
  }

  /** One operation as recorded so far (`null`: nothing named or answered it). */
  operation(key: ScopedOperationKey): SurfaceOperationRecord | null {
    const entry = this.operations.get(key)
    return entry === undefined ? null : recordOf(entry, this.paramsAt(key))
  }

  /** Every mount sighting so far. */
  observedMounts(): readonly ObservedMountFact[] {
    return [...this.mounts.values()]
  }

  /** Everything recorded so far, detached from later recording. */
  snapshot(): RunSurfaceSnapshot {
    return {
      operations: [...this.operations].map(([key, e]) => recordOf(e, this.paramsAt(key))),
      mounts: this.observedMounts(),
      declaredSpecOps: [...this.operations.values()].filter(namedBySpec).length,
      unanchoredSiblingFiles: [...this.routeDirs.values()]
        .flatMap(files => files.filter(f => !this.routeFiles.has(f)))
        .sort(),
      rejected: { ...this.rejected },
    }
  }

  /** Drop every recorded fact (the run is over). */
  dispose(): void {
    this.operations.clear()
    this.params.clear()
    this.templates.clear()
    this.rowOf.clear()
    this.refusedPaths.clear()
    this.issuers.clear()
    this.dropped.clear()
    this.mounts.clear()
    this.routeFiles.clear()
    this.inputless.clear()
    this.unreadParams.clear()
    this.routeDirs.clear()
    this.answerMoves += 1
  }

  /** Specs and sources write templates; a browser frame or a sign-in is one concrete request. */
  private discoveredIdentityOf(discovery: SurfaceDiscovery): OperationIdentityResult {
    switch (discovery.source) {
      case 'declared_spec':
      case 'served_spec':
        return templateIdentityOf(discovery)
      case 'source_attested':
        return sourceIdentityOf(discovery)
      case 'wire_index':
      case 'auth_custody':
        return this.identityOf(discovery)
      default:
        return assertNever(discovery.source)
    }
  }

  /** Only what an app's source or spec names is declared; a query some request sent is not. */
  private addSource(entry: OperationEntry, source: SurfaceDiscovery['source']): void {
    entry.sources.add(source)
    const { origin, operation } = entry.identity
    if (isDeclaring(source)) this.templates.get(origin)?.declare(operation)
  }

  private paramEntryOf(key: ScopedOperationKey): ParamEntry {
    const known = this.params.get(key)
    if (known !== undefined) return known
    const entry: ParamEntry = {
      declared: new Map(),
      sent: new Map(),
      unreadRequests: 0,
      undeclaredSentCount: 0,
    }
    this.params.set(key, entry)
    return entry
  }

  private entryOf(identity: OperationIdentity): OperationEntry {
    const known = this.operations.get(identity.key)
    if (known !== undefined) return known
    const entry: OperationEntry = {
      identity,
      sources: new Set(),
      spelledInSource: false,
      handlers: new Set(),
      guardNotes: new Set(),
      answers: new Map(),
      proofs: new Map(),
      paramSlots: new Map(),
      liveExemplar: null,
      mountPaths: new Set(),
    }
    this.operations.set(identity.key, entry)
    const templates = this.templates.get(identity.origin) ?? new OperationTemplateIndex()
    templates.add(identity.operation)
    this.templates.set(identity.origin, templates)
    if (isQueryVariant(identity.operation)) this.moveDeclaredActions(identity)
    return entry
  }

  /**
   * `declared` names a query variant for the first time: every fact whose request sent it before moves to the operation
   * that request names now, so an action never has one row under the bare path and another of its own. A fact on a variant
   * was keyed by more than the query it keeps (a body's pairs, a branch parameter), so it only moves to one that names all
   * its variant does.
   */
  private moveDeclaredActions({ origin, operation }: OperationIdentity): void {
    for (const from of [...this.operations.values()]) {
      const { method, template, dispatch: held } = from.identity.operation
      if (from.identity.origin !== origin || method !== operation.method) continue
      const moved = new Map<ScopedOperationKey, OperationIdentity>()
      const move = <F extends SurfaceAnswer | SurfaceProof>(
        facts: Map<string, F>,
        add: (to: OperationEntry, fact: F, slot: string) => void,
      ): void => {
        for (const [slot, fact] of [...facts]) {
          if (fact.undeclaredAction === undefined) continue
          const sent = { origin, method, path: `${template}?${fact.undeclaredAction}` }
          const now = this.identityOf(sent, held === '' ? [] : held.split('&'))
          if (now.kind === 'rejected' || now.identity.key === from.identity.key) continue
          if (!keepsDispatch(held, now.identity.operation.dispatch)) continue
          // `entryOf` may itself move what is left here, when the action is served under a mount.
          if (!facts.delete(slot)) continue
          add(this.entryOf(now.identity), withSentAction(fact, sent, now.identity.operation), slot)
          moved.set(now.identity.key, now.identity)
        }
      }
      move(from.answers, (to, a, movedSlot) => {
        const { slot } = addAnswer(to.answers, a)
        for (const [id, row] of this.rowOf)
          if (row.key === from.identity.key && row.slot === movedSlot)
            this.rowOf.set(id, { key: to.identity.key, slot })
      })
      move(from.proofs, (to, p) => addProof(to.proofs, p))
      // Which action sent which name is not kept: each may still owe a verdict there, and none counts as explored.
      const { sentParams, unreadRequests } = this.paramsAt(from.identity.key)
      for (const key of moved.keys())
        this.recordSentParams(key, { names: sentParams, unread: unreadRequests > 0 }, false)
      if (moved.size > 0 && from.answers.size + from.proofs.size + from.sources.size === 0)
        this.operations.delete(from.identity.key)
    }
  }

  private reject(reason: SurfaceRejection): {
    readonly kind: 'rejected'
    readonly reason: SurfaceRejection
  } {
    this.rejected[reason] += 1
    return { kind: 'rejected', reason }
  }
}
