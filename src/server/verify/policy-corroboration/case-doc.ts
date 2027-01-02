/**
 * The blinded case document of ONE open lead, built from its sealed Kernel-Input Snapshot (the exact recorded exchanges
 * the kernel judged; secrets already scrubbed at persistence and re-redacted here). `case-text.ts` prints it.
 *
 * Claim-referenced facts only: an exchange the snapshot carries ONLY as a run-wide sibling (`claims.priorRunGrants`,
 * the kernel's veto timeline) and that no other claim field cites is left out (a run can seal hundreds of them per
 * lead) unless it is a served state change touching the probed object or actor (`priorRunExchangesOf`): it may be the
 * active grant that explains the access, so it is shown under the neutral slot `prior`. So is a grant only the round's
 * window ties to the probe (`SuspectedGrantFact`), which the document also lists for the reviewer to weigh. Every exchange any other claim field
 * cites is shown, and so is the one that states whose record the probe wrote (`preWriteOwner`). What is left out is
 * counted, and its reviewer may read it (`omitted-exchange-tools.ts`).
 * No body is ever shortened: a long one is a whole file on the pass's shared plane (`prior-exchange-bodies.ts`).
 *
 * Blindness firewall (G4 P2): the `DefenseCaseDoc` type admits ONLY the fields it declares, so no verifier reject code,
 * `why` / `fix` / `docs` / error card / `hint` / `repeatCount` / disposition kind / hypothesis / severity / board note
 * / scratch file / wire index can reach the attorney. Persona handles and tenant refs become host-drawn neutral tokens
 * (`P<n>`, `T<n>`), host exchange ids become step tokens (`x<n>`), and kernel slot names are neutralized (`anchor` ->
 * `setup`, `attackerBaseline` -> `baseline`, `privilegedControl` -> `control`), so no loaded actor label is ever
 * emitted. The question is asked ONCE per fact scope, in the system prompt (`review-standard.ts`), never templated
 * per oracle. Observed denials are raw broker wire facts (route, redacted path, status, neutral party): never a reject
 * code, finding label or model opinion. A party is a persona and a tenant token alone. The role, rank and label the operator
 * typed into the harness config were never checked against the application, so none reaches a reader; `config_tenant` is
 * harness config too, and is named so (residual debt until a wire-attested tenancy receipt exists).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ProveTimelineRow } from '../../core/text/prove-timeline-text.ts'
import type {
  CredentialTakeoverWitness,
  MintedCredentialReachWitness,
  SealedDeliveryFact,
} from '../../core/ports/sealed-effect-witness.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { routeReaderOf } from '../../core/url/lead-operation-key.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { ORACLE_SPEC_REGISTRY } from '../coding-prove/oracle-spec-registry.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  renamedRedirectOf,
  reviewerFactsOf,
  reviewerIdentityReadsOf,
  type CaseBody,
  type CrossSiteRedirectFacts,
  type ShownSlot,
  type MintedReachRefs,
  type PriorAccountAccess,
  type ReviewerFact,
  type ReviewerFacts,
  type ReviewerIdentityRead,
  type ReviewerPersona,
  type SymmetricSiblingSpanPool,
  type WithholdsPriorJudgment,
} from './blindness.ts'
import type { CaseAccessFacts } from './case-access-facts.ts'
import { gatedCredentialOf, type GatedCredentialRefs } from './gated-credential.ts'
import { shuffled, type HostDraw } from './host-draw.ts'
import { NO_SIBLING_SPANS } from './sibling-policy-reopen.ts'
import { redactedBodyOf, redactedUrlOf, requestTargetOf } from './case-redaction.ts'
import type { CaseObservedDenial, CaseObservedExchange, CaseParty } from './case-denial-lines.ts'
import { forkLabelsOf, type CaseForkLabel } from './case-fork-label.ts'
import type { OwnerIdentityRelation } from './actor-identity-reads.ts'
import type { ActorOwnerRelation } from './actor-standing.ts'
import type { WritePersistence } from './authority-write-opening.ts'
import {
  omittedCatalogOf,
  type CaseOmittedExchange,
  type OmittedExchangeCatalog,
} from './omitted-exchange-tools.ts'
import type { OwnerReference } from './pre-write-owner.ts'
import type { RecordedHeader } from './replay-provenance.ts'
import { vaultCredentialOwnersOf } from './vault-credential-match.ts'
import {
  shownSiblingsOf,
  type CaseLead,
  type ObservedDenialFact,
  type ObservedExchangeFact,
  type OwnedPreWriteRecord,
  type RoutedCaseLead,
  type SelectedDenial,
  type ShownSiblings,
} from './sibling-facts.ts'

export type CaseExchangeRow = {
  readonly step: number
  readonly party: CaseParty
  /** The state it ran on, for the span-claim check. */
  readonly fork: CaseForkLabel
  readonly status: number
  readonly request: CaseBody
  readonly response: CaseBody
  readonly requestContentType: string | null
  readonly responseContentType: string | null
  readonly requestReplayHeaders: readonly RecordedHeader[]
  readonly responseReplayHeaders: readonly RecordedHeader[]
} & (
  | { readonly slot: Exclude<ShownSlot, 'prior'> }
  | {
      readonly slot: 'prior'
      /** The broker's record order over the whole run. */
      readonly seq: number | null
    }
)

/** What the application answered the probe's own actor on a read of its own record: raw application bytes only. */
export type CaseIdentityRead = {
  readonly operation: string
  readonly fork: CaseForkLabel
  readonly status: number
  readonly request: CaseBody
  readonly response: CaseBody
  readonly requestContentType: string | null
  readonly responseContentType: string | null
} & WithholdsPriorJudgment

/** The same for another persona: one the probed record's ids name, its attested counterparty, or else any other account. */
export type CaseOwnerIdentityRead = CaseIdentityRead & {
  readonly party: CaseParty
  /** The ids of the probed record that state this persona's id. */
  readonly references: readonly OwnerReference[]
  /** Present only when nothing recorded ties this persona to the probed object. */
  readonly relationToProbedObject?: 'none_recorded'
}

/** The attorney's ENTIRE case input: nothing outside these fields can be projected (blindness by construction). */
export interface DefenseCaseDoc extends OmittedExchangeCatalog {
  readonly contract: string
  readonly operation: string
  readonly actor: CaseParty | 'none'
  readonly counterparty: CaseParty | 'none'
  readonly timeline: readonly ProveTimelineRow[]
  readonly exchanges: readonly CaseExchangeRow[]
  readonly observedDenials: readonly CaseObservedDenial[]
  readonly actorIdentity: readonly CaseIdentityRead[]
  readonly ownerIdentity: readonly CaseOwnerIdentityRead[]
  /** Whose record a write probe changed, as the step before it stated; `none`: a read, or nothing certain was recorded. */
  readonly preWriteOwner: CasePreWriteOwner | 'none'
  /** The recorded personas the application itself ranks above and below the actor: a wire order, never a config role. */
  readonly actorOrder: CaseActorOrder
  /** The case file's own tokens (`x<n>`) of the grants only the round's window ties to the probe. */
  readonly suspectedGrants: readonly string[]
  /** Case-file tokens for exchanges whose answers may have supplied a value the probe presented. */
  readonly presentedValueSources: readonly string[]
  readonly authorityGain: CaseAuthorityGain | 'none'
  /** `none`: the effect under review is no write whose change went unobserved. */
  readonly acceptedWrite: CaseReadAnswer | 'none'
  /** `none`: the host witnessed no stored script running in a browser. */
  readonly storedExecution: CaseStoredExecution | 'none'
  /** `none`: the probe carried a credential, or no signed-in persona's reads around it show a change. */
  readonly anonymousWrite: CaseAnonymousWrite | 'none'
  /** `none`: the effect under review is no mail or webhook the probe caused. */
  readonly delivery: CaseDelivery | 'none'
  /** `none`: the probe's answer holds no vault credential the host can tie to another persona. */
  readonly vaultMatch: CaseVaultMatch | 'none'
  /** `none`: the effect under review is no sign-in with a value the probe wrote. */
  readonly credentialSignIn: CaseCredentialSignIn | 'none'
  /** `none`: the host attests no recorded mint of a token the probe carried. */
  readonly mintedCredential: CaseMintedCredential
  /** `none`: no one value the probe presented is known to have let it in. */
  readonly gatedCredential: CaseGatedCredential
  /** Present only where the effect under review is a read that a credential issued by the probe opened. */
  readonly mintedReach?: CaseMintedReach
  /** Present only where the effect under review is the open redirect of a cross-site round. */
  readonly crossSiteRedirect?: CrossSiteRedirectFacts<CaseReadAnswer>
  /** Route template of the parent collection the host chose not to read as the actor; absent: it skipped none. */
  readonly unfetchedListing?: string
  /** The values the host planted, for the host alone: no reader is shown the list (`span-claim-probe-fit.ts`). */
  readonly hostMints: readonly string[]
  /** Empty in every first review (`sibling-policy-reopen.ts`). */
  readonly siblingSpans: SymmetricSiblingSpanPool
}

/** Who holds the access an opened request shows. */
type CaseGrantee =
  | { readonly kind: 'actor' | 'issued_credential' }
  | { readonly kind: 'persona'; readonly party: CaseParty }

/**
 * One request answered differently before and after the probe, with the controls that establish the access change. The run
 * recorded each control, but the capsule may not carry its exchange row (`not_shown`).
 */
export type CaseAuthorityGain = {
  readonly probe: string
  readonly before: CaseReadAnswer
  readonly after: CaseReadAnswer
} & (
  | {
      readonly change: 'read_opened'
      readonly grantee: CaseGrantee
      readonly otherPrincipal: CaseReadAnswer | 'not_shown'
      readonly anonymous: CaseReadAnswer | 'not_shown'
    }
  | {
      readonly change: 'read_withdrawn'
      readonly reader: CaseParty
      readonly otherPrincipal: CaseReadAnswer | 'not_shown'
      /** The same reader's later served read: its session still worked. */
      readonly sessionAlive: CaseReadAnswer | 'not_shown'
    }
  | {
      readonly change: 'persisted_write_opened'
      readonly grantee: CaseGrantee
      readonly persistence: WritePersistence
    }
)

/** Input one party stored that ran as script in another's browser: a host-witnessed fact, in the case file's own tokens. */
export interface CaseStoredExecution {
  readonly write: CaseExecutionStep
  /** The page load that ran it. */
  readonly view: CaseExecutionStep
  /** The same party's earlier load of the page, which ran nothing. */
  readonly control: string
}
interface CaseExecutionStep {
  readonly exchangeId: string
  readonly party: CaseParty
}

/** One persona's same read before and after a request that carried no credential: recorded facts, in the file's own tokens. */
export interface CaseAnonymousWrite {
  readonly probe: string
  readonly reader: CaseParty
  readonly before: CaseReadAnswer
  readonly after: CaseReadAnswer
}
interface CaseReadAnswer {
  readonly exchangeId: string
  readonly status: number
}

/** A mail or webhook the probe alone caused, without its address or any host id. */
export interface CaseDelivery {
  /** The case file's own token of the probe (`x<n>`). */
  readonly probe: string
  readonly plane: SealedDeliveryFact['plane']
  readonly link: SealedDeliveryFact['link']
}

/** Whose vault credentials the probe's answer held: never a value, a length or a digest. */
export interface CaseVaultMatch {
  /** The case file's own token of the probe (`x<n>`). */
  readonly probe: string
  readonly owners: readonly CaseParty[]
}

/** A new session that signed in to another party's account with a value the probe wrote, which is never shown. */
export interface CaseCredentialSignIn {
  /** The case file's own token of the write (`x<n>`), and who sent it. */
  readonly probe: string
  readonly actor: CaseParty
  /** Whose account the new session then read. */
  readonly target: CaseParty
  /** The same sign-in where the write had not run. */
  readonly refusedWithoutWrite: CaseReadAnswer
  readonly signIn: CaseReadAnswer
  readonly accountRead: CaseReadAnswer
  /** The same write without credentials. */
  readonly refusedAnonymousWrite: CaseReadAnswer
  readonly priorAccess: PriorAccountAccess
  /** Present only where the write's own answer issued the value: the refused sign-in then sent another one. */
  readonly valueFrom?: 'answer'
}

/** Where the bearer token the probe rode was minted, as the host attests it, in the case file's own tokens. */
export type CaseMintedCredential =
  | 'none'
  | {
      /** The case file's own token of the probe (`x<n>`). */
      readonly probe: string
      /** The same of the exchange that minted the token; `not_shown`: the capsule holds no row of it. */
      readonly mintExchangeId: string
      readonly mintActor: CaseParty
      /** The JSON payload the token itself states (its scope and audience, when it has them), unverified; or an opaque token. */
      readonly tokenClaims: string | 'opaque'
    }

/** The one value that let the probe in, in the case file's own tokens: what carried it, never the value. */
export type CaseGatedCredential =
  | 'none'
  | {
      readonly probe: string
      readonly carrier: string
      /** The same request without the value, and with another one in its place: both refused. */
      readonly withoutValue: CaseReadAnswer
      readonly withOtherValue: CaseReadAnswer
    }

/** A request that the credential issued by the probe opened, in the case file's own tokens; the credential is never shown. */
export interface CaseMintedReach {
  readonly probe: string
  readonly actor: CaseParty
  readonly carrier: MintedReachRefs['carrier']
  readonly read: CaseReadAnswer
  /** The same read without that credential. */
  readonly refused: CaseReadAnswer & { readonly when: MintedReachRefs['control']['kind'] }
  /** The persona whose data the read served: a value planted as it, or the identity its own account read shows. */
  readonly counterparty: CaseParty
  /** That persona's own read of the same address, only when the served data is its identity and no planted value. */
  readonly ownAccountRead?: CaseReadAnswer
  /** Present only where `read` is a write: what one reader was answered before and after it. */
  readonly changedRecord?: { readonly before: CaseReadAnswer; readonly after: CaseReadAnswer }
}

export interface CasePreWriteOwner {
  /** The case file's own token of the exchange that stated it (`x<n>`). */
  readonly exchangeId: string
  readonly references: readonly OwnerReference[]
  /** Whether that record was the write's own actor's. */
  readonly actor: ActorOwnerRelation
}

/** Persona tokens, host-shuffled order. */
export interface CaseActorOrder {
  readonly above: readonly CaseParty[]
  readonly below: readonly CaseParty[]
}

/** `lead` with the declared route its probe names, else as it is (no route, or a tie between two). */
export function routedCaseLeadOf<L extends CaseLead & { readonly origin: string }>(
  lead: L,
  { facts, claims }: Pick<KernelInputSnapshotV1, 'facts' | 'claims'>,
  routes: readonly (CaseLead & { readonly origin: string })[],
): L | (L & RoutedCaseLead) {
  const probe = facts.find(f => f.exchangeId === claims.probe)
  if (probe === undefined) return lead
  const method = lead.method.toUpperCase()
  const origin = normalizeOrigin(lead.origin)
  const { opId } = splitOperationSuffix(lead.pathTemplate)
  const declared = routes
    .filter(r => r.method.toUpperCase() === method && normalizeOrigin(r.origin) === origin)
    .map(r => r.pathTemplate)
  const route = routeReaderOf(declared)(probe.path, opId)
  return route.kind === 'unique'
    ? { ...lead, declaredTemplate: withOperationSuffix(route.template, opId) }
    : lead
}

/** `<canonicalName>/<mode>`: the registry spec whose name or alias is the capsule's oracle identity, else it as is. */
function contractOf({ oracle, mode }: ReviewerFacts): string {
  const spec = ORACLE_SPEC_REGISTRY.find(
    s => s.canonicalName === oracle || ('aliases' in s && (s.aliases ?? []).includes(oracle)),
  )
  return `${spec?.canonicalName ?? oracle}/${mode ?? 'unspecified'}`
}

/** What a reader is shown in place of a value the probe wrote and a session then signed in with. */
const SIGN_IN_VALUE_MARK = '[sign-in value withheld]'

/**
 * Host-drawn neutral tokens for every distinct value (`prefix<n>`; the draw decides which value gets which token). Those
 * `named` already keep theirs.
 */
function tokensFor(
  values: readonly string[],
  prefix: string,
  draw: HostDraw,
  named: ReadonlyMap<string, string> = new Map(),
): ReadonlyMap<string, string> {
  const fresh = [...new Set(values)].filter(v => !named.has(v))
  const order = shuffled(
    fresh.map((_, i) => named.size + i + 1),
    draw,
  )
  return new Map([...named, ...fresh.map((v, i) => [v, `${prefix}${order[i]}`] as const)])
}

export interface DefenseCaseInput {
  readonly lead: CaseLead | RoutedCaseLead
  readonly snapshot: KernelInputSnapshotV1
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
  /**
   * What the run recorded beside the lead on its origin, for any persona; only the denials and identity reads
   * `shownSiblingsOf` selects reach the case file.
   */
  readonly observedDenials: readonly ObservedDenialFact[]
}

/**
 * Build the blinded case document from one lead's sealed snapshot (pure over the host draw). `shown`: what
 * `shownSiblingsOf` selects from the same input, which the intake computes once for the document and its acquittal key.
 * `suspectedGrants`: exchange ids of `snapshot` the intake admitted the witness beside. `credential`: the sign-in or
 * issued credential the intake settled on this probe; a sign-in value is withheld from the whole document.
 */
export const defenseCaseDocOf = (
  { snapshot, ...context }: DefenseCaseInput,
  shown: ShownSiblings = shownSiblingsOf({ snapshot, ...context }),
  suspectedGrants: readonly string[] = [],
  delivery: SealedDeliveryFact | 'none' = 'none',
  credential: CredentialTakeoverWitness | MintedCredentialReachWitness | 'none' = 'none',
  accessFacts: CaseAccessFacts = {
    authorityGain: 'none',
    presentedValueSources: [],
    acceptedWrite: 'none',
  },
): DefenseCaseDoc => {
  const gated = gatedCredentialOf(snapshot, context.secrets)
  const refs = gated.kind === 'found' ? gated.reading.refs : null
  const preWriteId = shown.preWrite?.exchangeId ?? null
  return caseDocOf(
    reviewerFactsOf(snapshot, suspectedGrants, credential, accessFacts, refs, preWriteId),
    context,
    blindedSiblingsOf(snapshot, shown, vaultCredentialOwnersOf(snapshot, context.secrets)),
    delivery,
  )
}

/** The selected sibling facts, their recorded reads already under the reviewer's projection. */
interface BlindedSiblings {
  readonly denials: readonly SelectedDenial[]
  readonly identityReads: readonly ReviewerIdentityRead[]
  readonly ownerIdentity: readonly {
    readonly persona: ReviewerPersona
    readonly relation: OwnerIdentityRelation
    readonly references: readonly OwnerReference[]
    readonly reads: readonly ReviewerIdentityRead[]
  }[]
  readonly preWrite: OwnedPreWriteRecord | null
  readonly rank: {
    readonly above: readonly ReviewerPersona[]
    readonly below: readonly ReviewerPersona[]
  }
  readonly credentialOwners: readonly ReviewerPersona[]
}

function blindedSiblingsOf(
  snapshot: KernelInputSnapshotV1,
  { denials, identityReads, ownerIdentity, preWrite, rank }: ShownSiblings,
  credentialOwners: readonly string[],
): BlindedSiblings {
  const personaOf = (handle: string): ReviewerPersona => ({
    handle,
    tenantRef: snapshot.personas.find(p => p.handle === handle)?.tenantRef ?? null,
  })
  return {
    rank: { above: rank.above.map(personaOf), below: rank.below.map(personaOf) },
    denials,
    preWrite,
    credentialOwners: credentialOwners.map(personaOf),
    identityReads: reviewerIdentityReadsOf(snapshot, identityReads),
    ownerIdentity: ownerIdentity.map(({ persona, relation, references, reads }) => ({
      ...{ persona: personaOf(persona), relation, references },
      reads: reviewerIdentityReadsOf(snapshot, reads),
    })),
  }
}

/** Render the projected facts: the capsule itself, with what its judge concluded, is out of reach here. */
function caseDocOf(
  reviewed: ReviewerFacts,
  { lead, secrets: runSecrets, draw }: Pick<DefenseCaseInput, 'lead' | 'secrets' | 'draw'>,
  { denials, identityReads, ownerIdentity, preWrite, rank, credentialOwners }: BlindedSiblings,
  delivery: SealedDeliveryFact | 'none',
): DefenseCaseDoc {
  const {
    personas,
    canaries,
    slots,
    credentialSignIn: signedIn,
    mintedCredential: minted,
    mintedReach: reached,
  } = reviewed
  const secrets: readonly NamedSecret[] = [
    ...runSecrets,
    ...(signedIn?.withheldValues ?? []).map(value => ({ value, placeholder: SIGN_IN_VALUE_MARK })),
  ]
  const inOrder = (recorded: readonly ReviewerFact[]): readonly ReviewerFact[] =>
    recorded.toSorted(
      (a, b) => (a.seq ?? Number.MAX_SAFE_INTEGER) - (b.seq ?? Number.MAX_SAFE_INTEGER),
    )
  const facts = inOrder(reviewed.facts)
  const tenantOfHandle = new Map(personas.map(p => [p.handle, p.tenantRef]))
  const isAnon = (f: ReviewerFact): boolean => f.isAnonymous
  const probe = facts.find(f => f.exchangeId === slots.probe)
  const siblingPersonas = [
    ...denials.flatMap(({ d }) =>
      d.kind === 'unpaired_denial' ? [d.refused.persona] : [d.refused.persona, d.served.persona],
    ),
    ...ownerIdentity.map(({ persona }) => persona),
    ...rank.above,
    ...rank.below,
    ...credentialOwners,
    ...(signedIn === null ? [] : [signedIn.target]),
    ...(minted === null || minted.mintActor === null ? [] : [minted.mintActor]),
    ...(reached === null ? [] : [reached.counterparty]),
  ]
  const handlesOf = (of: readonly ReviewerFact[]): readonly string[] =>
    of.flatMap(f => (isAnon(f) ? [] : [f.actorPersona!]))
  let personaTokens = tokensFor(
    [...handlesOf(facts), ...siblingPersonas.map(p => p.handle)],
    'P',
    draw,
  )
  const tenantOf = (f: ReviewerFact): string | null =>
    f.actorTenant ?? (f.actorPersona === null ? null : (tenantOfHandle.get(f.actorPersona) ?? null))
  const tenantOfPersona = (p: ReviewerPersona): string | null =>
    p.tenantRef ?? tenantOfHandle.get(p.handle) ?? null
  const tenantsOf = (of: readonly ReviewerFact[]): readonly string[] =>
    of.flatMap(f => tenantOf(f) ?? [])
  let tenantTokens = tokensFor(
    [
      ...tenantsOf(facts),
      ...siblingPersonas.flatMap(p => {
        const t = tenantOfPersona(p)
        return t === null ? [] : [t]
      }),
    ],
    'T',
    draw,
  )
  const partyFor = (handle: string | null, tenant: string | null): CaseParty => ({
    persona: handle === null ? 'anonymous' : personaTokens.get(handle)!,
    tenant: tenant === null ? 'none' : tenantTokens.get(tenant)!,
  })
  const partyOf = (f: ReviewerFact): CaseParty =>
    partyFor(isAnon(f) ? null : f.actorPersona, tenantOf(f))
  // A sibling party the claim already shows keeps its claim party; any other persona uses its configured tenant.
  const factOfHandle = new Map<string, ReviewerFact>()
  for (const f of facts)
    if (!isAnon(f) && !factOfHandle.has(f.actorPersona!)) factOfHandle.set(f.actorPersona!, f)
  const partyOfPersona = (p: ReviewerPersona): CaseParty => {
    const fact = factOfHandle.get(p.handle)
    return fact === undefined ? partyFor(p.handle, tenantOfPersona(p)) : partyOf(fact)
  }
  const forkOf = forkLabelsOf()
  const observedOf = (x: ObservedExchangeFact): CaseObservedExchange => ({
    party: partyOfPersona(x.persona),
    path: redact(x.path, secrets),
    status: x.status,
    fork: forkOf(x.universe),
  })
  const grants = new Set(reviewed.priorRunGrants)
  const slotOf = (id: string): ShownSlot =>
    grants.has(id) ? 'prior' : (slots.nameOf.get(id) ?? 'other')
  const byId = new Map(facts.map(f => [f.exchangeId, f]))
  const anchor = slots.anchor === null ? undefined : byId.get(slots.anchor)
  const actor = probe === undefined ? 'none' : partyOf(probe)
  const counterparty =
    anchor === undefined || probe === undefined || anchor.actorPersona === probe.actorPersona
      ? 'none'
      : partyOf(anchor)
  // Host exchange ids are replaced by step tokens (`x<n>`): an id can carry a fixture / persona label.
  // The recorded query selects the executed branch the attorney must weigh, so it stays on the projected path.
  const timeline: ProveTimelineRow[] = facts.map((f, i) => ({
    step: i + 1,
    exchangeId: `x${i + 1}`,
    method: f.method.toUpperCase(),
    path: redact(requestTargetOf(f), secrets),
    status: f.status,
    diverged: null,
  }))
  const typeOf = (contentType: string | null): string | null =>
    contentType === null ? null : redact(contentType, secrets)
  const headersOf = (headers: readonly RecordedHeader[]): readonly RecordedHeader[] =>
    headers.map(([name, value]) => [name, redactedUrlOf(value, secrets)])
  const recordedOf = (f: ReviewerFact) => ({
    party: partyOf(f),
    fork: forkOf(f.universe),
    status: f.status,
    request: redactedBodyOf(f.request, secrets, canaries),
    response: redactedBodyOf(f.response, secrets, canaries),
    requestContentType: typeOf(f.requestContentType),
    responseContentType: typeOf(f.responseContentType),
    requestReplayHeaders: headersOf(f.requestReplayHeaders),
    responseReplayHeaders: headersOf(f.responseReplayHeaders),
  })
  const rows = facts.map((f, i): CaseExchangeRow => {
    const slot = slotOf(f.exchangeId)
    const recorded = { step: i + 1, ...recordedOf(f) }
    return slot === 'prior' ? { ...recorded, slot, seq: f.seq } : { ...recorded, slot }
  })
  /** Asked for last: what the case file shows keeps its tokens, whatever is left out. */
  const omittedExchangesOf = (): readonly CaseOmittedExchange[] => {
    const omitted = inOrder(reviewed.omittedFacts)
    personaTokens = tokensFor(handlesOf(omitted), 'P', draw, personaTokens)
    tenantTokens = tokensFor(tenantsOf(omitted), 'T', draw, tenantTokens)
    return omitted.map((f, i) => ({
      ...{ exchangeId: `r${i + 1}`, seq: f.seq, method: f.method.toUpperCase() },
      afterStep: f.seq === null ? null : facts.filter(s => s.seq !== null && s.seq < f.seq!).length,
      target: redact(withOperationSuffix(requestTargetOf(f), f.opId), secrets),
      ...recordedOf(f),
    }))
  }
  const identityReadOf = (r: ReviewerIdentityRead): CaseIdentityRead => ({
    operation: `${r.method.toUpperCase()} ${redact(requestTargetOf(r), secrets)}`,
    fork: forkOf(r.universe),
    status: r.status,
    request: redactedBodyOf(r.request, secrets, canaries),
    response: redactedBodyOf(r.response, secrets, canaries),
    requestContentType: typeOf(r.requestContentType),
    responseContentType: typeOf(r.responseContentType),
  })
  const referencesOf = (references: readonly OwnerReference[]): readonly OwnerReference[] =>
    references.map(({ name, value }) => ({
      name: redact(name, secrets),
      value: redact(value, secrets),
    }))
  const executionStepOf = (id: string): CaseExecutionStep => {
    const at = facts.findIndex(f => f.exchangeId === id)
    if (at < 0) throw new Error('A witnessed stored execution names an exchange its capsule lacks.')
    return { exchangeId: `x${at + 1}`, party: partyOf(facts[at]!) }
  }
  const readAnswerOf = (id: string): CaseReadAnswer & { readonly party: CaseParty } => {
    const at = facts.findIndex(f => f.exchangeId === id)
    if (at < 0) throw new Error('A witnessed state change names an exchange its case file lacks.')
    return { exchangeId: `x${at + 1}`, status: facts[at]!.status, party: partyOf(facts[at]!) }
  }
  const answerOf = (id: string): CaseReadAnswer => {
    const { exchangeId, status } = readAnswerOf(id)
    return { exchangeId, status }
  }
  const authorityGainOf = (): DefenseCaseDoc['authorityGain'] => {
    const { authorityGain: gain } = reviewed
    if (gain === 'none') return 'none'
    const controlOf = (id: string): CaseReadAnswer | 'not_shown' =>
      byId.has(id) ? answerOf(id) : 'not_shown'
    const probe = readAnswerOf(gain.causeExchangeId).exchangeId
    if (gain.change === 'read_withdrawn') {
      const { party: reader, ...after } = readAnswerOf(gain.afterRefusedExchangeId)
      return {
        ...{ change: gain.change, probe, reader, after },
        before: answerOf(gain.beforeServedExchangeId),
        otherPrincipal: controlOf(gain.superiorServedExchangeId),
        sessionAlive: controlOf(gain.victimSessionAliveId),
      }
    }
    const { party, ...after } = readAnswerOf(gain.afterServedExchangeId)
    const { kind } = gain.grantee
    const grantee: CaseGrantee = kind === 'persona' ? { kind, party } : { kind }
    const opened = { probe, grantee, before: answerOf(gain.beforeRefusedExchangeId), after }
    switch (gain.change) {
      case 'read_opened':
        return {
          ...{ change: gain.change, ...opened },
          otherPrincipal: controlOf(gain.superiorServedExchangeId),
          anonymous: controlOf(gain.anonRefusedExchangeId),
        }
      case 'persisted_write_opened':
        return { change: gain.change, ...opened, persistence: gain.persistence }
      default:
        return assertNever(gain, 'AuthorityGain')
    }
  }
  const anonymousWriteOf = (): DefenseCaseDoc['anonymousWrite'] => {
    const { anonymousWrite: wrote } = reviewed
    if (wrote === null) return 'none'
    const { party: reader, ...before } = readAnswerOf(wrote.before)
    const { party: _same, ...after } = readAnswerOf(wrote.after)
    return { probe: readAnswerOf(wrote.probe).exchangeId, reader, before, after }
  }
  const credentialSignInOf = (): DefenseCaseDoc['credentialSignIn'] => {
    if (signedIn === null) return 'none'
    const { exchangeId, party } = readAnswerOf(signedIn.probe)
    return {
      probe: exchangeId,
      actor: party,
      target: partyOfPersona(signedIn.target),
      refusedWithoutWrite: answerOf(signedIn.refusedWithoutWrite),
      signIn: answerOf(signedIn.signIn),
      accountRead: answerOf(signedIn.accountRead),
      refusedAnonymousWrite: answerOf(signedIn.refusedAnonymousWrite),
      priorAccess: signedIn.priorAccess,
      ...(signedIn.valueFrom === 'answer' ? { valueFrom: 'answer' as const } : {}),
    }
  }
  const mintedCredentialOf = (): CaseMintedCredential => {
    if (minted === null) return 'none'
    const at = facts.findIndex(f => f.exchangeId === minted.mint)
    return {
      probe: readAnswerOf(minted.probe).exchangeId,
      mintExchangeId: at < 0 ? 'not_shown' : `x${at + 1}`,
      mintActor:
        minted.mintActor === null ? partyFor(null, null) : partyOfPersona(minted.mintActor),
      tokenClaims: minted.tokenClaims === null ? 'opaque' : redact(minted.tokenClaims, secrets),
    }
  }
  const gatedCredentialRowOf = (gated: GatedCredentialRefs | null): CaseGatedCredential =>
    gated === null
      ? 'none'
      : {
          probe: readAnswerOf(gated.probe).exchangeId,
          carrier: redact(gated.carrier, secrets),
          withoutValue: answerOf(gated.withoutValue),
          withOtherValue: answerOf(gated.withOtherValue),
        }
  const mintedReachOf = ({
    probe: issuer,
    carrier,
    read,
    control,
    counterparty: owner,
    ownAccountRead,
    changedRecord,
  }: MintedReachRefs): CaseMintedReach => {
    const { exchangeId, party } = readAnswerOf(issuer)
    return {
      ...{ probe: exchangeId, actor: party, carrier, read: answerOf(read) },
      refused: { ...answerOf(control.exchangeId), when: control.kind },
      counterparty: partyOfPersona(owner),
      ...(ownAccountRead === null ? {} : { ownAccountRead: answerOf(ownAccountRead) }),
      ...(changedRecord === null
        ? {}
        : {
            changedRecord: {
              before: answerOf(changedRecord.before),
              after: answerOf(changedRecord.after),
            },
          }),
    }
  }
  const { storedExecution: ran, crossSiteRedirect: turned } = reviewed
  const urlOf = (url: string): string => redactedUrlOf(url, secrets)
  const statedAt = facts.findIndex(f => f.exchangeId === preWrite?.exchangeId)
  const tokensOf = (ids: readonly string[]): readonly string[] => {
    const included = new Set(ids)
    return facts.flatMap((f, i) => (included.has(f.exchangeId) ? [`x${i + 1}`] : []))
  }
  // A multiplexed lead's route already ends in its `#<opId>`.
  const named = splitOperationSuffix(lead.pathTemplate).opId === reviewed.opId
  const opId = reviewed.opId === null || named ? '' : `#${reviewed.opId}`
  return {
    contract: contractOf(reviewed),
    operation: `${lead.method.toUpperCase()} ${lead.pathTemplate}${opId}`,
    actor,
    counterparty,
    timeline,
    exchanges: shuffled(rows, draw),
    observedDenials: shuffled(
      denials.map(({ d, outcome, refusedParty, scope }): CaseObservedDenial => ({
        ...(d.kind === 'redirect_denial'
          ? { outcome: 'redirected', location: redactedUrlOf(d.location, secrets) }
          : { outcome: outcome === 'not_found' ? 'not_found' : 'refused' }),
        refusedParty,
        scope,
        operation: `${d.method.toUpperCase()} ${redact(d.routeTemplate, secrets)}`,
        refused: observedOf(d.refused),
        served: d.kind === 'unpaired_denial' ? 'none' : observedOf(d.served),
      })),
      draw,
    ),
    actorIdentity: shuffled(identityReads.map(identityReadOf), draw),
    ownerIdentity: shuffled(
      ownerIdentity.flatMap(({ persona, relation, references, reads }) => {
        const owner = {
          ...{ party: partyOfPersona(persona), references: referencesOf(references) },
          ...(relation === 'none_recorded' ? { relationToProbedObject: relation } : {}),
        }
        return reads.map((r): CaseOwnerIdentityRead => ({ ...owner, ...identityReadOf(r) }))
      }),
      draw,
    ),
    preWriteOwner:
      preWrite === null || statedAt < 0
        ? 'none'
        : {
            exchangeId: `x${statedAt + 1}`,
            references: referencesOf(preWrite.references),
            actor: preWrite.actor,
          },
    actorOrder: {
      above: shuffled(rank.above.map(partyOfPersona), draw),
      below: shuffled(rank.below.map(partyOfPersona), draw),
    },
    suspectedGrants: tokensOf(reviewed.suspectedGrants),
    presentedValueSources: tokensOf(reviewed.presentedValueSources),
    authorityGain: authorityGainOf(),
    acceptedWrite:
      reviewed.acceptedWrite === 'none' ? 'none' : answerOf(reviewed.acceptedWrite.probeExchangeId),
    storedExecution:
      ran === null
        ? 'none'
        : {
            write: executionStepOf(ran.write),
            view: executionStepOf(ran.probe),
            control: executionStepOf(ran.control).exchangeId,
          },
    anonymousWrite: anonymousWriteOf(),
    delivery:
      delivery === 'none'
        ? 'none'
        : {
            probe: readAnswerOf(delivery.causeExchangeId).exchangeId,
            plane: delivery.plane,
            link: delivery.link,
          },
    vaultMatch:
      credentialOwners.length === 0
        ? 'none'
        : {
            probe: readAnswerOf(slots.probe).exchangeId,
            owners: shuffled(credentialOwners.map(partyOfPersona), draw),
          },
    credentialSignIn: credentialSignInOf(),
    mintedCredential: mintedCredentialOf(),
    gatedCredential: gatedCredentialRowOf(reviewed.gatedCredential),
    ...(reached === null ? {} : { mintedReach: mintedReachOf(reached) }),
    ...(turned === null ? {} : { crossSiteRedirect: renamedRedirectOf(turned, answerOf, urlOf) }),
    ...(reviewed.unfetchedListing === null
      ? {}
      : { unfetchedListing: redact(reviewed.unfetchedListing, secrets) }),
    hostMints: canaries,
    siblingSpans: NO_SIBLING_SPANS,
    ...omittedCatalogOf(omittedExchangesOf()),
  }
}
