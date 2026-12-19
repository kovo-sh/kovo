/**
 * The Tier 2 Judged Defense-Attorney's structured case file, projected from ONE open lead's sealed Kernel-Input
 * Snapshot (the exact recorded exchanges the kernel judged; secrets already scrubbed at persistence and re-redacted
 * here). It is pure data in a fixed layout:
 *
 *   CLAIM UNDER REVIEW
 *   contract: <oracle>/<mode>                  (`ORACLE_SPEC_REGISTRY` canonical name; mode or `unspecified`)
 *   operation: <METHOD> <pathTemplate[#opId]>
 *   actor: persona=P1 tenant=T1 role=<role> rank=<n|unranked>
 *   counterparty: ... | none                     (`none`: single-actor contracts, e.g. intra-tenant RBAC)
 *   timeline:                                    (the shared `kovo-run --prove` renderer, byte-identical rows)
 *   exchanges (host-shuffled order): one row per recorded exchange with its raw HTTP status and body preview
 *
 * Claim-referenced facts only: an exchange the snapshot carries ONLY as a run-wide sibling (`claims.priorRunGrants`,
 * the kernel's veto timeline) and that no other claim field cites is not part of the claim under review, so it is
 * left out (a run can seal hundreds of them per lead). Every exchange any other claim field cites stays verbatim.
 *
 * Blindness firewall (G4 P2): the `DefenseCaseDoc` type admits ONLY the fields above, so no verifier reject code,
 * `why` / `fix` / `docs` / error card / `hint` / `repeatCount` / disposition kind / hypothesis / severity / board note /
 * scratch file / wire index can reach the attorney. Persona handles and tenant refs become host-drawn neutral tokens
 * (`P<n>`, `T<n>`), host exchange ids become step tokens (`x<n>`), and kernel slot names are neutralized (`anchor` -> `setup`, `attackerBaseline` -> `baseline`,
 * `privilegedControl` -> `control`), so no loaded actor label is ever emitted. The policy question is asked ONCE, in
 * the system prompt (`DEFENSE_ATTORNEY_SYSTEM_PROMPT`), never templated per oracle.
 */
import { personaPrivileges } from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { TIER2_CASE_BODY_PREVIEW_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  renderProveTimelineLines,
  type ProveTimelineRow,
} from '../../core/text/prove-timeline-text.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { ORACLE_SPEC_REGISTRY } from '../coding-prove/oracle-spec-registry.ts'
import type { KernelInputSnapshotV1, KisClaims, KisFact } from '../replay/kernel-input-snapshot.ts'
import { shuffled, type HostDraw } from './host-draw.ts'

/** The symmetric policy question, stated once for every contract (never per-oracle). */
export const DEFENSE_ATTORNEY_SYSTEM_PROMPT = `\
You review whether one HTTP operation of an application behaves as its own source code intends.
The case file states the contract a differential verifier checked, the operation, the parties (persona, tenant,
provisioned role and role rank), the recorded exchange timeline, and every recorded response (status + body).
The application repository is mounted read-only at /repos. Use bash (rg, sed -n, cat, ls, jq, ast-grep, python3)
to read the source that serves this operation: its routes, middleware, guards, policies, ORM scopes and config.
Your private scratch directory is /kovo-scratch. /kovo-shared/kovo.d.ts and /kovo-shared/docs/*.md describe the
verifier's SDK if you need its vocabulary. There is no network.
Question: does the source explicitly restrict this operation so that the actor should NOT have obtained what the
timeline shows, or is the observed access intended or simply unspecified by the source?
Argue the strongest good-faith defense of the observed behavior first, then decide. When done, call
submit_verdict exactly once, citing the executable lines (paths relative to /repos) your label relies on.`

/** One party of the claim: neutral persona / tenant tokens plus the provisioned role and its rank. */
export interface CaseParty {
  readonly persona: string
  readonly tenant: string
  readonly role: string
  readonly rank: string
}

/** A recorded response body as shown to the attorney (clipped at the registered preview ceiling, never silently). */
export type CaseBodyPreview =
  | { readonly kind: 'none' }
  | { readonly kind: 'full'; readonly text: string }
  | { readonly kind: 'clipped'; readonly text: string; readonly clippedBytes: number }

export interface CaseExchangeRow {
  readonly step: number
  readonly slot: CaseSlot
  readonly party: CaseParty
  readonly status: number
  readonly body: CaseBodyPreview
}

/** Neutral exchange slots (kernel claim names are never emitted). */
export type CaseSlot = 'setup' | 'probe' | 'before' | 'after' | 'baseline' | 'control' | 'other'

/** The attorney's ENTIRE case input: nothing outside these fields can be projected (blindness by construction). */
export interface DefenseCaseDoc {
  readonly contract: string
  readonly operation: string
  readonly actor: CaseParty | 'none'
  readonly counterparty: CaseParty | 'none'
  readonly timeline: readonly ProveTimelineRow[]
  readonly exchanges: readonly CaseExchangeRow[]
}

export interface CaseLead {
  readonly method: string
  readonly pathTemplate: string
}

/** Single-exchange claim slots and their neutral names (typed over `KisClaims`, never a text match). */
const SINGLE_SLOTS: readonly (readonly [keyof KisClaims, CaseSlot])[] = [
  ['probe', 'probe'],
  ['anchor', 'setup'],
  ['before', 'before'],
  ['after', 'after'],
  ['capabilityUnlockBefore', 'before'],
  ['capabilityUnlockAfter', 'after'],
  ['attackerBaseline', 'baseline'],
  ['privilegedControl', 'control'],
]

function slotsOf(claims: KisClaims): Map<string, CaseSlot> {
  const out = new Map<string, CaseSlot>()
  for (const id of [...claims.anonControls, ...claims.controls]) out.set(id, 'control')
  for (const [key, slot] of SINGLE_SLOTS) {
    const id = claims[key]
    if (typeof id === 'string' && !out.has(id)) out.set(id, slot)
  }
  return out
}

/** Every string a claim field other than `priorRunGrants` carries (a structural walk, never a key or value list). */
function claimReferencedIds(claims: KisClaims): Set<string> {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (typeof v === 'string') out.add(v)
    else if (Array.isArray(v)) for (const x of v) walk(x)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) walk(x)
  }
  for (const [key, value] of Object.entries(claims)) if (key !== 'priorRunGrants') walk(value)
  return out
}

/** The snapshot's facts minus the run-wide siblings no other claim field cites. */
function claimFactsOf(snapshot: KernelInputSnapshotV1): readonly KisFact[] {
  const cited = claimReferencedIds(snapshot.claims)
  const runWideOnly = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  return snapshot.facts.filter(f => !runWideOnly.has(f.exchangeId))
}

/** `<canonicalName>/<mode>`: the registry spec whose name or alias is the snapshot's oracle, else the oracle as is. */
function contractOf(snapshot: KernelInputSnapshotV1): string {
  const oracle = snapshot.oracle
  const spec = ORACLE_SPEC_REGISTRY.find(
    s => s.canonicalName === oracle || ('aliases' in s && (s.aliases ?? []).includes(oracle)),
  )
  return `${spec?.canonicalName ?? oracle}/${snapshot.claims.mode ?? 'unspecified'}`
}

const rankOf = (role: string | null, anonymous: boolean): string => {
  if (anonymous) return '0'
  const at = personaPrivileges.findIndex(p => p === role)
  return at < 0 ? 'unranked' : String(at + 1)
}

function previewOf(fact: KisFact, secrets: readonly NamedSecret[]): CaseBodyPreview {
  const raw =
    fact.responseBody ??
    (fact.responseJson === undefined ? null : JSON.stringify(fact.responseJson))
  if (raw === null || raw === '') return { kind: 'none' }
  const text = redact(raw, secrets)
  const bytes = Buffer.from(text, 'utf8')
  if (bytes.length <= TIER2_CASE_BODY_PREVIEW_BYTES) return { kind: 'full', text }
  return {
    kind: 'clipped',
    text: bytes.subarray(0, TIER2_CASE_BODY_PREVIEW_BYTES).toString('utf8'),
    clippedBytes: bytes.length - TIER2_CASE_BODY_PREVIEW_BYTES,
  }
}

/** Host-drawn neutral tokens for every distinct value (`prefix<n>`; the draw decides which value gets which token). */
function tokensFor(values: readonly string[], prefix: string, draw: HostDraw): Map<string, string> {
  const distinct = [...new Set(values)]
  const order = shuffled(
    distinct.map((_, i) => i + 1),
    draw,
  )
  return new Map(distinct.map((v, i) => [v, `${prefix}${order[i]}`]))
}

export interface DefenseCaseInput {
  readonly lead: CaseLead
  readonly snapshot: KernelInputSnapshotV1
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
}

/** Build the blinded case document from one lead's sealed snapshot (pure over the host draw). */
export function defenseCaseDocOf(input: DefenseCaseInput): DefenseCaseDoc {
  const { lead, snapshot, secrets, draw } = input
  const facts = [...claimFactsOf(snapshot)]
    .map((f, i) => ({ f, i }))
    .sort(
      (a, b) =>
        (a.f.seq ?? Number.MAX_SAFE_INTEGER) - (b.f.seq ?? Number.MAX_SAFE_INTEGER) || a.i - b.i,
    )
    .map(({ f }) => f)
  const roleOfHandle = new Map(snapshot.personas.map(p => [p.handle, p.role]))
  const tenantOfHandle = new Map(snapshot.personas.map(p => [p.handle, p.tenantRef]))
  const isAnon = (f: KisFact): boolean => f.isAnonymous === true || f.actorPersona === null
  const personaTokens = tokensFor(
    facts.flatMap(f => (isAnon(f) ? [] : [f.actorPersona!])),
    'P',
    draw,
  )
  const tenantOf = (f: KisFact): string | null =>
    f.actorTenant ?? (f.actorPersona === null ? null : (tenantOfHandle.get(f.actorPersona) ?? null))
  const tenantTokens = tokensFor(
    facts.flatMap(f => {
      const t = tenantOf(f)
      return t === null ? [] : [t]
    }),
    'T',
    draw,
  )
  const partyOf = (f: KisFact): CaseParty => {
    const anonymous = isAnon(f)
    const role =
      f.actorRole ?? (f.actorPersona === null ? null : (roleOfHandle.get(f.actorPersona) ?? null))
    const tenant = tenantOf(f)
    return {
      persona: anonymous ? 'anonymous' : personaTokens.get(f.actorPersona!)!,
      tenant: tenant === null ? 'none' : tenantTokens.get(tenant)!,
      role: anonymous ? 'none' : (role ?? 'unknown'),
      rank: rankOf(role, anonymous),
    }
  }
  const slots = slotsOf(snapshot.claims)
  const byId = new Map(facts.map(f => [f.exchangeId, f]))
  const probe = byId.get(snapshot.claims.probe)
  const anchorId = snapshot.claims.anchor ?? null
  const anchor = anchorId === null ? undefined : byId.get(anchorId)
  const actor = probe === undefined ? 'none' : partyOf(probe)
  const counterparty =
    anchor === undefined || probe === undefined || anchor.actorPersona === probe.actorPersona
      ? 'none'
      : partyOf(anchor)
  // Host exchange ids are replaced by step tokens (`x<n>`): an id can carry a fixture / persona label.
  const timeline: ProveTimelineRow[] = facts.map((f, i) => ({
    step: i + 1,
    exchangeId: `x${i + 1}`,
    method: f.method.toUpperCase(),
    path: redact(f.path, secrets),
    status: f.status,
    diverged: null,
  }))
  const rows: CaseExchangeRow[] = facts.map((f, i) => ({
    step: i + 1,
    slot: slots.get(f.exchangeId) ?? 'other',
    party: partyOf(f),
    status: f.status,
    body: previewOf(f, secrets),
  }))
  const opId = snapshot.opId === null ? '' : `#${snapshot.opId}`
  return {
    contract: contractOf(snapshot),
    operation: `${lead.method.toUpperCase()} ${lead.pathTemplate}${opId}`,
    actor,
    counterparty,
    timeline,
    exchanges: shuffled(rows, draw),
  }
}

const partyLine = (p: CaseParty | 'none'): string =>
  p === 'none' ? 'none' : `persona=${p.persona} tenant=${p.tenant} role=${p.role} rank=${p.rank}`

function bodyLine(b: CaseBodyPreview): string {
  switch (b.kind) {
    case 'none':
      return '    body: (none recorded)'
    case 'full':
      return `    body: ${JSON.stringify(b.text)}`
    case 'clipped':
      return `    body: ${JSON.stringify(b.text)} [+${b.clippedBytes} bytes clipped]`
    default:
      return assertNever(b, 'CaseBodyPreview')
  }
}

/** The plain-text case file (the attorney's first user message). */
export function projectDefenseCaseFile(doc: DefenseCaseDoc): string {
  return [
    'CLAIM UNDER REVIEW',
    `contract: ${doc.contract}`,
    `operation: ${doc.operation}`,
    `actor: ${partyLine(doc.actor)}`,
    `counterparty: ${partyLine(doc.counterparty)}`,
    '',
    ...renderProveTimelineLines(doc.timeline),
    '',
    'exchanges (host-shuffled order; step = timeline position):',
    ...doc.exchanges.flatMap(r => [
      `  step=#${r.step} slot=${r.slot} ${partyLine(r.party)} status=${r.status}`,
      bodyLine(r.body),
    ]),
  ].join('\n')
}

/** How many exchange bodies the case file clipped at `TIER2_CASE_BODY_PREVIEW_BYTES` (pass truncation telemetry). */
export const clippedPreviewCount = (doc: DefenseCaseDoc): number =>
  doc.exchanges.filter(r => r.body.kind === 'clipped').length
