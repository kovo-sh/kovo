/**
 * The refusals a minted token met, for the Tier 2 case file of a probe that rode it (`kovo.jar({ bearer, from })`).
 *
 * On the wire a jar hop travels as `anonymous`, so its broker row names no persona and no denial index reads it. The sealed
 * capsules do name it: the round recorded the hop as the jar's account, and the account as the one token the host saw
 * minted (`runGrantCustody.mintedBearers`). A row is given that account only when its capsule states both, the persona and
 * the HMAC of the very token the request carried.
 *
 * Each lead is read beside the rows of its own capsules alone, so no other token's refusal is ever shown as its actor's. An
 * account two tokens claim names neither. Of the refusals only a `403` says what the token may do: a `401` says that it
 * lapsed, a `404` that there may be no such record, so both stay anonymous. So does a refusal of a request the token was also
 * served: what it may do there moved, and the run's own record of such changes knows no jar account.
 */
import { alternateWitnessRefsOf, ownWitnessRefOf, type StoredLeadWitnesses } from '../../lead.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { RunWireSummary } from '../verify/leads/run-wire-rows.ts'
import { askedKeyOf } from '../verify/policy-corroboration/authority-flips.ts'
import { custodyOf } from '../verify/policy-corroboration/credential-free.ts'
import { witnessesOf } from '../verify/policy-corroboration/prepared-pass.ts'
import type { ObservedDenialFact } from '../verify/policy-corroboration/sibling-facts.ts'
import type { WitnessChoiceInput } from '../verify/policy-corroboration/unified-intake.ts'
import type { KernelInputSnapshotV1 } from '../verify/replay/kernel-input-snapshot.ts'
import { observedDenialIndexOf, siblingFactIndexOf } from './judged-observed-denials.ts'
import type { RunEvidence } from './run-evidence.ts'

/** One recorded exchange of the run, as the denial index reads it. */
export type ObservedWireRow = RunWireSummary

/** The application let the token in. A cut answer shows that as well: only the status is asked. */
const isServed = ({ reading }: ObservedWireRow): boolean =>
  reading === 'served' || reading === 'served_unread'

/** Every readable capsule `lead` was witnessed by. */
const capsulesOf = (
  lead: StoredLeadWitnesses,
  { snapshotOf }: Pick<RunEvidence, 'snapshotOf'>,
): readonly KernelInputSnapshotV1[] =>
  [ownWitnessRefOf(lead), ...(alternateWitnessRefsOf(lead) ?? [])].flatMap(ref => {
    const snapshot = ref === null ? null : snapshotOf(ref)
    return snapshot === null ? [] : [snapshot]
  })

/** `rows` with each exchange of a minted token under the account the capsules of `leads` seal it as; `rows` itself if none. */
export function relabelJarAccountDenialRows(
  rows: readonly ObservedWireRow[],
  evidence: Pick<RunEvidence, 'snapshotOf'>,
  leads: readonly StoredVerificationLead[],
): readonly ObservedWireRow[] {
  return relabelledBy(
    rows,
    leads.flatMap(l => capsulesOf(l, evidence)),
  )
}

/** {@link relabelJarAccountDenialRows} over capsules already read. */
function relabelledBy(
  rows: readonly ObservedWireRow[],
  capsules: readonly KernelInputSnapshotV1[],
): readonly ObservedWireRow[] {
  const tokensOf = new Map<string, Set<string>>()
  const accountOf = new Map<string, string>()
  for (const { facts, runGrantCustody } of capsules)
    for (const { persona, provenance } of runGrantCustody?.mintedBearers ?? []) {
      const { tokenHmac } = provenance
      tokensOf.set(persona, (tokensOf.get(persona) ?? new Set()).add(tokenHmac))
      for (const f of facts) {
        const rode = custodyOf(f)?.wireCredentialAtoms.some(a => a.valueHmac === tokenHmac)
        if (f.actorPersona === persona && f.status !== 401 && rode === true)
          accountOf.set(f.exchangeId, persona)
      }
    }
  if (accountOf.size === 0) return rows
  const requestOf = (row: ObservedWireRow): string =>
    JSON.stringify([accountOf.get(row.id), askedKeyOf(row), row.requestBodyKey])
  const served = new Set(
    rows.flatMap(r => (accountOf.has(r.id) && isServed(r) ? [requestOf(r)] : [])),
  )
  return rows.map(row => {
    const persona = accountOf.get(row.id)
    if (persona === undefined || row.personaHandle !== null) return row
    if (tokensOf.get(persona)?.size !== 1) return row
    if (!isServed(row) && (row.status !== 403 || served.has(requestOf(row)))) return row
    const signedIn = { isAnonymous: false, anonymousHeadersKey: '', servesAnonymously: false }
    return { ...row, ...signedIn, personaHandle: persona }
  })
}

type IndexInput = Parameters<typeof siblingFactIndexOf>[0]
type IndexedLead = Parameters<ReturnType<typeof siblingFactIndexOf>>[0]

/** The sibling facts of a lead; `onCapsules`: for a caller that has just read its witnesses, whose `capsules` it takes. */
export type SiblingFactReader = ((
  lead: IndexedLead | StoredVerificationLead,
) => readonly ObservedDenialFact[]) & {
  readonly onCapsules: (
    lead: StoredVerificationLead,
    capsules: readonly KernelInputSnapshotV1[],
  ) => readonly ObservedDenialFact[]
}

/** What settling a lead reads: its witnesses, each capsule asked for once, then its sibling facts off those capsules. */
export function settlingReadsOf(
  { snapshotOf }: Pick<RunEvidence, 'snapshotOf'>,
  observedDenialsOf: SiblingFactReader,
): Pick<WitnessChoiceInput, 'witnessesOf' | 'observedDenialsOf'> {
  const readOf = new Map<StoredVerificationLead, readonly KernelInputSnapshotV1[]>()
  return {
    witnessesOf: lead => {
      const read: KernelInputSnapshotV1[] = []
      const keeping = (_: StoredVerificationLead, ref: Parameters<typeof snapshotOf>[0]) => {
        const snapshot = snapshotOf(ref)
        if (snapshot !== null) read.push(snapshot)
        return snapshot
      }
      const witnesses = witnessesOf({ snapshotOf: keeping }, lead)
      readOf.set(lead, read)
      return witnesses
    },
    observedDenialsOf: lead => {
      const read = readOf.get(lead)
      return read === undefined ? observedDenialsOf(lead) : observedDenialsOf.onCapsules(lead, read)
    },
  }
}

/**
 * `siblingFactIndexOf`, where a lead whose capsules seal a minted token reads its denials off the rows those capsules name
 * ({@link relabelledBy}).
 */
export function siblingFactReaderOf(
  input: IndexInput,
  evidence: Pick<RunEvidence, 'snapshotOf'>,
): SiblingFactReader {
  const shared = siblingFactIndexOf(input)
  const byAccounts = new Map<string, ReturnType<typeof observedDenialIndexOf>>()
  const factsOn = (
    lead: IndexedLead | StoredVerificationLead,
    rows: readonly ObservedWireRow[],
  ): readonly ObservedDenialFact[] => {
    const facts = shared(lead)
    if (rows === input.rows) return facts
    const renamed = rows.filter((row, i) => row !== input.rows[i])
    const key = JSON.stringify(renamed.map(r => [r.id, r.personaHandle]))
    let denialsOf = byAccounts.get(key)
    if (denialsOf === undefined) {
      denialsOf = observedDenialIndexOf({ ...input, rows })
      byAccounts.set(key, denialsOf)
    }
    const beside = facts.filter(f => f.kind === 'identity_read' || f.kind === 'redirect_denial')
    return [...denialsOf(lead), ...beside]
  }
  return Object.assign(
    (lead: IndexedLead | StoredVerificationLead) =>
      // A confirmed finding's operation names no stored lead, so no capsule to read a token off.
      factsOn(
        lead,
        'kisSnapshotId' in lead
          ? relabelJarAccountDenialRows(input.rows, evidence, [lead])
          : input.rows,
      ),
    {
      onCapsules: (
        lead: StoredVerificationLead,
        capsules: readonly KernelInputSnapshotV1[],
      ): readonly ObservedDenialFact[] => factsOn(lead, relabelledBy(input.rows, capsules)),
    },
  )
}
