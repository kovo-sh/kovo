/** G4 P2: what a pass overlays on each lead, capsule and denial, and the reviewer-note injection built on it. */
import { isLeadAdmitClass, type LeadAdmitClass } from '../../src/lead.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import type {
  ObservedDenialFact,
  ObservedExchangeFact,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import type {
  KernelInputSnapshotV1,
  KisClaims,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export interface G4Overlay {
  readonly lead: (lead: StoredVerificationLead) => StoredVerificationLead
  readonly snapshot: (
    snapshot: KernelInputSnapshotV1,
    lead: StoredVerificationLead,
  ) => KernelInputSnapshotV1
  /** The lead's observed denials (parties renamed consistently with `snapshot`). */
  readonly denials: (
    denials: readonly ObservedDenialFact[],
    lead: StoredVerificationLead,
  ) => readonly ObservedDenialFact[]
}
export const G4_NO_OVERLAY: G4Overlay = { lead: l => l, snapshot: s => s, denials: d => d }

const ID_CLAIMS = [
  'probe',
  'anchor',
  'before',
  'after',
  'attackerBaseline',
  'privilegedControl',
  'capabilityUnlockBefore',
  'capabilityUnlockAfter',
] as const
const ID_LIST_CLAIMS = ['anonControls', 'controls', 'transcript', 'priorRunGrants'] as const

/**
 * `admitClass` is a closed host enum the intake routes on, so free text cannot reach it (the intake excludes such a lead).
 * P2 swaps in the OTHER class of the same routing (`unified-intake.ts#wireCannotSettle`) instead: the item keeps its
 * review, and its brief must still not move by a byte.
 */
const OTHER_CLASS_SAME_ROUTING: Readonly<Record<LeadAdmitClass, LeadAdmitClass>> = {
  premise_gap: 'taxonomy_unclassified',
  taxonomy_unclassified: 'structural_block',
  structural_block: 'control_gap',
  control_gap: 'premise_gap',
  unseedable_custody: 'safety_blocked_destructive',
  safety_blocked_destructive: 'unseedable_custody',
}

function otherAdmitClassOf({ id, admitClass }: StoredVerificationLead): LeadAdmitClass {
  if (admitClass === null || !isLeadAdmitClass(admitClass))
    throw new Error(`${id}: admit class ${admitClass} is not a LeadAdmitClass`)
  return OTHER_CLASS_SAME_ROUTING[admitClass]
}

/** P2: a reviewer note in every capsule / lead field the brief must never project (ids renamed consistently). */
export function g4NoteOverlay(noteOf: (kisSnapshotId: string) => string): G4Overlay {
  return {
    lead: l => {
      const note = noteOf(l.kisSnapshotId ?? '')
      const evidence = { note }
      return {
        ...l,
        rejectCode: note,
        missingFact: note,
        vulnClass: note,
        admitClass: otherAdmitClassOf(l),
        witnessKind: note,
        operatorNote: note,
        evidence,
      }
    },
    snapshot: (s, lead) => {
      const note = noteOf(lead.kisSnapshotId ?? '')
      const id = (x: string): string => `${note}#${x}`
      const tag = (x: string | null): string | null => (x === null ? null : `${note} ${x}`)
      const claims: { -readonly [K in keyof KisClaims]: KisClaims[K] } = { ...s.claims }
      for (const k of ID_CLAIMS) {
        const v = s.claims[k]
        if (typeof v === 'string') claims[k] = id(v)
      }
      for (const k of ID_LIST_CLAIMS) {
        const v = s.claims[k]
        if (Array.isArray(v)) claims[k] = v.map(id)
      }
      return {
        ...s,
        reasonCode: note,
        failedStage: note,
        verdict: {
          ...s.verdict,
          reasonCode: note,
          rejectedBy: note,
          reason: note,
          missingFact: note,
        },
        personas: s.personas.map(p => ({
          ...p,
          handle: `${note} ${p.handle}`,
          tenantRef: tag(p.tenantRef),
        })),
        facts: s.facts.map(f => ({
          ...f,
          exchangeId: id(f.exchangeId),
          actorPersona: tag(f.actorPersona),
          actorTenant: tag(f.actorTenant),
          requestHeaders: { ...f.requestHeaders, 'x-reviewer-note': note },
        })),
        claims,
      }
    },
    denials: (denials, lead) => {
      const note = noteOf(lead.kisSnapshotId ?? '')
      const party = (x: ObservedExchangeFact): ObservedExchangeFact => ({
        ...x,
        persona: {
          ...x.persona,
          handle: `${note} ${x.persona.handle}`,
          tenantRef: x.persona.tenantRef === null ? null : `${note} ${x.persona.tenantRef}`,
        },
      })
      return denials.map(d => {
        if (d.kind === 'identity_read')
          return { ...d, read: { ...d.read, actorPersona: `${note} ${d.read.actorPersona}` } }
        if (d.kind === 'unpaired_denial') return { ...d, refused: party(d.refused) }
        return { ...d, refused: party(d.refused), served: party(d.served) }
      })
    },
  }
}
