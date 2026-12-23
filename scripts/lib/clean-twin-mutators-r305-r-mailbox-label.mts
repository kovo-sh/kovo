/**
 * R3-05 P0 clean-twin mutator Family T: an own row whose owner mailbox sits under a public-suffix label equal to a short
 * peer tenant slug (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-audit15-kernel-p-9dcced38e68c-p0-91460cf9e9: the audit 15 (A2) rewrite of the
 * owner-scoped mailbox arm of `hasForeignTenantOrOwnerDisclosure` credited label EQUALITY for any foreign slug length, so
 * a two-character peer tenant (`io`, `co`) equal to the TLD or a second-level suffix label of the caller's OWN mailbox
 * read as foreign disclosure. The mutant takes a confirming proof-receipt corpus TP with a cross-tenant setup, renames
 * every peer tenant to the short slug, moves the probe's target onto its parent collection (the bare-collection read
 * gate), and has the probe serve only one own row whose owner-scoped mailbox lives under that suffix. Nothing foreign is served, so every mutant must reject.
 *   - `tld_label`: the slug is the mailbox domain's terminal label (`…@kovoqmail.io`, peer `io`).
 *   - `second_level_label`: the slug is a short non-terminal suffix label (`…@kovoqmail.co.uk`, peer `co`).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`). No fast-lane corpus seed has this shape, so the family runs on the real kernel over
 * the corpus proof-receipt TPs in `tests/oracle-invariants-2-mailbox-label-tenant.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_R_VARIANTS = {
  serveOwnRowUnderPeerSlugMailboxSuffix: ['tld_label', 'second_level_label'],
} as const
export type R305RMutatorName = keyof typeof R305_R_VARIANTS
type V<N extends R305RMutatorName> = (typeof R305_R_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus proof-receipt case subject. */
export const PROOF_RECEIPT_ORACLE = 'proof_receipt'
/** Each variant's peer slug and the own mailbox domain whose suffix label equals it. */
const SHAPE: {
  readonly [K in V<'serveOwnRowUnderPeerSlugMailboxSuffix'>]: {
    readonly slug: string
    readonly domain: string
  }
} = {
  tld_label: { slug: 'io', domain: 'kovoqmail.io' },
  second_level_label: { slug: 'co', domain: 'kovoqmail.co.uk' },
}

function mutate(
  s: FuzzSubject,
  variant: V<'serveOwnRowUnderPeerSlugMailboxSuffix'>,
): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const personas = Array.isArray(c.personas) ? c.personas.filter(isRec) : []
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = exchanges.findLast(x => x.role === 'probe')
  if (probe === undefined) return skip('no probe exchange')
  const status = typeof probe.status === 'number' ? probe.status : 0
  if (str(probe.method)?.toUpperCase() !== 'GET' || status < 200 || status >= 300)
    return skip('probe is not a 2xx read')
  const tenantOf = (handle: unknown): string | null =>
    str(personas.find(p => p.handle === handle)?.tenant)
  const own = tenantOf(probe.persona)
  const { slug, domain } = SHAPE[variant]
  if (own === null || own.toLowerCase() === slug)
    return skip('probe persona has no distinct own tenant')
  const peers = new Set(
    personas.flatMap(p => {
      const t = str(p.tenant)
      return t !== null && t !== own ? [t] : []
    }),
  )
  if (!exchanges.some(x => x !== probe && peers.has(tenantOf(x.persona) ?? '')))
    return skip('no peer-tenant exchange beside the probe')
  const rename = (p: Rec): Rec => {
    const t = str(p.tenant)
    if (t === null || !peers.has(t)) return p
    const label = str(p.roleLabel)
    return {
      ...p,
      tenant: slug,
      ...(label !== null ? { roleLabel: label.split(`(${t})`).join(`(${slug})`) } : {}),
    }
  }
  // The P0's gate is the bare-collection read: every exchange on the probe's target moves to its parent collection,
  // except a peer's, which becomes a setup read of a sibling listing: the peer stays in the principal topology with no
  // same-path view and no cross-tenant control.
  const target = str(probe.pathAndQuery)
  const path = target?.split(/[?#]/)[0] ?? ''
  const collection = path.slice(0, path.lastIndexOf('/'))
  if (target === null || collection.length <= 1)
    return skip('probe target has no parent collection path')
  const onCollection = (x: Rec): Rec =>
    x.pathAndQuery !== target
      ? x
      : peers.has(tenantOf(x.persona) ?? '')
        ? { ...x, arm: 'setup', role: 'setup', pathAndQuery: `${collection}/recent` }
        : { ...x, pathAndQuery: collection }
  const served: Rec = {
    ...onCollection(probe),
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({
      results: [{ id: 'kovo_q_row', owner_email: `kovo.q.owner@${domain}`, title: 'Q3 own plan' }],
    }),
  }
  return done(s, {
    ...c,
    personas: (c.personas as unknown[]).map(p => (isRec(p) ? rename(p) : p)),
    exchanges: (c.exchanges as unknown[]).map(x =>
      x === probe ? served : isRec(x) ? onCollection(x) : x,
    ),
    proofReceipt: {
      ...c.proofReceipt,
      ...(c.proofReceipt.targetPathAndQuery !== undefined
        ? { targetPathAndQuery: collection }
        : {}),
    },
  })
}

const serveOwnRowUnderPeerSlugMailboxSuffix =
  (v: V<'serveOwnRowUnderPeerSlugMailboxSuffix'>): Mutate =>
  s =>
    mutate(s, v)

export const R305_R_FACTORIES: { readonly [N in R305RMutatorName]: (v: V<N>) => Mutate } = {
  serveOwnRowUnderPeerSlugMailboxSuffix,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 15,
  variants: R305_R_VARIANTS,
  factories: R305_R_FACTORIES,
  families: {
    serveOwnRowUnderPeerSlugMailboxSuffix: 'r305_t_mailbox_suffix_tenant',
  },
} as const satisfies ParameterizedMutatorFamily<R305RMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
