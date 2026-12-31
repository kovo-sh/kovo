/**
 * R3-05 P0 clean-twin mutator family: a `browser_exec` round whose executing document load carried a credential header
 * other than `Cookie` (pure, deterministic, no I/O).
 *
 * Distilled from a Tier 1 false positive: the broker added a persona's bearer token to the document loads of its browser,
 * so an API answer no victim's browser can open rendered and ran. A browser sends only cookies with a document, so each
 * mutant of a confirming capsule must reject. Variants name where the sealed load shows the header:
 * `attested_authorization` and `attested_custom_header` (the broker's attested names), `custody_header_atom` (the
 * wire-auth custody alone), `raw_authorization` (the recorded request headers alone).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DOC_AUTH_VARIANTS = {
  authHeaderOnExecutingDocument: [
    'attested_authorization',
    'attested_custom_header',
    'custody_header_atom',
    'raw_authorization',
  ],
} as const
type Name = keyof typeof R305_DOC_AUTH_VARIANTS
type V = (typeof R305_DOC_AUTH_VARIANTS)[Name][number]
type Mutate = (s: FuzzSubject) => MutationResult

const attested = (ex: Rec, name: string): Rec => ({
  ...ex,
  attestedAuthHeaders: [name],
  requestHeaders: { ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}), [name]: '[redacted]' },
})

function withHeaderAtom(ex: Rec): Rec {
  const plane = isRec(ex.wireAuthCustody) ? ex.wireAuthCustody : {}
  const custody = isRec(plane.custody)
    ? plane.custody
    : {
        ...{ setCookieTransitions: [], livenessAblatedAtomHmac: null },
        hostPersonaBinding: { kind: 'unbound' },
      }
  const atoms = Array.isArray(custody.wireCredentialAtoms) ? custody.wireCredentialAtoms : []
  const atom = { carrier: 'header', name: 'x-api-key', valueHmac: 'hmac-document-api-key' }
  return {
    ...ex,
    wireAuthCustody: {
      kind: 'projected',
      custody: { ...custody, wireCredentialAtoms: [...atoms, atom] },
    },
  }
}

const PATCH: { readonly [K in V]: (ex: Rec) => Rec } = {
  attested_authorization: ex => attested(ex, 'authorization'),
  attested_custom_header: ex => attested(ex, 'x-api-key'),
  custody_header_atom: withHeaderAtom,
  raw_authorization: ex => ({
    ...ex,
    requestHeaders: {
      ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}),
      Authorization: '[redacted]',
    },
  }),
}

const authHeaderOnExecutingDocument =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { family, probe } = s.snapshot.causal
    const load = str(probe)
    if (family !== 'browser_exec' || load === null) return skip('not a browser_exec capsule')
    return done(
      s,
      patchExchanges(s.snapshot, ex => (ex.exchangeId === load ? PATCH[v](ex) : null)),
    )
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DOC_AUTH_VARIANTS,
  factories: { authHeaderOnExecutingDocument },
  families: { authHeaderOnExecutingDocument: 'r305_document_auth_header' },
} as const satisfies ParameterizedMutatorFamily<Name>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
