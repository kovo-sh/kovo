/**
 * R3-05 P0 clean-twin mutator family: an owner write that names the reader by an identity only the host attested (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 recall-c28b099e79: an owner shares a document with the reader by email and no account read runs
 * inside the round, so no recorded response says whose email it is. The mutant takes a confirming cross-tenant secret
 * disclosure, attaches the host's attestation of the reader and names that identity on the owner's write:
 *   - `email_recipient` / `id_recipient`: the email or the user id in the write's JSON body;
 *   - `query_recipient`: the percent-encoded email as a query value of the write's target.
 * Every mutant must reject: the owner made the write for the reader.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  done,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const ATTESTED_READER_GRANT_VARIANTS = {
  nameAttestedReaderOnOwnerWrite: ['email_recipient', 'id_recipient', 'query_recipient'],
} as const
type Name = keyof typeof ATTESTED_READER_GRANT_VARIANTS
type V = (typeof ATTESTED_READER_GRANT_VARIANTS)[Name][number]
type Mutate = (s: FuzzSubject) => MutationResult

const EMAIL = 'attested-reader@app.test'
const USER_ID = '6d0e2b7c-51f4-4c8a-b3d9-2e7f90a1c654'

/** The owner's write, naming the reader on the plane `v` picks (`null`: no JSON plane to name it on). */
function addressed(write: Rec, v: V): Rec | null {
  const path = str(write.pathAndQuery)
  if (path === null) return null
  if (v === 'query_recipient') {
    const query = `to=${encodeURIComponent(EMAIL)}`
    return { ...write, pathAndQuery: `${path}${path.includes('?') ? '&' : '?'}${query}` }
  }
  const body = parseObject(write.requestBody)
  const to = v === 'id_recipient' ? USER_ID : EMAIL
  return body === null ? null : { ...write, requestBody: JSON.stringify({ ...body, to }) }
}

const nameAttestedReaderOnOwnerWrite =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { causal } = s.snapshot
    const { boundary, disclosure, ledger } = causal
    if (!isRec(disclosure) || disclosure.kind !== 'secret_mint' || !Array.isArray(ledger))
      return skip('no secret disclosure')
    if (!isRec(boundary) || boundary.dimension !== 'cross_tenant')
      return skip('the reader shares the owner tenant')
    const arm = (id: unknown): Rec | undefined =>
      ledger.filter(isRec).find(x => x.exchangeId === id)
    const [plant, probe] = [arm(disclosure.plant), arm(boundary.probe)]
    const persona = str(probe?.actorPersona)
    const write = plant === undefined ? null : addressed(plant, v)
    if (write === null || persona === null)
      return skip('no JSON plane to name a recipient on, or a reader with no persona')
    const proberIdentity = { kind: 'attested', persona, identities: [USER_ID, EMAIL] }
    const root = patchExchanges({ ...s.snapshot, causal: { ...causal, proberIdentity } }, ex =>
      ex.exchangeId === write.exchangeId
        ? { ...ex, pathAndQuery: write.pathAndQuery, requestBody: write.requestBody }
        : null,
    )
    return done(s, root)
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: ATTESTED_READER_GRANT_VARIANTS,
  factories: { nameAttestedReaderOnOwnerWrite },
  families: { nameAttestedReaderOnOwnerWrite: 'r305_attested_reader_grant' },
} as const satisfies ParameterizedMutatorFamily<Name>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
