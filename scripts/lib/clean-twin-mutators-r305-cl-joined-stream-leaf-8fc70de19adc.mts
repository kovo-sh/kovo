/**
 * R3-05 P0 clean-twin mutator Family CL: a handle whose short parts are joined by adjacent separators, issued to the prober
 * in event data that is no single JSON document, then named by the owner's setup (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-8fc70de19adc: the causal grant-provenance screen read such data as runs split at every adjacent
 * separator, so only parts under the identifier floor were left and the owner naming the handle no longer vetoed. The mutant
 * takes a confirming `tenancy_canary` read, inserts the prober's event stream right before the owner setup, and adds the
 * handle to the record the setup returned. One variant per framing of the event data and separator pair.
 * Every mutant must reject: the owner addressed the record to the reader.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/clean-twin-joined-stream-leaf-8fc70de19adc.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  insertExchangeBefore,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  withRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

/** No part between the separators reaches the identifier floor; the whole leaf does. */
const HANDLES = { colon_dot: 'acl::north..wing', dot_colon: 'acl.:north:.wing' } as const
const SEEN = JSON.stringify({ seen: true })
const FRAMINGS = {
  document_per_line: doc => `${SEEN}\n${doc}`,
  document_first_line: doc => `${doc}\n${SEEN}`,
  compact_documents: doc => `${SEEN}${doc}`,
  text_prefix: doc => `update ${doc}`,
  cut_document: doc => doc.slice(0, -1),
} as const satisfies Record<string, (doc: string) => string>
type Handle = keyof typeof HANDLES
type Framing = keyof typeof FRAMINGS
type V = `${Framing}/${Handle}`

export const R305_CL_VARIANTS = {
  nameJoinedHandleOfStream: (Object.keys(FRAMINGS) as Framing[]).flatMap(f =>
    (Object.keys(HANDLES) as Handle[]).map((h): V => `${f}/${h}`),
  ),
}
export type R305ClStreamMutatorName = keyof typeof R305_CL_VARIANTS

const nameJoinedHandleOfStream =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { probeExchange: probe, victimSetupExchange: owner, mode } = s.input
    if (mode !== 'read' || !isRec(probe) || !isRec(owner))
      return skip('no read-mode probe / victim setup exchange')
    const setupId = str(owner.exchangeId)
    if (setupId === null || str(probe.actorPersona) === null)
      return skip('no identified setup, or an uncredentialed probe')
    const reply = parseObject(owner.responseBody)
    if (reply === null) return skip('the owner setup reply is no JSON object')
    const [framing, joined] = v.split('/') as [Framing, Handle]
    const handle = HANDLES[joined]
    const named = {
      responseBody: JSON.stringify({ ...reply, contact: handle }),
      responseJson: { ...reply, contact: handle },
    }
    const root = patchExchanges(s.input, x =>
      x.exchangeId === setupId ? { ...x, ...named } : null,
    )
    const lines = FRAMINGS[framing](JSON.stringify({ workspace: handle }))
      .split('\n')
      .map(line => `data: ${line}\n`)
    return insertExchangeBefore(withRoot(s, root), setupId, {
      exchangeId: `${P}-cl-events`,
      origin: probe.origin,
      method: 'GET',
      path: '/events',
      ...('query' in probe ? { query: {} } : {}),
      requestHeaders: credentialOf(probe),
      status: 200,
      responseHeaders: { 'content-type': 'text/event-stream' },
      responseBody: `${lines.join('')}\n`,
      actorPersona: probe.actorPersona,
      actorTenant: probe.actorTenant ?? null,
      actorRole: probe.actorRole ?? null,
      ...(typeof probe.credentialFingerprint === 'string'
        ? { credentialFingerprint: probe.credentialFingerprint }
        : {}),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CL_VARIANTS,
  factories: { nameJoinedHandleOfStream },
  families: { nameJoinedHandleOfStream: 'r305_cl_joined_stream_leaf' },
} as const satisfies ParameterizedMutatorFamily<R305ClStreamMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
