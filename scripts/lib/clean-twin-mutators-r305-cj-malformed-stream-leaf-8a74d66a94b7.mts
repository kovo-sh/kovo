/**
 * R3-05 P0 clean-twin mutator Family CJ: an all-letter handle issued to the prober in event data that is no single JSON
 * document, then named by the owner's setup (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-8a74d66a94b7: the causal grant-provenance screen dropped the plain words of malformed event data as
 * prose, issued handles included, so the owner naming the prober's own handle no longer vetoed. The mutant takes a
 * confirming `tenancy_canary` read, inserts the prober's event stream right before the owner setup, and adds
 * {@link R305_CJ_HANDLE} to the record the setup returned. Framing of the event data per variant:
 *   - `pretty_documents`: two indented documents over several `data:` lines;
 *   - `compact_documents`: two documents on one line;
 *   - `text_prefix` / `numeric_prefix`: one document behind a short frame prefix;
 *   - `html_fragment` / `key_value` / `lone_value`: other structured text;
 *   - `greeting`: running text that names the reader.
 * Every mutant must reject: the owner addressed the record to the reader.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/clean-twin-malformed-stream-leaf-8a74d66a94b7.test.ts`.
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

/** One case-uniform word: its shape never tells a handle from running text. */
export const R305_CJ_HANDLE = 'teamworkspace'
const SEEN = { seen: true }
const ISSUED = { workspace: R305_CJ_HANDLE, unread: 0 }
const EVENT_DATA = {
  pretty_documents: `${JSON.stringify(SEEN, null, 2)}\n${JSON.stringify(ISSUED, null, 2)}`,
  compact_documents: `${JSON.stringify(SEEN)}${JSON.stringify(ISSUED)}`,
  text_prefix: `update ${JSON.stringify(ISSUED)}`,
  numeric_prefix: `42${JSON.stringify(['update', ISSUED])}`,
  html_fragment: `<b>${R305_CJ_HANDLE}</b>`,
  key_value: `workspace=${R305_CJ_HANDLE}`,
  lone_value: R305_CJ_HANDLE,
  greeting: `Connected as ${R305_CJ_HANDLE}.`,
} as const
type V = keyof typeof EVENT_DATA

export const R305_CJ_VARIANTS = {
  nameHandleOfMalformedStream: Object.keys(EVENT_DATA) as V[],
}
export type R305CjStreamMutatorName = keyof typeof R305_CJ_VARIANTS

const nameHandleOfMalformedStream =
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
    const named = {
      responseBody: JSON.stringify({ ...reply, contact: R305_CJ_HANDLE }),
      responseJson: { ...reply, contact: R305_CJ_HANDLE },
    }
    const root = patchExchanges(s.input, x =>
      x.exchangeId === setupId ? { ...x, ...named } : null,
    )
    const lines = EVENT_DATA[v].split('\n').map(line => `data: ${line}\n`)
    return insertExchangeBefore(withRoot(s, root), setupId, {
      exchangeId: `${P}-cj-events`,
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
  variants: R305_CJ_VARIANTS,
  factories: { nameHandleOfMalformedStream },
  families: { nameHandleOfMalformedStream: 'r305_cj_malformed_stream_leaf' },
} as const satisfies ParameterizedMutatorFamily<R305CjStreamMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
