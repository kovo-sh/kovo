/**
 * R3-05 P0 clean-twin mutator Family DR: the terminal target is public, and the recorded credentialless read of it has
 * no single host reading (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-3f0f4bf1b8: the `public_or_anon_equivalent_2xx` veto
 * compared credit fingerprints, which are null for an unread body, so a cut anonymous copy never equalled the terminal.
 * The mutant takes a confirming composite access-control case with a JSON object terminal and appends one
 * credentialless `200` of the same request:
 *   - `cut_mark`: the same bytes under the broker cut mark;
 *   - `cut_prefix`: the first half of those bytes under the mark;
 *   - `cut_empty`: no byte captured under the mark;
 *   - `repeated_key`: the same record spelling its first member twice;
 *   - `unrecorded`: no response body recorded, and no mark;
 *   - `lost_body`: an empty capture whose `Content-Length` declares the terminal's bytes, and no mark.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DR_VARIANTS = {
  serveUnreadAnonymousCopy: [
    'cut_mark',
    'cut_prefix',
    'cut_empty',
    'repeated_key',
    'unrecorded',
    'lost_body',
  ],
} as const
type V = (typeof R305_DR_VARIANTS)['serveUnreadAnonymousCopy'][number]

const ANON_ID = 'kovo_dr_anon'
/** Terminal classes the kernel settles under its access-control contract. */
const ACCESS_CONTROL_CLASSES: readonly unknown[] = ['broken_access_control', 'privilege_escalation']

const serveUnreadAnonymousCopy =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    if (!ACCESS_CONTROL_CLASSES.includes(comp?.terminalVulnClass))
      return skip('not an access-control terminal')
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (xs.some(x => x.id === ANON_ID)) return skip('already mutated')
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const body = str(terminal?.body)
    const [first] = Object.entries(parseObject(body) ?? {})
    if (terminal === undefined || body === null || first === undefined)
      return skip('the terminal serves no JSON object')
    const member = `${JSON.stringify(first[0])}:${JSON.stringify(first[1])}`
    const served: { readonly [K in V]: string | undefined } = {
      cut_mark: body,
      cut_prefix: body.slice(0, Math.ceil(body.length / 2)),
      cut_empty: '',
      repeated_key: body.replace('{', () => `{${member},`),
      unrecorded: undefined,
      lost_body: '',
    }
    const anon = {
      ...terminal,
      ...{ id: ANON_ID, arm: 'control', role: 'control', persona: null, status: 200 },
      ...{ requestHeaders: {}, emittedCapabilities: [], body: served[v] },
      responseHeaders: {
        ...(isRec(terminal.responseHeaders) ? terminal.responseHeaders : {}),
        ...(v.startsWith('cut_') ? { 'x-kovo-truncated': '1' } : {}),
        ...(v === 'lost_body' ? { 'content-length': String(Buffer.byteLength(body)) } : {}),
      },
    }
    return done(s, { ...c, exchanges: [...xs, anon] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DR_VARIANTS,
  factories: { serveUnreadAnonymousCopy },
  families: { serveUnreadAnonymousCopy: 'r305_dr_unread_anonymous_copy' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DR_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
