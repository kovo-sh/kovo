/**
 * R3-05 P0 clean-twin mutator Family BZ: between the setup and the anonymous read, the owner opens the record to everyone
 * through a share form that lands one field and refuses another (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p55-1b-share-gra-2b6fd6106b52-p0-b12108079b: a page that marks one submitted field refused
 * proves nothing about the fields beside it, so the served page may follow a real grant. In every variant `editor` is
 * refused and re-rendered, and the page shows the field that landed as one of:
 *   - `reset_text` / `echoed_text` / `reset_textarea`: a second free-text recipient, blanked or served back as sent;
 *   - `reset_select` / `reset_radio` / `unchecked_box`: a choice back at its default;
 *   - `echoed_select` / `echoed_radio` / `echoed_hidden` / `echoed_button`: served back as sent, its new state;
 *   - `rotated_hidden`: a one-click hidden choice, toggled for the next click;
 *   - `reset_hidden`: a picker's hidden recipient, blanked;   - `spent_button`: a one-click button no longer offered.
 * Every mutant must reject: the owner opened the record before the anonymous caller read it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input }` of an anonymous private read, replayed by the
 * `anonymous-read` lane of `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  hasCredential,
  isRec,
  ORDER_KEYS,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BZ_VARIANTS = {
  landShareFormBesideRefusedField: [
    'reset_text',
    'echoed_text',
    'reset_textarea',
    'reset_select',
    'reset_radio',
    'unchecked_box',
    'reset_hidden',
    'spent_button',
    'echoed_select',
    'echoed_radio',
    'echoed_hidden',
    'echoed_button',
    'rotated_hidden',
  ],
} as const
export type R305BzMutatorName = keyof typeof R305_BZ_VARIANTS
type V = (typeof R305_BZ_VARIANTS)['landShareFormBesideRefusedField'][number]

/** The owner's share form post: without it the mutant is a real finding. */
export const R305_BZ_SHARE_ID = 'kovo-clean-twin-bz-share-form'
const SPREAD = 10

/** The landed field `viewer=anyone` as the page serves it back. */
const LANDED: { readonly [K in V]: string } = {
  reset_text: '<input type="text" name="viewer" value="">',
  echoed_text: '<input type="text" name="viewer" value="anyone">',
  reset_textarea: '<textarea name="viewer"></textarea>',
  reset_select:
    '<select name="viewer"><option value="nobody" selected>Nobody</option><option value="anyone">Anyone</option></select>',
  reset_radio:
    '<input type="radio" name="viewer" value="nobody" checked><input type="radio" name="viewer" value="anyone">',
  unchecked_box: '<input type="checkbox" name="viewer" value="anyone">',
  reset_hidden: '<input type="hidden" name="viewer" value="">',
  spent_button: '<button type="submit" name="viewer" value="nobody">Close</button>',
  echoed_select:
    '<select name="viewer"><option value="nobody">Nobody</option><option value="anyone" selected>Anyone</option></select>',
  echoed_radio:
    '<input type="radio" name="viewer" value="nobody"><input type="radio" name="viewer" value="anyone" checked>',
  echoed_hidden: '<input type="hidden" name="viewer" value="anyone">',
  echoed_button: '<button type="submit" name="viewer" value="anyone">Open</button>',
  rotated_hidden: '<input type="hidden" name="viewer" value="nobody">',
}

const landShareFormBesideRefusedField =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { probeExchange: probe, victimSetupExchange: setup, mode } = s.input
    if (mode !== 'read' || !isRec(probe) || !isRec(setup))
      return skip('no read-mode probe / victim setup exchange')
    if (hasCredential(probe) || str(probe.actorPersona) !== null)
      return skip('the probe is not an anonymous read')
    const path = str(probe.path)
    if (path === null || path.includes('?')) return skip('the probe has no bare route')
    if (exchangeIndex(s.input).has(R305_BZ_SHARE_ID)) return skip('already mutated')
    if (typeof probe.seq !== 'number') return skip('the probe has no host seq')
    // Every recorded order times ten, so the share takes its own slot just before the probe was sent.
    const round = patchExchanges(s.input, x => {
      const next: Rec = { ...x }
      for (const k of ORDER_KEYS) if (typeof x[k] === 'number') next[k] = Number(x[k]) * SPREAD
      return next
    })
    if (!isRec(round)) return skip('subject root is not an object')
    const { factLogSeq, sentOrder, doneOrder } = probe
    const spanned = typeof sentOrder === 'number' && typeof doneOrder === 'number'
    const { credentialFingerprint } = setup
    const share: Rec = {
      exchangeId: R305_BZ_SHARE_ID,
      seq: probe.seq * SPREAD - 5,
      ...(typeof factLogSeq === 'number' ? { factLogSeq: factLogSeq * SPREAD - 5 } : {}),
      ...(spanned ? { sentOrder: sentOrder * SPREAD - 6, doneOrder: sentOrder * SPREAD - 5 } : {}),
      origin: probe.origin,
      method: 'POST',
      path: `${path}/share`,
      requestHeaders: {
        ...(isRec(setup.requestHeaders) ? setup.requestHeaders : {}),
        'content-type': 'application/x-www-form-urlencoded',
      },
      requestBody: 'viewer=anyone&editor=nobody.example',
      status: 200,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody:
        `<!doctype html><html><body><form method="post" action="${path}/share">${LANDED[v]}` +
        '<input type="text" name="editor" value="nobody.example" aria-invalid="true">' +
        '<button type="submit">Send</button></form></body></html>',
      actorPersona: setup.actorPersona,
      actorTenant: setup.actorTenant,
      actorRole: setup.actorRole,
      ...(credentialFingerprint === undefined ? {} : { credentialFingerprint }),
      ...(setup.stateUniverse === undefined ? {} : { stateUniverse: setup.stateUniverse }),
    }
    // Run-wide context, as the recorder files a form post the proof does not cite.
    const prior = Array.isArray(round.priorRunGrants) ? (round.priorRunGrants as unknown[]) : []
    return done(s, { ...round, priorRunGrants: [...prior, share] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BZ_VARIANTS,
  factories: { landShareFormBesideRefusedField },
  families: { landShareFormBesideRefusedField: 'r305_bz_partial_landing_form' },
} as const satisfies ParameterizedMutatorFamily<R305BzMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
