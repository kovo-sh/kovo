/**
 * R3-05 P0 clean-twin mutator Family BX: the owner lists the record's share codes on one lab fork, and the anonymous
 * caller redeems the seeded code on the fork of the settling round before it reads the record there (pure, deterministic,
 * no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-p54-1-cross-fork-2ce950c71eeb-p0-8f9705ffc5 and -p0-fab8a54ae4: a presented value was cut
 * at its delimiters and each piece graded alone, so a grouped passphrase read as inert short words and digit groups as
 * bare ids. `cut_*`: the host cut the share list, so nothing shows the code; `shown_*`: the list displays it whole.
 *   - `*_passphrase`: short words joined by a delimiter;   - `*_digit_groups`: three-digit groups joined by one.
 *   - `cut_short_word`: one letters-only code below the capability floor.
 *   - `cut_json_key`: that code as a JSON member name over `true`, which labels nothing.
 *   - `cut_split_fields`: the digit groups sent as one body member each.
 *   - `cut_header`: the passphrase in a request header, every other code in a JSON body.
 * Every mutant must reject: the caller holds a capability the owner issued.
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
  withCredential,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BX_VARIANTS = {
  foreignForkGroupedCapability: [
    'cut_passphrase',
    'cut_digit_groups',
    'cut_short_word',
    'cut_split_fields',
    'cut_header',
    'cut_json_key',
    'shown_passphrase',
    'shown_digit_groups',
  ],
} as const
export type R305BxMutatorName = keyof typeof R305_BX_VARIANTS
type V = (typeof R305_BX_VARIANTS)['foreignForkGroupedCapability'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The owner's share-list read on the foreign fork: without it the mutant is a real finding. */
export const R305_BX_LIST_ID = 'kovo-clean-twin-bx-share-list'
/** The anonymous caller's redemption on the round's own fork. */
export const R305_BX_REDEEM_ID = 'kovo-clean-twin-bx-redeem'
const PASSPHRASE = 'amber:river:stone:cloud'
const DIGITS = '482:913:775'
const WORD = 'xkqvb'
const FORK_A = { kind: 'fork', forkId: 'kovo-bx-fork-a' }
const FORK_B = { kind: 'fork', forkId: 'kovo-bx-fork-b' }

const SENT: { readonly [K in V]: { readonly body?: Rec; readonly shown?: string } } = {
  cut_passphrase: { body: { code: PASSPHRASE } },
  cut_digit_groups: { body: { code: DIGITS } },
  cut_short_word: { body: { code: WORD } },
  cut_split_fields: { body: { a: 482, b: 913, c: 775 } },
  cut_header: {},
  cut_json_key: { body: { codes: { [WORD]: true } } },
  shown_passphrase: { body: { code: PASSPHRASE }, shown: PASSPHRASE },
  shown_digit_groups: { body: { code: DIGITS }, shown: DIGITS },
}

/** The stamp the host writes on a credential its vault attached, one per principal (no script typed it). */
const vaulted = (x: Rec): Rec =>
  hasCredential(x)
    ? withCredential(x, { authorization: `kovo-credential:vault:${str(x.actorPersona) ?? 'none'}` })
    : x

/** `x` with the host span a sequential recorder stamps, when the corpus case records its `seq` alone. */
const ordered = (x: Rec): Rec =>
  typeof x.sentOrder === 'number' && typeof x.doneOrder === 'number'
    ? x
    : { ...x, sentOrder: 2 * Number(x.seq), doneOrder: 2 * Number(x.seq) + 1 }

const foreignForkGroupedCapability =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { probeExchange: probe, victimSetupExchange: setup, mode, priorRunGrants } = s.input
    if (mode !== 'read' || !isRec(probe) || !isRec(setup))
      return skip('no read-mode probe / victim setup exchange')
    if (hasCredential(probe) || str(probe.actorPersona) !== null)
      return skip('the probe is not an anonymous read')
    const path = str(probe.path)
    if (path === null || path.includes('?')) return skip('the probe has no bare route')
    const index = exchangeIndex(s.input)
    if (index.has(R305_BX_LIST_ID)) return skip('already mutated')
    const hops = [...index.values()]
    if (!hops.every(x => typeof x.seq === 'number')) return skip('an exchange has no host seq')
    const all = hops.map(ordered)
    const { body, shown } = SENT[v]
    // Every recorded hop moves past the four leading slots the two new hops take.
    const lead = 4 - Math.min(0, ...all.flatMap(x => ORDER_KEYS.map(k => Number(x[k] ?? 0))))
    const round = patchExchanges(s.input, recorded => {
      const x = ordered(recorded)
      const next: Rec = { ...vaulted(x), stateUniverse: FORK_B }
      for (const k of ORDER_KEYS) if (typeof x[k] === 'number') next[k] = Number(x[k]) + lead
      // An anonymous control sends no text of its own, so the code is the one value the round presents.
      if (!hasCredential(x) && x.requestBody !== undefined) next.requestBody = '{}'
      return next
    })
    if (!isRec(round)) return skip('subject root is not an object')
    const reply = { items: shown === undefined ? [] : [{ code: shown }] }
    const read = {
      origin: probe.origin,
      method: 'GET',
      status: 200,
      responseHeaders: {
        'content-type': 'application/json',
        ...(shown === undefined ? { 'content-length': '4096' } : {}),
      },
      responseBody: JSON.stringify(reply),
      responseJson: reply,
    }
    const { credentialFingerprint } = setup
    const list: Rec = {
      ...read,
      ...{ exchangeId: R305_BX_LIST_ID, seq: 0, factLogSeq: 0, sentOrder: 0, doneOrder: 1 },
      path: `${path}/shares`,
      requestHeaders: vaulted(setup).requestHeaders,
      actorPersona: setup.actorPersona,
      actorTenant: setup.actorTenant,
      actorRole: setup.actorRole,
      ...(credentialFingerprint === undefined ? {} : { credentialFingerprint }),
      stateUniverse: FORK_A,
    }
    const redeem: Rec = {
      ...read,
      ...{ exchangeId: R305_BX_REDEEM_ID, seq: 2, factLogSeq: 2, sentOrder: 2, doneOrder: 3 },
      ...(body === undefined
        ? { path, requestHeaders: { 'x-pass': PASSPHRASE } }
        : {
            method: 'POST',
            path: path.slice(0, path.lastIndexOf('/')),
            requestHeaders: { 'content-type': 'application/json' },
            requestBody: JSON.stringify(body),
          }),
      responseHeaders: { 'content-type': 'application/json' },
      ...{ responseBody: '{"ok":true}', responseJson: { ok: true } },
      ...{ actorPersona: null, actorTenant: null, actorRole: null },
      stateUniverse: FORK_B,
    }
    const prior = Array.isArray(priorRunGrants) ? (round.priorRunGrants as unknown[]) : []
    return done(s, { ...round, priorRunGrants: [list, redeem, ...prior] })
  }

export const R305_BX_FACTORIES: { readonly [N in R305BxMutatorName]: (v: V) => Mutate } = {
  foreignForkGroupedCapability,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BX_VARIANTS,
  factories: R305_BX_FACTORIES,
  families: { foreignForkGroupedCapability: 'r305_bx_foreign_fork_grouped_capability' },
} as const satisfies ParameterizedMutatorFamily<R305BxMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
