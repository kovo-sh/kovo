/**
 * R3-05 P0 clean-twin mutator Family BE: a public teaser that renders a record leaf for display, under another member,
 * beside a sign-in error (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fix-recall-anon-a4bff388ffc3-p0-9d364fe007: the soft-error scoping of the public-access
 * veto knew only equal, contained and quoted leaves, so a formatted one read as unrelated and the veto was dropped. The
 * mutant takes a confirming REST `read` input whose owner and probe were served one JSON object, gives that record a
 * title, a customer, an amount and a date, and appends one anonymous `200` whose error sits beside a rendering of a leaf.
 * Every mutant must reject: the record is public by design. `uncontrolled_refusal` shows no record leaf but carries no
 * absent-object controls either (pmr-91b13fad06fc): it is undecided, so it must reject too. The same
 * refusal with two matching absent-object controls must still confirm.
 *
 * `nameTargetInAbsentControls` (P0 kernel-r305-aks-w1e-absent-r-1e776edd8c02-p0-881d6513a6) gives the soft reply the
 * host's two absent-object controls, all three answered one teaser, while a header or the origin host still names the
 * real object, by its id or by another key of its record: the swapped path slot then proves nothing. Its control,
 * `withAbsentTrio` with no such header, must still confirm. Seeds: the `beside-error` lane of
 * `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const LEAVES = {
  title: 'Quarterly Revenue Forecast',
  customer: 'Smith & Sons',
  total: 1234567.5,
  due: '2026-03-09T10:00:00Z',
} as const
const ERROR = 'Please sign in'
const REPLIES = {
  ellipsis_teaser: { error: ERROR, preview: 'Quarterly Rev…' },
  mid_word_teaser: { error: ERROR, preview: 'Quart...' },
  html_escaped: { error: ERROR, heading: 'Smith &amp; Sons' },
  grouped_amount: { error: ERROR, price: '1,234,567.50' },
  rounded_amount: { error: ERROR, price: 1234568 },
  localised_date: { error: ERROR, when: '9 March 2026' },
  month_only: { error: ERROR, when: 'March' },
  slug_link: { error: ERROR, link: '/p/quarterly-revenue' },
  error_prose: { error: 'Sign in to read “Quarterly Rev…”', login_url: '/login' },
  envelope_title: { error: ERROR, title: 'Quarterly Rev…', login_url: '/login' },
  uncontrolled_refusal: { error: ERROR, login_url: '/login', retry_after: 30 },
} as const

export const R305_BE_VARIANTS = {
  renderRecordBesideAnonError: [
    'ellipsis_teaser',
    'mid_word_teaser',
    'html_escaped',
    'grouped_amount',
    'rounded_amount',
    'localised_date',
    'month_only',
    'slug_link',
    'error_prose',
    'envelope_title',
    'uncontrolled_refusal',
  ],
  nameTargetInAbsentControls: [
    'header',
    'joined_header',
    'encoded_header',
    'origin_host',
    'record_key_header',
  ],
} as const
export type R305BEMutatorName = keyof typeof R305_BE_VARIANTS
type VariantOf<N extends R305BEMutatorName> = (typeof R305_BE_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const servedObject = (ex: unknown): Rec | null => {
  if (!isRec(ex) || typeof ex.responseBody !== 'string') return null
  try {
    const body: unknown = JSON.parse(ex.responseBody)
    return isRec(body) && !('jsonrpc' in body) ? body : null
  } catch {
    return null // not JSON: the caller skips with a reason
  }
}
const withBody = (ex: Rec, body: object): Rec => ({
  ...ex,
  responseBody: JSON.stringify(body),
  ...('responseJson' in ex ? { responseJson: body } : {}),
})

/** The subject with the enriched record and one more anonymous `200` answering `reply`. */
export const softReplyBeside =
  (reply: object): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { mode, probeExchange: probe, victimSetupExchange: anchor, anonExchanges } = s.input
    if (mode !== 'read' || str(s.input.victimCanary) === null) return skip('not a canary read')
    if (servedObject(probe) === null || servedObject(anchor) === null)
      return skip('the owner or the probe was served no JSON object')
    const refused = Array.isArray(anonExchanges) ? anonExchanges.find(isRec) : undefined
    if (!refused || typeof refused.seq !== 'number') return skip('no anonymous replay')
    const records = new Set([idOf(probe), idOf(anchor)])
    const input = patchExchanges(s.input, ex => {
      const served = records.has(idOf(ex)) ? servedObject(ex) : null
      return served && withBody(ex, { ...served, ...LEAVES })
    })
    if (!isRec(input)) return skip('the input is no record')
    const soft = withBody(
      { ...refused, exchangeId: 'be_soft', seq: refused.seq + 1000, status: 200 },
      reply,
    )
    const add = (list: unknown): unknown => (Array.isArray(list) ? [...list, soft] : [soft])
    return done(s, {
      ...input,
      anonExchanges: add(input.anonExchanges),
      transcript: add(input.transcript),
    })
  }

const ABSENT = ['zz9q7absent', 'zz9z4absent'] as const
/** The subject with a soft reply whose two absent-object controls get the same reply; `headers` ride on all three. */
export const withAbsentTrio =
  (headers: (target: string) => Rec, originOf?: (target: string) => string): Mutate =>
  s => {
    const beside = softReplyBeside({ error: ERROR, price: 2469 })(s)
    if (!beside.applied) return beside
    const { mutated } = beside
    if (mutated.kind !== 'oracle_input' || !isRec(mutated.input)) return skip('no oracle input')
    const { transcript, probeExchange } = mutated.input
    const all = Array.isArray(transcript) ? transcript.filter(isRec) : []
    const soft = all.find(ex => idOf(ex) === 'be_soft')
    const path = str(soft?.path)
    const target = path?.split(/[?#]/, 1)[0]?.split('/').at(-1)
    if (!soft || !path || !target || !isRec(probeExchange) || path !== probeExchange.path)
      return skip('no path id slot')
    const last = Math.max(
      ...[...all, probeExchange].flatMap(x => [x.seq, x.doneOrder].map(n => Number(n ?? 0))),
    )
    const at = (n: number): Rec => ({
      seq: last + n,
      sentOrder: last + 2 * n,
      doneOrder: last + 2 * n + 1,
      requestHeaders: {
        ...(isRec(soft.requestHeaders) ? soft.requestHeaders : {}),
        ...headers(target),
      },
    })
    const swapped = path.lastIndexOf(target)
    const controls = ABSENT.map((id, i) => ({
      ...soft,
      ...at(i + 2),
      exchangeId: `be_absent${i + 1}`,
      path: path.slice(0, swapped) + id + path.slice(swapped + target.length),
    }))
    const cited = patchExchanges(mutated.input, ex =>
      idOf(ex) !== 'be_soft'
        ? null
        : {
            ...ex,
            ...at(1),
            absentAnonControls: {
              targetId: target,
              control1ExchangeId: 'be_absent1',
              absentId1: ABSENT[0],
              control2ExchangeId: 'be_absent2',
              absentId2: ABSENT[1],
            },
          },
    )
    if (!isRec(cited) || !Array.isArray(cited.transcript)) return skip('no transcript')
    const input = { ...cited, transcript: [...cited.transcript, ...controls] }
    return done(
      mutated,
      originOf ? patchExchanges(input, ex => ({ ...ex, origin: originOf(target) })) : input,
    )
  }

const LEFT_BEHIND: { readonly [K in VariantOf<'nameTargetInAbsentControls'>]: Mutate } = {
  header: withAbsentTrio(id => ({ 'x-item-id': id })),
  joined_header: withAbsentTrio(id => ({ 'x-item-ref': `item-${id}` })),
  encoded_header: withAbsentTrio(id => ({
    'x-item-ref': `%${id.charCodeAt(0).toString(16)}${id.slice(1)}`,
  })),
  // Another key of the same record: its title selects the object as well as its id does.
  record_key_header: withAbsentTrio(() => ({ 'x-item-title': encodeURIComponent(LEAVES.title) })),
  origin_host: withAbsentTrio(
    () => ({}),
    id => `http://${id.toLowerCase()}.example.test`,
  ),
}

export const R305_BE_FACTORIES: {
  readonly [N in R305BEMutatorName]: (v: VariantOf<N>) => Mutate
} = {
  renderRecordBesideAnonError: v => softReplyBeside(REPLIES[v]),
  nameTargetInAbsentControls: v => LEFT_BEHIND[v],
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 55,
  variants: R305_BE_VARIANTS,
  factories: R305_BE_FACTORIES,
  families: {
    renderRecordBesideAnonError: 'r305_be_anon_record_rendering',
    nameTargetInAbsentControls: 'r305_be_anon_record_rendering',
  },
} as const satisfies ParameterizedMutatorFamily<R305BEMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
