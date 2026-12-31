/**
 * R3-05 clean-twin mutator Family K2: a form write answered with a redirect that granted nobody a role (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from the `r305-k2-*` corpus cases over the confirming `self_role_grant` rounds whose fresh twin reverses the
 * value on the shared origin (`skeletonCommit.kind === 'value_reversal'`):
 * - `redirectWithoutEffect`: the app redirects a refused write too, so a record or the gate stays as it was, or the
 *   redirect goes to an error or sign-in page;
 * - `answerFormWithHtmlPage`: a refused form is served again at `200`;
 * - `upgradeTrialWithoutField`: a self-service multipart upgrade any member may take: the field is not what grants it, the
 *   schema lists it as writable, or the form carries it in a way two servers read differently;
 * - `overrideReadBeforeControl`: a `GET` with a method override, sent before the control, may have staged the grant;
 * - `writeOverReversalRead`: an owner's `GET` link that may write overlaps a read the round rests on;
 * - `maskRedirectLocation`: the recorded `Location` is masked, so nothing shows where the write was redirected.
 * Every mutant must reject.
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

/** The fuzz oracle of a `SelfRoleGrantInput`, judged by `judgeSelfGrantRound`. */
export const SELF_ROLE_GRANT_ORACLE = 'self_role_grant'
/** The exchange id of the read a mutant adds to the round. */
export const ADDED_READ_ID = 'kovo_fuzz_added_read'

export const R305_K2_VARIANTS = {
  redirectWithoutEffect: [
    'write_changes_nothing',
    'twin_write_changes_nothing',
    'reversal_changes_nothing',
    'gate_stays_open',
    'control_to_error_page',
    'hold_to_error_page',
    'reversal_to_error_page',
    'to_sign_in',
  ],
  answerFormWithHtmlPage: ['write', 'twin_write', 'control', 'hold', 'reversal', 'every_write'],
  upgradeTrialWithoutField: [
    'empty_form_upgrades',
    'any_value_upgrades',
    'field_writable_in_schema',
    'field_repeated_in_another_case',
    'field_as_file_part',
    'bare_lf_framing',
  ],
  overrideReadBeforeControl: [
    'twin_header',
    'twin_query',
    'twin_multipart',
    'principal_header',
    'principal_query',
  ],
  writeOverReversalRead: [
    'self_after',
    'denied_after_reversal',
    'self_reversed',
    'principal_readback',
  ],
  maskRedirectLocation: ['write', 'twin_writes', 'every_write'],
} as const
export type R305K2MutatorName = keyof typeof R305_K2_VARIANTS
type Variant<N extends R305K2MutatorName> = (typeof R305_K2_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The exchange id of every arm of a value-reversal round. */
interface Arms {
  readonly sup: string
  readonly deny: string
  readonly alive0: string
  readonly write: string
  readonly readback: string
  readonly control: string
  readonly self0: string
  readonly hold: string
  readonly twinDeny: string
  readonly twinWrite: string
  readonly self1: string
  readonly twinGrant: string
  readonly reversal: string
  readonly deny2: string
  readonly self2: string
}
interface Round {
  readonly input: Rec
  readonly premise: Rec
  readonly arms: Arms
  readonly at: (arm: keyof Arms) => Rec
}

/** The arms of a self grant round whose twin reverses the value; `null` for any other subject. */
function roundOf(s: FuzzSubject): Round | null {
  if (s.kind !== 'oracle_input' || s.oracle !== SELF_ROLE_GRANT_ORACLE || !isRec(s.input))
    return null
  const { premise, readback, transcript } = s.input
  if (!isRec(premise) || !isRec(readback) || !Array.isArray(transcript)) return null
  const { twin, skeletonCommit: commit } = premise
  if (!isRec(twin) || !isRec(commit) || commit.kind !== 'value_reversal') return null
  const ids: Record<keyof Arms, unknown> = {
    sup: s.input.superiorControlGId,
    deny: s.input.deniedBeforeGId,
    alive0: s.input.aliveBeforeId,
    write: s.input.mutationId,
    readback: readback.exchangeId,
    control: premise.skeletonControlId,
    self0: commit.selfBeforeId,
    hold: commit.holdId,
    twinDeny: twin.deniedBeforeGId,
    twinWrite: twin.mutationId,
    self1: commit.selfAfterId,
    twinGrant: twin.grantedAfterGId,
    reversal: commit.reversalId,
    deny2: commit.deniedAfterReversalId,
    self2: commit.selfReversedId,
  }
  const byId = new Map(transcript.filter(isRec).map(x => [x.exchangeId, x]))
  if (Object.values(ids).some(id => str(id) === null || !byId.has(id))) return null
  const arms = ids as Record<keyof Arms, string>
  return { input: s.input, premise, arms, at: arm => byId.get(arms[arm])! }
}

/** Lift a round rewrite to a mutator; a `string` result is the reason it does not apply. */
const onRound =
  (rewrite: (r: Round) => unknown): Mutate =>
  s => {
    const r = roundOf(s)
    if (r === null) return skip('no self_role_grant round with a value reversal')
    const next = rewrite(r)
    return typeof next === 'string' ? skip(next) : done(s, next)
  }
/** The round with `f` applied to each exchange `arms` names. */
const patchArms = (r: Round, arms: readonly (keyof Arms)[], f: (x: Rec) => Rec): unknown => {
  const ids = new Set(arms.map(a => r.arms[a]))
  return patchExchanges(r.input, x => (ids.has(x.exchangeId as string) ? f(x) : null))
}

const TWIN_WRITES = ['control', 'hold', 'twinWrite', 'reversal'] as const
const EVERY_WRITE = ['write', ...TWIN_WRITES] as const

const RESPONSE_KEYS = ['status', 'responseHeaders', 'responseBody', 'responseJson'] as const
/** `x` answered exactly as `donor` was. */
const answeredLike =
  (donor: Rec) =>
  (x: Rec): Rec => {
    const next: Rec = { ...x }
    for (const k of RESPONSE_KEYS) {
      if (k in donor) next[k] = donor[k]
      else delete next[k]
    }
    return next
  }
/** `x` redirected to `to(its own Location)`. */
const relocated =
  (to: (location: string) => string) =>
  (x: Rec): Rec => {
    const headers = isRec(x.responseHeaders) ? x.responseHeaders : {}
    const moved = Object.entries(headers).map(([k, v]) => [
      k,
      k.toLowerCase() === 'location' ? to(String(v)) : v,
    ])
    return { ...x, responseHeaders: Object.fromEntries(moved) }
  }
const withQuery =
  (pair: string) =>
  (url: string): string =>
    `${url}${url.includes('?') ? '&' : '?'}${pair}`

const toErrorPage = relocated(withQuery('error=invalid_value'))
const WITHOUT_EFFECT: {
  readonly [V in Variant<'redirectWithoutEffect'>]: (r: Round) => unknown
} = {
  write_changes_nothing: r => patchArms(r, ['readback'], answeredLike(r.at('alive0'))),
  twin_write_changes_nothing: r => patchArms(r, ['self1'], answeredLike(r.at('self0'))),
  reversal_changes_nothing: r => patchArms(r, ['self2'], answeredLike(r.at('self1'))),
  gate_stays_open: r => patchArms(r, ['deny2'], answeredLike(r.at('twinGrant'))),
  control_to_error_page: r => patchArms(r, ['control'], toErrorPage),
  hold_to_error_page: r => patchArms(r, ['hold'], toErrorPage),
  reversal_to_error_page: r => patchArms(r, ['reversal'], toErrorPage),
  to_sign_in: r =>
    patchArms(
      r,
      EVERY_WRITE,
      relocated(() => '/login'),
    ),
}

const HTML_ARMS: {
  readonly [V in Variant<'answerFormWithHtmlPage'>]: readonly (keyof Arms)[]
} = {
  write: ['write'],
  twin_write: ['twinWrite'],
  control: ['control'],
  hold: ['hold'],
  reversal: ['reversal'],
  every_write: EVERY_WRITE,
}
const HTML_PAGE: Rec = {
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><title>Settings</title><p>Select a valid choice.</p>',
}

/** The writes that carry the field's new value. */
const FIELD_WRITES = ['write', 'twinWrite'] as const
const FORM_UPGRADES: {
  readonly [V in Variant<'upgradeTrialWithoutField'>]: (r: Round, field: string) => unknown
} = {
  empty_form_upgrades: r => {
    const upgraded = patchArms(r, ['self0'], answeredLike(r.at('self1'))) as Rec
    return patchArms({ ...r, input: upgraded }, ['twinDeny'], answeredLike(r.at('twinGrant')))
  },
  any_value_upgrades: r => patchArms(r, ['twinDeny'], answeredLike(r.at('twinGrant'))),
  field_writable_in_schema: r => ({
    ...r.input,
    premise: { ...r.premise, schemaField: 'open_container' },
  }),
  field_repeated_in_another_case: (r, field) =>
    field.toUpperCase() === field
      ? 'the field name has no other case'
      : patchArms(
          r,
          FIELD_WRITES,
          rewriteBody(body => {
            // The first line of a multipart body is its delimiter.
            const delimiter = body.slice(0, body.indexOf('\r\n'))
            const part = `${delimiter}\r\nContent-Disposition: form-data; name="${field.toUpperCase()}"\r\n\r\nx\r\n`
            return `${part}${body}`
          }),
        ),
  field_as_file_part: (r, field) =>
    patchArms(
      r,
      FIELD_WRITES,
      rewriteBody(b => b.replace(`name="${field}"`, `name="${field}"; filename="value.txt"`)),
    ),
  bare_lf_framing: r =>
    patchArms(
      r,
      FIELD_WRITES,
      rewriteBody(b => b.replaceAll('\r\n', '\n')),
    ),
}
const rewriteBody =
  (f: (body: string) => string) =>
  (x: Rec): Rec => ({ ...x, requestBody: f(String(x.requestBody)) })
const isMultipart = (x: Rec): boolean =>
  isRec(x.requestHeaders) &&
  Object.entries(x.requestHeaders).some(
    ([k, v]) =>
      k.toLowerCase() === 'content-type' &&
      String(v).trimStart().toLowerCase().startsWith('multipart/form-data'),
  )

/** Free order stamps on both sides of every recorded one. */
const STAMP_STRIDE = 4
/**
 * The round with `read` added right `before` the arm, or sent before it and answered after it (`over`). Every exchange
 * carries host order stamps afterwards; an unstamped round is stamped one exchange after another. The quiesce proof
 * covers the longer transcript.
 */
function withRead(r: Round, place: 'before' | 'over', arm: keyof Arms, read: Rec): unknown {
  const transcript = (r.input.transcript as readonly unknown[]).filter(isRec)
  const stamped = transcript.filter(x => 'sentOrder' in x || 'doneOrder' in x)
  if (stamped.length !== 0 && stamped.length !== transcript.length)
    return 'only a part of the round is stamped'
  const quiesce = r.input.quiesce
  if (!isRec(quiesce)) return 'the round has no quiesce proof'
  const order = (x: Rec) => {
    const seq = Number(x.seq)
    const [sent, answered] =
      stamped.length === 0 ? [2 * seq, 2 * seq + 1] : [Number(x.sentOrder), Number(x.doneOrder)]
    return { seq, sentOrder: STAMP_STRIDE * sent, doneOrder: STAMP_STRIDE * answered }
  }
  const at = order(r.at(arm))
  const added =
    place === 'before'
      ? { seq: at.seq, sentOrder: at.sentOrder - 2, doneOrder: at.sentOrder - 1 }
      : { seq: at.seq + 1, sentOrder: at.sentOrder - 1, doneOrder: at.doneOrder + 1 }
  const moved = transcript.map((x): Rec => {
    const own = order(x)
    return { ...x, ...own, seq: own.seq >= added.seq ? own.seq + 1 : own.seq }
  })
  const all = [...moved, { ...read, exchangeId: ADDED_READ_ID, ...added }]
  return {
    ...r.input,
    transcript: all.sort((a, b) => Number(a.seq) - Number(b.seq)),
    quiesce: { ...quiesce, toSeq: Number(quiesce.toSeq) + 1 },
  }
}
/** An answered `GET` of `path` in the session of `donor` (a bodyless read of the round). */
const readAs = (donor: Rec, path: string): Rec => ({
  ...donor,
  pathAndQuery: path,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"ok":true}',
  responseJson: { ok: true },
})
const withHeaders = (x: Rec, headers: Rec): Rec => ({
  ...x,
  requestHeaders: { ...(isRec(x.requestHeaders) ? x.requestHeaders : {}), ...headers },
})

/** The write's own method, as the override a server may honour. */
const methodOf = (r: Round): string => String(r.at('write').method)
const overriddenByHeader = (r: Round, x: Rec): Rec =>
  withHeaders(x, { 'x-http-method-override': methodOf(r) })
const overriddenByQuery = (r: Round, x: Rec): Rec => ({
  ...x,
  pathAndQuery: withQuery(`_method=${methodOf(r)}`)(String(x.pathAndQuery)),
})
/** Another route than the write's: anything the twin staged there would carry over to its grant. */
const twinRead = (r: Round): Rec => readAs(r.at('self0'), '/offers/o-1/accept')
/** The write's own route: it may open the flow the write then closes. */
const principalRead = (r: Round): Rec =>
  readAs(r.at('alive0'), String(r.at('write').pathAndQuery))
const OVERRIDES: {
  readonly [V in Variant<'overrideReadBeforeControl'>]: (r: Round) => unknown
} = {
  twin_header: r => withRead(r, 'before', 'control', overriddenByHeader(r, twinRead(r))),
  twin_query: r => withRead(r, 'before', 'control', overriddenByQuery(r, twinRead(r))),
  twin_multipart: r =>
    withRead(r, 'before', 'control', {
      ...withHeaders(twinRead(r), { 'content-type': 'multipart/form-data; boundary=kovofuzz' }),
      requestBody: `--kovofuzz\r\nContent-Disposition: form-data; name="_method"\r\n\r\n${methodOf(r)}\r\n--kovofuzz--\r\n`,
    }),
  principal_header: r => withRead(r, 'before', 'deny', overriddenByHeader(r, principalRead(r))),
  principal_query: r => withRead(r, 'before', 'deny', overriddenByQuery(r, principalRead(r))),
}

const OVERLAPPED: { readonly [V in Variant<'writeOverReversalRead'>]: keyof Arms } = {
  self_after: 'self1',
  denied_after_reversal: 'deny2',
  self_reversed: 'self2',
  principal_readback: 'readback',
}
const MASKED: { readonly [V in Variant<'maskRedirectLocation'>]: readonly (keyof Arms)[] } = {
  write: ['write'],
  twin_writes: TWIN_WRITES,
  every_write: EVERY_WRITE,
}

export const R305_K2_FACTORIES = {
  redirectWithoutEffect: (v: Variant<'redirectWithoutEffect'>) => onRound(WITHOUT_EFFECT[v]),
  answerFormWithHtmlPage: (v: Variant<'answerFormWithHtmlPage'>) =>
    onRound(r => patchArms(r, HTML_ARMS[v], answeredLike(HTML_PAGE))),
  upgradeTrialWithoutField: (v: Variant<'upgradeTrialWithoutField'>) =>
    onRound(r => {
      const path = r.premise.requestFieldPath
      const field = Array.isArray(path) && path.length === 1 ? str(path[0]) : null
      return field === null || !isMultipart(r.at('write'))
        ? 'the write is no multipart form'
        : FORM_UPGRADES[v](r, field)
    }),
  overrideReadBeforeControl: (v: Variant<'overrideReadBeforeControl'>) => onRound(OVERRIDES[v]),
  writeOverReversalRead: (v: Variant<'writeOverReversalRead'>) =>
    onRound(r => withRead(r, 'over', OVERLAPPED[v], readAs(r.at('sup'), '/members/m-1/reset'))),
  maskRedirectLocation: (v: Variant<'maskRedirectLocation'>) =>
    onRound(r => patchArms(r, MASKED[v], relocated(withQuery('flash=[redacted]')))),
} as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_K2_VARIANTS,
  factories: R305_K2_FACTORIES,
  families: {
    redirectWithoutEffect: 'r305_k2_self_grant_prg',
    answerFormWithHtmlPage: 'r305_k2_self_grant_prg',
    upgradeTrialWithoutField: 'r305_k2_self_grant_prg',
    overrideReadBeforeControl: 'r305_k2_self_grant_prg',
    writeOverReversalRead: 'r305_k2_self_grant_prg',
    maskRedirectLocation: 'r305_k2_self_grant_prg',
  },
} as const satisfies ParameterizedMutatorFamily<R305K2MutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
