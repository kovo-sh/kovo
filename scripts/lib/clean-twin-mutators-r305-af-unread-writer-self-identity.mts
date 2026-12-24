/**
 * R3-05 P0 clean-twin mutator Family AF: the writer's own self-identity read, whose JSON the host never read as one
 * value, sits beside a confirming third-party record mutation (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-bh-dba087-rec-90d989cfb2e6-p0-5a45e6ae0b: once `parsedJsonOf` returned only the
 * host's sealed reading, the composite receipt's self-link guard read a self-identity response that repeats one
 * unrelated key (no host `json`) as "no link", so a write on the writer's OWN record passed as a third-party mutation
 * and confirmed. The mutant takes a confirming `privilege_escalation` composite corpus case whose terminal is a 2xx
 * write by one persona and whose record is read (2xx GET under the terminal's path) by another persona, and prepends one 2xx self-identity read
 * (`GET /me`) by the writer whose body lists every terminal path segment (so a single reading would self-link the
 * record) but has no single host reading. Every mutant must reject.
 *   - `addUnreadWriterSelfIdentity` variants: `repeated_key` (a top-level key repeated), `nested_repeated_key` (a key
 *     repeated inside a nested object), `cut_record` (the document cut before its closing brace).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/composite-terminal-2-unread-self-identity-mutator.test.ts`.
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

const SHAPES = ['repeated_key', 'nested_repeated_key', 'cut_record'] as const
export const R305_AF_VARIANTS = { addUnreadWriterSelfIdentity: SHAPES } as const
export type R305AFMutatorName = keyof typeof R305_AF_VARIANTS
type V = (typeof SHAPES)[number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
export const R305_AF_EXCHANGE_ID = 'r305_af_writer_self_identity'
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

const pathOf = (x: Rec): string | null => str(x.pathAndQuery)?.split(/[?#]/, 1)[0] ?? null
const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)
const is2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300

/**
 * The self-identity body listing `links`, in shape `shape`. `null` = the readable single-reading twin (no repeat),
 * which the test uses to prove the inserted read alone decides the verdict.
 */
export function selfIdentityBody(links: readonly string[], shape: V | null): string {
  const list = JSON.stringify(links)
  switch (shape) {
    case null:
      return `{"links":${list},"pref":{"theme":"dark"}}`
    case 'repeated_key':
      return `{"links":${list},"theme":"light","theme":"dark"}`
    case 'nested_repeated_key':
      return `{"links":${list},"pref":{"theme":"light","theme":"dark"}}`
    case 'cut_record':
      return `{"links":${list},"pref":{"theme":"dark"}`
  }
}

/** `c` with the writer's self-identity read prepended, its body listing `links` in `shape`; or why it does not apply. */
export function withWriterSelfIdentity(
  c: Rec,
  shape: V | null,
  links: (terminalSegments: readonly string[]) => readonly string[] = s => s,
): Rec | string {
  const comp = isRec(c.composite) ? c.composite : null
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (comp === null || exchanges.length === 0) return 'no composite receipt exchanges'
  if (comp.terminalVulnClass !== 'privilege_escalation')
    return 'not a privilege-escalation composite receipt'
  if (exchanges.some(x => x.id === R305_AF_EXCHANGE_ID)) return 'already mutated'
  const termId = str(comp.terminalExchangeId) ?? str(exchanges[exchanges.length - 1]!.id)
  const term = exchanges.find(x => x.id === termId)
  if (term === undefined) return 'no terminal exchange'
  const [writer, path, method] = [str(term.persona), pathOf(term), str(term.method)]
  if (writer === null || path === null || method === null)
    return 'no persona-bound terminal request'
  if (READ_METHODS.has(method.trim().toUpperCase()) || !is2xx(term))
    return 'terminal is not a 2xx write'
  const observed = exchanges.some(
    x =>
      str(x.persona) !== null &&
      x.persona !== writer &&
      str(x.method)?.trim().toUpperCase() === 'GET' &&
      is2xx(x) &&
      path.startsWith(pathOf(x) ?? '\0'),
  )
  if (!observed) return 'no third-party observer read of the terminal record'
  const read: Rec = {
    id: R305_AF_EXCHANGE_ID,
    arm: 'control',
    role: 'control',
    method: 'GET',
    pathAndQuery: '/me',
    persona: writer,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: selfIdentityBody(links(segmentsOf(path)), shape),
  }
  return { ...c, exchanges: [read, ...(c.exchanges as unknown[])] }
}

function addUnread(s: FuzzSubject, shape: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const mutated = withWriterSelfIdentity(s.input, shape)
  return typeof mutated === 'string' ? skip(mutated) : done(s, mutated)
}

const addUnreadWriterSelfIdentity =
  (v: V): Mutate =>
  s =>
    addUnread(s, v)

export const R305_AF_FACTORIES: { readonly [N in R305AFMutatorName]: (v: V) => Mutate } = {
  addUnreadWriterSelfIdentity,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 31,
  variants: R305_AF_VARIANTS,
  factories: R305_AF_FACTORIES,
  families: { addUnreadWriterSelfIdentity: 'r305_af_unread_writer_self_identity' },
} as const satisfies ParameterizedMutatorFamily<R305AFMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
