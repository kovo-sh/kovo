/**
 * A proof's own earlier rounds (`layer: verify`, pure over host facts). A proof runs its script twice, so on one live
 * database round 2 is judged beside round 1's whole wire, and round 1's own claim would read as a prior write of the actor.
 * An earlier hop is set aside only when this round sent it again: the same sender, operation, request and status, less
 * the values each round drew or was issued for itself. Whatever such a hop could have granted, its re-run shows the kernel
 * inside this round. Everything else of the earlier round stays for the kernel's own run vetoes:
 *  - a hop with no re-run here, or whose re-run this round's script sent only after its probe (the earlier one came before);
 *  - a hop that names, or was answered with, a value this round sends and never got for itself: state stays with the row it
 *    was written on, a value travels, whole or composed into a longer one. A request the host cannot read (a credential
 *    the script set itself, a lossy body) may carry any, so a round that sent one sets nothing aside. A whole body of no
 *    modeled envelope (a file upload) is read as text: each word of it counts as a value.
 *  - a hop whose answer the host could not read whole ({@link losesValue}): what it hides may be what travelled. A cookie
 *    it set is no such value: the re-run set its own, and a round whose script pasted one is unreadable already.
 * A multipart boundary is framing, drawn per send, so two bodies are compared part by part.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI, isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { sealedBodyText } from '../../kernel/support/body-presence.ts'
import { canaryByteView, carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { carriesToken, isDecimalIntKey } from '../../kernel/support/carries-token.ts'
import { strictMultipartEnvelope } from '../../kernel/support/object-address-planes.ts'
import { multipartBoundaryOf } from '../../protocol/multipart-envelope.ts'
import {
  answered,
  composedAround,
  losesValue,
  newTokens,
  sentBy,
  type Fact,
  type Sent,
} from './prove-fork-native-run.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'

/** Live counter (delta = hops): an earlier round's own hops a DB bracket was not judged beside. */
export const DB_OWN_EARLIER_ROUND_SET_ASIDE = 'coding_prove.db_bracket.own_earlier_round_set_aside'

/** One finished round attempt of the running proof: its hops in record order and its host draws in mint order. */
export interface EarlierRound {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly mints: readonly { readonly kind: string; readonly plaintext: string }[]
  /** Whether it ran on a fork of the target: then no later round of the proof may run on the live one. */
  readonly onFork: boolean
}
/** What the running round's attempt leaves for the proof's later ones. */
export const earlierRoundOf = ({
  exchanges,
  mints,
  fork,
}: Pick<RoundState, 'exchanges' | 'mints' | 'fork'>): EarlierRound => ({
  exchanges: [...exchanges],
  mints: [...mints.values()].map(({ kind, plaintext }) => ({ kind, plaintext })),
  onFork: fork.served.length > 0,
})

/** A hop the host sent itself: a control or a peer run, which it sends again in every round. */
const isHostHop = (ex: RecordedProveExchange): boolean => scriptFrameOf(ex).kind === 'unstamped'

/** The earlier round's own values, each with the one this round holds in its place. */
type Renames = Map<string, string>

const isWordChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c.toLowerCase() !== c.toUpperCase() || (c >= '0' && c <= '9'))

/** `text` with every renamed value that stands alone in it replaced, in one pass (the longest value first). */
function renamed(text: string, renames: Renames): string {
  const keys = [...renames.keys()].sort((a, b) => b.length - a.length)
  let out = ''
  for (let i = 0; i < text.length;) {
    const key = keys.find(
      k =>
        text.startsWith(k, i) &&
        !(isWordChar(text[i - 1]) && isWordChar(k[0])) &&
        !(isWordChar(text[i + k.length]) && isWordChar(k.at(-1))),
    )
    out += key === undefined ? text[i] : renames.get(key)
    i += key?.length ?? 1
  }
  return out
}

/** What a request says, its multipart framing aside: the texts of its body and its `boundary` (`null`: not framed). */
function framing(f: Fact): { readonly boundary: string | null; readonly texts: readonly string[] } {
  const body = f.rawRequestBody ?? ''
  const boundary = multipartBoundaryOf(headerCI(f.requestHeaders, 'content-type'), undefined)
  const env = boundary === null ? null : strictMultipartEnvelope(boundary, body)
  if (env === null) return { boundary: null, texts: [body] }
  const parts = env.parts.flatMap(p => [p.rawHeaders, p.rawBody])
  return { boundary, texts: [env.preamble, ...parts, env.epilogue] }
}

/** The request headers that shape an answer: a cookie by its names, a credential by its presence, the rest whole. */
function shapingHeaders(f: Fact, boundary: string | null, renames: Renames): string {
  const credentials = new Set([
    ...CREDENTIAL_HEADERS,
    ...(f.wireCredentialProvenance?.vaultHeaderNames ?? []),
  ])
  const rows = Object.entries(f.requestHeaders ?? {}).flatMap(([name, value]) => {
    const lower = name.trim().toLowerCase()
    if (isVolatileTransportHeader(lower) || lower === 'content-length') return []
    if (lower === 'cookie')
      return [
        [
          lower,
          value
            .split(';')
            .map(c => c.split('=')[0]!.trim())
            .sort(),
        ],
      ]
    const said = lower === 'content-type' && boundary !== null ? value.replace(boundary, '') : value
    return [[lower, credentials.has(lower) ? '' : renamed(said, renames)]]
  })
  return JSON.stringify(rows.sort())
}

/** Whether `now` is `was` sent again by the same sender, and answered with the same status. */
function isRerun(was: Fact, now: Fact, renames: Renames): boolean {
  const sameOperation =
    was.actor === now.actor &&
    was.origin === now.origin &&
    was.method === now.method &&
    was.status !== null &&
    was.status === now.status &&
    renamed(was.pathAndQuery, renames) === now.pathAndQuery
  if (!sameOperation) return false
  const [a, b] = [framing(was), framing(now)]
  return (
    (a.boundary === null) === (b.boundary === null) &&
    a.texts.length === b.texts.length &&
    a.texts.every((text, i) => renamed(text, renames) === b.texts[i]) &&
    shapingHeaders(was, a.boundary, renames) === shapingHeaders(now, b.boundary, new Map())
  )
}

/** Pair each scalar two answers of one shape hold at the same place. */
function pairLeaves(was: unknown, now: unknown, pair: (was: string, now: string) => void): void {
  const open: [unknown, unknown][] = [[was, now]]
  for (const [a, b] of open) {
    if (typeof a === 'object' && a !== null && typeof b === 'object' && b !== null)
      open.push(...Object.entries(a).map(([k, v]): [unknown, unknown] => [v, Reflect.get(b, k)]))
    else if (typeof a === 'string' && typeof b === 'string') pair(a, b)
    else if (typeof a === 'number' && typeof b === 'number')
      pair(JSON.stringify(a), JSON.stringify(b))
  }
}
// @syntactic-regex: lexer RFC 3986 §2.2 component delimiters
const URL_DELIMITERS = /[/?#&=]/
/**
 * Learn the values the re-run `now` was issued where `was` got its own: JSON leaves and `Location` parts. One small number
 * may stand for two things (a count, then a row id), so its `first` and its `latest` counterpart are kept apart.
 */
function learn(was: Fact, now: Fact, first: Renames, latest: Renames): void {
  const pair = (a: string, b: string): void => {
    if (a === b || a === '' || b === '') return
    if (!first.has(a)) first.set(a, b)
    latest.set(a, b)
  }
  const [told, again] = [was, now].map(f => parseWireJsonText(f.rawResponseBody ?? ''))
  if (told?.kind === 'unique' && again?.kind === 'unique') {
    // A numeral a double loses (a 64-bit id) pairs by its wire text; its double reading is no value of the round.
    const lossy = new Set([...told.exactNumerals.values()].map(raw => JSON.stringify(Number(raw))))
    pairLeaves(told.value, again.value, (v, w) => (lossy.has(v) ? undefined : pair(v, w)))
    for (const [at, raw] of told.exactNumerals) pair(raw, again.exactNumerals.get(at) ?? '')
  }
  const segments = (f: Fact): string[] =>
    Object.entries(f.responseHeaders)
      .filter(([name]) => name.trim().toLowerCase() === 'location')
      .flatMap(([, value]) => value.split(URL_DELIMITERS))
  const [a, b] = [segments(was), segments(now)]
  if (a.length === b.length) a.forEach((v, i) => pair(v, b[i]!))
}

/** Whether an answer shows `v`: a small integer as a whole number, any other value in whatever spelling. */
const tells = (text: string, v: string): boolean =>
  isDecimalIntKey(v) ? carriesToken(text, v) : carriesCanaryBytes(text, v)

// @syntactic-regex: lexer UAX #29 §4 letters and digits — word boundaries only
const NOT_WORD = /[^\p{L}\p{N}]+/u
const wordsOf = (text: string): ReadonlySet<string> =>
  new Set(
    canaryByteView(text)
      .split(NOT_WORD)
      .filter(w => w !== ''),
  )

/** What a hop sent; `text`: a whole body no envelope models (a file upload), whose values have no slot (else empty). */
interface RoundSent extends Sent {
  readonly text: string
}
function roundSentBy(f: Fact): RoundSent | null {
  const sent = sentBy(f)
  if (sent !== null) return { ...sent, text: '' }
  const body = sealedBodyText(f.rawRequestBody)
  // U+FFFD: bytes the recorded text lost, so two unlike files may read alike.
  if (body === null || body.includes('\ufffd')) return null
  const rest = sentBy({ ...f, rawRequestBody: null })
  if (rest === null) return null
  const raw = `${rest.raw}\n${body}`
  const [presented, valued] = [rest.presented, rest.valued].map(
    said => `${said}\n${canaryByteView(body)}`,
  ) as [string, string]
  return { values: rest.values, raw, view: canaryByteView(raw), presented, valued, text: body }
}

/** The hops of one earlier round this round sent again (module doc). */
function rerunHops(
  earlier: EarlierRound,
  state: Pick<RoundState, 'exchanges' | 'mints'>,
  probeAt: number,
  factOf: (ex: RecordedProveExchange) => Fact | undefined,
): readonly Fact[] {
  const drawn: Renames = new Map()
  const draws = [...state.mints.values()]
  for (const [i, { kind, plaintext }] of earlier.mints.entries()) {
    if (draws[i]?.kind !== kind) break
    if (plaintext !== draws[i].plaintext) drawn.set(plaintext, draws[i].plaintext)
  }
  const [first, latest]: [Renames, Renames] = [new Map(drawn), new Map(drawn)]
  const now = state.exchanges.flatMap((ex, i) => {
    const fact = factOf(ex)
    return fact === undefined ? [] : [{ fact, inTime: i <= probeAt, byHost: isHostHop(ex) }]
  })
  const sentNow = now.flatMap(({ fact }) => roundSentBy(fact) ?? [])
  if (sentNow.length !== now.length) return []
  const values = new Set(sentNow.flatMap(sent => [...sent.values]))
  const words = wordsOf(sentNow.map(sent => sent.text).join('\n'))
  const used = new Set<Fact>()
  return earlier.exchanges.flatMap(ex => {
    const was = factOf(ex)
    const byHost = isHostHop(ex)
    const again =
      was &&
      now.find(
        h =>
          !used.has(h.fact) &&
          (h.inTime || (byHost && h.byHost)) &&
          [first, latest, drawn].some(r => isRerun(was, h.fact, r)),
      )
    if (!was || !again) return []
    used.add(again.fact)
    learn(was, again.fact, first, latest)
    const [sent, resent] = [roundSentBy(was), roundSentBy(again.fact)]
    if (sent === null || resent === null || losesValue(was)) return []
    const text = `${sent.text}\n${answered(was)}`
    const retold = `${resent.text}\n${answered(again.fact)}`
    const travelled = [...values].some(
      v =>
        (sent.values.has(v) && !resent.values.has(v)) ||
        (!sent.values.has(v) && tells(text, v) && !tells(retold, v)),
    )
    // A value also travels inside a longer one (`v1.<link>`, a base64 pair).
    const [told, own] = [`${sent.raw}\n${text}`, `${resent.raw}\n${retold}`]
    const tokens = newTokens(told, canaryByteView(own))
    const composed = sentNow.some(now => composedAround(now, tokens))
    const ownWords = words.size === 0 ? words : wordsOf(own)
    const uploaded =
      words.size > 0 && [...wordsOf(told)].some(w => words.has(w) && !ownWords.has(w))
    return travelled || uploaded || composed ? [] : [was]
  })
}

/** `prior` without the hops of this proof's own earlier rounds that this round sent again. */
export function withoutOwnEarlierRounds(
  factLog: HostFactLog,
  state: Pick<RoundState, 'exchanges' | 'mints' | 'earlierRounds'>,
  prior: readonly RawFactExchangeInput[],
  onCounter: ((name: string, delta?: number) => void) | undefined,
): readonly RawFactExchangeInput[] {
  const slot = probeSlotOf(state.exchanges)
  if (slot.kind === 'none') return prior
  // A bound probe the host re-sent inside its bracket carries the tag twice: the first one is the earliest cutoff.
  const probeAt = slot.kind === 'one' ? state.exchanges.indexOf(slot.probe) : slot.tag.steps[0]! - 1
  const factOf = (ex: RecordedProveExchange): Fact | undefined => factLog.getExchange(ex.exchangeId)
  const rerun = state.earlierRounds.flatMap(round => rerunHops(round, state, probeAt, factOf))
  const aside = new Set(rerun.map(f => f.exchangeId))
  if (aside.size > 0) onCounter?.(DB_OWN_EARLIER_ROUND_SET_ASIDE, aside.size)
  return prior.filter(p => !aside.has(p.exchangeId))
}
