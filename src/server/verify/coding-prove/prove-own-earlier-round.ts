/**
 * A proof's own earlier rounds (`layer: verify`, pure over host facts). A proof runs its script twice, so on one live
 * database round 2 is judged beside round 1's whole wire, and round 1's own claim would read as a prior write of the actor.
 * An earlier hop is set aside only when this round sent it again: the same sender, operation, request and status, less
 * the values each round drew or was issued for itself. Whatever such a hop could have granted, its re-run shows the kernel
 * inside this round. Everything else of the earlier round stays for the kernel's own run vetoes:
 *  - a hop with no re-run here, or whose re-run this round's script sent only after its probe (the earlier one came before);
 *  - a hop that names, or was answered with, a value this round sends and never got for itself: state stays with the row it
 *    was written on, a value travels, whole or composed into a longer one. A request the host cannot read (a credential
 *    the script set itself) may carry any, so a round that sent one sets nothing aside.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { canaryByteView, carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { carriesToken, isDecimalIntKey } from '../../kernel/support/carries-token.ts'
import { answered, newTokenForms, sentBy, type Fact } from './prove-fork-native-run.ts'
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
}
/** What the running round's attempt leaves for the proof's later ones. */
export const earlierRoundOf = ({
  exchanges,
  mints,
}: Pick<RoundState, 'exchanges' | 'mints'>): EarlierRound => ({
  exchanges: [...exchanges],
  mints: [...mints.values()].map(({ kind, plaintext }) => ({ kind, plaintext })),
})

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

/** The request headers that shape an answer: a cookie by its names, a credential by its presence, the rest whole. */
function shapingHeaders(f: Fact, renames: Renames): string {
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
    return [[lower, credentials.has(lower) ? '' : renamed(value, renames)]]
  })
  return JSON.stringify(rows.sort())
}

/** Whether `now` is `was` sent again by the same sender, and answered with the same status. */
const isRerun = (was: Fact, now: Fact, renames: Renames): boolean =>
  was.actor === now.actor &&
  was.origin === now.origin &&
  was.method === now.method &&
  was.status !== null &&
  was.status === now.status &&
  renamed(was.pathAndQuery, renames) === now.pathAndQuery &&
  renamed(was.rawRequestBody ?? '', renames) === (now.rawRequestBody ?? '') &&
  shapingHeaders(was, renames) === shapingHeaders(now, new Map())

/** An answer's JSON when it has one lossless reading (`undefined`: no JSON, a repeated key, or a numeral a float loses). */
const jsonOf = (text: string | null): unknown => {
  const wire = parseWireJsonText(text ?? '')
  return wire.kind === 'unique' && wire.exactNumerals.size === 0 ? wire.value : undefined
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
/** Learn the values the re-run `now` was issued where `was` got its own: JSON leaves and `Location` segments. */
function learn(was: Fact, now: Fact, renames: Renames): void {
  const pair = (a: string, b: string): void => {
    if (a !== b && a !== '' && b !== '' && !renames.has(a)) renames.set(a, b)
  }
  pairLeaves(jsonOf(was.rawResponseBody), jsonOf(now.rawResponseBody), pair)
  const segments = (f: Fact): string[] =>
    Object.entries(f.responseHeaders)
      .filter(([name]) => name.trim().toLowerCase() === 'location')
      .flatMap(([, value]) => value.split('/'))
  const [a, b] = [segments(was), segments(now)]
  if (a.length === b.length) a.forEach((v, i) => pair(v, b[i]!))
}

/** Whether an answer shows `v`: a small integer as a whole number, any other value in whatever spelling. */
const tells = (text: string, v: string): boolean =>
  isDecimalIntKey(v) ? carriesToken(text, v) : carriesCanaryBytes(text, v)

/** The hops of one earlier round this round sent again (module doc). */
function rerunHops(
  earlier: EarlierRound,
  state: Pick<RoundState, 'exchanges' | 'mints'>,
  probeAt: number,
  factOf: (ex: RecordedProveExchange) => Fact | undefined,
): readonly Fact[] {
  const drawn: Renames = new Map()
  const own = [...state.mints.values()]
  for (const [i, { kind, plaintext }] of earlier.mints.entries()) {
    if (own[i]?.kind !== kind) break
    if (plaintext !== own[i].plaintext) drawn.set(plaintext, own[i].plaintext)
  }
  const renames: Renames = new Map(drawn)
  const now = state.exchanges.flatMap((ex, i) => {
    const fact = factOf(ex)
    return fact === undefined ? [] : [{ fact, inTime: i <= probeAt }]
  })
  const sentNow = now.flatMap(({ fact }) => sentBy(fact) ?? [])
  if (sentNow.length !== now.length) return []
  const values = new Set(sentNow.flatMap(sent => [...sent.values]))
  const used = new Set<Fact>()
  return earlier.exchanges.flatMap(ex => {
    const was = factOf(ex)
    const byHost = scriptFrameOf(ex).kind === 'unstamped'
    const again =
      was &&
      now.find(
        h =>
          !used.has(h.fact) &&
          (h.inTime || byHost) &&
          [renames, drawn].some(r => isRerun(was, h.fact, r)),
      )
    if (!was || !again) return []
    used.add(again.fact)
    learn(was, again.fact, renames)
    const [sent, resent] = [sentBy(was), sentBy(again.fact)]
    if (sent === null || resent === null) return []
    const [text, retold] = [answered(was), answered(again.fact)]
    const travelled = [...values].some(
      v =>
        (sent.values.has(v) && !resent.values.has(v)) ||
        (!sent.values.has(v) && tells(text, v) && !tells(retold, v)),
    )
    // A value also travels inside a longer one (`v1.<link>`, a base64 pair).
    const ownNow = canaryByteView(`${resent.raw}\n${retold}`)
    const composed = newTokenForms(`${sent.raw}\n${text}`, ownNow).some(form =>
      sentNow.some(({ view }) => view.includes(form)),
    )
    return travelled || composed ? [] : [was]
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
