/** Turns the requests of one proof round into the steps a reader repeats. */
import type { ReproductionStep } from '../../../../shared/finding-reproduction.ts'
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { ShownText } from '../../../../shared/brands.ts'
import { type JsonPlace, placeNumbers } from '../../../core/json/json-walk.ts'
import { answerChangeOf, answerShows, holdsValue, nameText } from './answer-clue.ts'
import {
  isCutInRecord,
  nameKeyOf,
  type RecordedRequest,
  type SentValue,
} from './recorded-requests.ts'
import { ownComputerNote, redactedCommandOf, sendsKovoCheck } from './redacted-command.ts'
import { code, HIDDEN, joined, type Redactor, say } from './shown-text.ts'

/** What the proof showed, as far as it changes what the steps say. */
export interface ProofFacts {
  /** The finding is about content one request stores and another one shows. */
  readonly storesContent: boolean
  /** The check sent a calculation, and the app worked out its result. */
  readonly computes: boolean
}

/** Equal requests sent one after the other. */
interface Sending {
  readonly first: RecordedRequest
  readonly all: readonly RecordedRequest[]
}

export const accountName = (handle: string, clean: Redactor): ShownText => code(clean.text(handle))

const contentKeyOf = (r: RecordedRequest): string =>
  JSON.stringify([r.method, r.origin, r.pathAndQuery, r.body])

const sentKeyOf = (r: RecordedRequest): string => JSON.stringify([r.account, contentKeyOf(r)])

function sendingsOf(requests: readonly RecordedRequest[]): readonly Sending[] {
  const out: { first: RecordedRequest; all: RecordedRequest[] }[] = []
  for (const r of requests) {
    const last = out.at(-1)
    if (last !== undefined && sentKeyOf(last.first) === sentKeyOf(r)) last.all.push(r)
    else out.push({ first: r, all: [r] })
  }
  return out
}

const isTogether = ({ all }: Sending): boolean =>
  all.slice(1).some((r, i) => r.startedAt < all[i]!.endedAt)

/** The innermost place that holds all of `places`. It passes each place on the way up once, however many stand below it. */
function placeAround(places: readonly JsonPlace[], numberOf: (at: JsonPlace) => number): JsonPlace {
  const way: JsonPlace[] = []
  const heights = new Map<number, number>()
  for (let at: JsonPlace | null = places[0] ?? null; at !== null; at = at.around)
    heights.set(numberOf(at), way.push(at) - 1)
  let top = 0
  for (const place of places)
    for (let at: JsonPlace | null = place; at !== null; at = at.around) {
      const height = heights.get(numberOf(at))
      if (height !== undefined) {
        top = Math.max(top, height)
        break
      }
      // From here up the way is known, and `top` already holds where it ends.
      heights.set(numberOf(at), 0)
    }
  return way[top]!
}

const isInBody = ({ place }: SentValue): boolean => place !== 'query' && place !== 'header'

/** Where a body differs in more than one value: the object or list around them, or the whole body. */
function otherContentsOf(
  values: readonly SentValue[],
  numberOf: (at: JsonPlace) => number,
  clean: Redactor,
): ShownText {
  const places = values.flatMap(({ name }) => (typeof name === 'string' ? [] : [name]))
  // The fields of a form stand in the body itself.
  const name = places.length < values.length ? '' : nameText(placeAround(places, numberOf))
  return name === '' ? say`another body` : say`other contents in ${code(clean.text(name))}`
}

/** The parts in which a request differs from an earlier one, in words; of a body the one place that holds all that differs. */
function differencesOf(
  here: RecordedRequest,
  there: RecordedRequest,
  clean: Redactor,
): ShownText[] {
  const out: ShownText[] = []
  if (here.pathname !== there.pathname) {
    const [a, b] = [code(clean.address(here.pathname)), code(clean.address(there.pathname))]
    out.push(
      a === b ? say`another value in the address ${a}` : say`the address ${a} instead of ${b}`,
    )
  }
  const numberOf = placeNumbers()
  const values = (r: RecordedRequest): ReadonlyMap<string, readonly SentValue[]> => {
    const plain = Object.entries(r.headers)
      .map(([name, value]): SentValue => ({ place: 'header', name, value }))
      .filter(v => clean.value(v) === v.value && !v.value.includes('['))
    return Map.groupBy([...r.sent, ...plain], v => `${v.place} ${nameKeyOf(v, numberOf)}`)
  }
  const [now, before] = [values(here), values(there)]
  const sentAs = (vs: readonly SentValue[]): string => JSON.stringify(vs.map(v => v.value))
  const shown = (vs: readonly SentValue[]): ShownText => {
    const all = joined(vs.map(clean.value), ', ')
    return all === '' ? say`nothing` : code(all)
  }
  const differing = [...new Set([...now.keys(), ...before.keys()])].flatMap(key => {
    const [a, b] = [now.get(key), before.get(key)]
    if (a !== undefined && b !== undefined && sentAs(a) === sentAs(b)) return []
    return [{ a, b, value: (a ?? b)![0]! }]
  })
  const inBody = differing.map(d => d.value).filter(isInBody)
  for (const { a, b, value } of differing) {
    if (inBody.length > 1 && isInBody(value)) {
      if (value === inBody[0]) out.push(otherContentsOf(inBody, numberOf, clean))
      continue
    }
    const name = code(clean.text(nameText(value.name)))
    if (a === undefined) out.push(say`no ${name}`)
    else if (b === undefined) out.push(say`${name} added, with ${shown(a)}`)
    // What differs is hidden on both sides.
    else if (shown(a) === shown(b)) out.push(say`another value in ${name}`)
    else out.push(say`${shown(a)} instead of ${shown(b)} in ${name}`)
  }
  return out
}

/** The steps, one per distinct sending. `policy`: the run's redactor; everything taken from the evidence goes through it. */
export function requestStepsOf(
  requests: readonly RecordedRequest[],
  proof: ProofFacts,
  policy: Redactor,
): readonly ReproductionStep[] {
  const clean = policy.knowing(requests)
  const sendings = sendingsOf(requests)
  const commands: string[] = []
  const filled: string[] = []
  const numberOf = placeNumbers()
  return sendings.map((sending, i): ReproductionStep => {
    const { first: r, all } = sending
    const earlier = sendings.slice(0, i).map(s => s.first)
    const { command, fills } = redactedCommandOf(
      r,
      r.account === null ? null : accountName(r.account, clean),
      clean,
    )
    // Two requests that differ only in hidden values print the same command, and are still two.
    const sent = JSON.stringify([command, contentKeyOf(r)])
    const equal = commands.indexOf(sent)
    commands.push(sent)
    const needed = equal < 0 || earlier[equal]?.account !== r.account ? fills : []
    const filling = JSON.stringify([
      needed,
      r.sent.filter(clean.hides).map(v => [v.place, nameKeyOf(v, numberOf), v.value]),
    ])
    const known = filled.indexOf(filling)
    filled.push(filling)
    return {
      text: joined(
        [
          actionOf(sending, equal, clean),
          equal < 0 ? changeOf(r, earlier, clean) : say``,
          purposeOf(r, proof),
          earlier.some(e => e.origin === r.origin) ? say`` : ownComputerNote(r.origin, clean),
        ],
        ' ',
      ),
      command: equal < 0 ? command : null,
      fills: needed.length > 0 && known >= 0 ? [say`the same as in step ${known + 1}.`] : needed,
      look: joined([answersOf(all, clean), clueOf(r, earlier, proof, clean)], ' '),
    }
  })
}

function actionOf(sending: Sending, equal: number, clean: Redactor): ShownText {
  const { first: r, all } = sending
  const who =
    r.account === null ? say`Without signing in` : say`As ${accountName(r.account, clean)}`
  const what =
    equal < 0
      ? say`send ${code(say`${clean.text(r.method)} ${clean.address(r.pathname)}`)}`
      : say`send the request of step ${equal + 1} again`
  const times =
    all.length === 1
      ? say``
      : say` ${all.length} times${isTogether(sending) ? say`, all at the same time` : say`, one after the other`}`
  const unknown =
    isCutInRecord(r) && (equal >= 0 || all.length > 1)
      ? say` The record lacks a value they send, so they may differ there.`
      : say``
  const inProduction = clean.address(`${r.productionOrigin}${r.pathname}`)
  const there =
    equal < 0 && r.productionOrigin !== null
      ? say` In production the app's pages send it to ${code(inProduction)}; the command asks the lab.`
      : say``
  return say`${who}, ${what}${times}.${there}${unknown}`
}

function changeOf(
  r: RecordedRequest,
  earlier: readonly RecordedRequest[],
  clean: Redactor,
): ShownText {
  const at = earlier.findLastIndex(e => e.method === r.method && e.pathname === r.pathname)
  if (at < 0) return say``
  const parts = differencesOf(r, earlier[at]!, clean)
  return parts.length === 0
    ? say``
    : say`It is the request of step ${at + 1} with ${joined(parts, ', and with ')}.`
}

function purposeOf(r: RecordedRequest, proof: ProofFacts): ShownText {
  const out: ShownText[] = []
  if (proof.storesContent && isStateChangingMethod(r.method)) out.push(say`It stores the content.`)
  if (r.isControl) out.push(say`This is the control: the same thing done in a harmless way.`)
  if (sendsKovoCheck(r))
    out.push(say`Kovo sent a check of its own here; the command has \`alert\` in its place.`)
  return joined(out, ' ')
}

function answersOf(all: readonly RecordedRequest[], clean: Redactor): ShownText {
  const { location } = all[0]!
  const statuses = all.map(r => r.status)
  const distinct = [...new Set(statuses)]
  const listed = distinct.length === 1 ? distinct : statuses
  const said = say`The app answers ${joined(
    listed.map(status => say`${status}`),
    ', ',
  )}`
  return location === null || all.length > 1
    ? say`${said}.`
    : say`${said} and sends the browser on to ${code(clean.address(location))}.`
}

/** A clue the report hides as a whole says so: nobody can look for `[redacted]`. */
const valueNamed = (value: ShownText): ShownText =>
  value === HIDDEN ? say`a value that this report hides` : code(value)

const lookFor = (value: ShownText): ShownText => say`Look for ${valueNamed(value)}`

function clueOf(
  r: RecordedRequest,
  earlier: readonly RecordedRequest[],
  proof: ProofFacts,
  clean: Redactor,
): ShownText {
  const { location, answer } = r
  if (location !== null) {
    const echoed = r.sent.find(s => s.value !== '' && s.value === location)
    return echoed === undefined
      ? say``
      : say`That is the address sent in ${code(clean.text(nameText(echoed.name)))}.`
  }
  if (answer === null) return say`Kovo did not keep the whole answer.`
  const sentBefore = earlier.flatMap((e, step) =>
    isStateChangingMethod(e.method) ? e.sent.map(s => ({ ...s, step: step + 1 })) : [],
  )
  const from = (value: string): ShownText => {
    const s = sentBefore.findLast(b => holdsValue(value, b.value))
    if (s !== undefined)
      return say` It is what step ${s.step} sent in ${code(clean.text(nameText(s.name)))}.`
    const isNew = ![r, ...earlier].some(e => e.sent.some(own => own.value.includes(value)))
    return proof.computes && isNew
      ? say` No request sent this value: the app worked it out from what was sent.`
      : say``
  }
  const at = earlier.findLastIndex(e => e.method === r.method && e.pathname === r.pathname)
  const before = at < 0 ? null : (earlier[at]?.answer ?? null)
  if (before === null) {
    const back = sentBefore
      .filter(s => answerShows(answer, s.value))
      .sort((a, b) => b.value.length - a.value.length)[0]
    return back === undefined
      ? say``
      : say`${lookFor(clean.value(back))} in the answer. It is what step ${back.step} sent in ${code(clean.text(nameText(back.name)))}.`
  }
  const latest = sentBefore.filter(s => s.step === sentBefore.at(-1)?.step && s.value !== '')
  const change = answerChangeOf(
    answer,
    before,
    latest.map(s => s.value),
  )
  switch (change.kind) {
    case 'same':
      return say`The answer is the same as in step ${at + 1}.`
    case 'one': {
      const instead =
        change.before === null
          ? say``
          : say`, where step ${at + 1} had ${valueNamed(clean.answer(change.before))}`
      return say`${lookFor(clean.answer(change.value))} in the answer${instead}.${from(change.value.value)}`
    }
    case 'several':
      return say`The answer differs from the one of step ${at + 1} in several places; the run shows both.`
  }
}
