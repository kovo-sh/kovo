/** Turns the requests of one proof round into the steps a reader repeats. */
import type { ReproductionStep } from '../../../../shared/finding-reproduction.ts'
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { NamedSecret } from '../../../redact.ts'
import { answerChangeOf, answerShows, holdsValue } from './answer-clue.ts'
import type { RecordedRequest, SentValue } from './recorded-requests.ts'
import {
  inNormalBrowser,
  redactedCommandOf,
  sendsKovoCheck,
  type Redactor,
} from './redacted-command.ts'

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

/** Markdown code. A line break or a backtick inside would end it. */
export const code = (text: string): string =>
  `\`${text.replace(/\s+/g, ' ').replaceAll('`', "'")}\``

export const accountName = (handle: string | null): string =>
  handle === null ? 'nobody signed in' : code(handle)

const sentKeyOf = (r: RecordedRequest): string =>
  JSON.stringify([r.account, r.method, r.origin, r.pathAndQuery, r.body])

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

/** The parts in which a request differs from an earlier one, in words. */
function differencesOf(here: RecordedRequest, there: RecordedRequest, clean: Redactor): string[] {
  const out: string[] = []
  if (here.pathname !== there.pathname)
    out.push(`the address ${code(clean(here.pathname))} instead of ${code(clean(there.pathname))}`)
  const values = (
    r: RecordedRequest,
  ): ReadonlyMap<string, SentValue & { readonly all: string }> => {
    const plain = Object.entries(r.headers)
      .filter(([, value]) => clean(value) === value && !value.includes('['))
      .map(([name, value]): SentValue => ({ place: 'header', name, value }))
    const byName = Map.groupBy([...r.sent, ...plain], v => `${v.place} ${v.name}`)
    return new Map(
      [...byName].map(([key, vs]) => [key, { ...vs[0]!, all: vs.map(v => v.value).join(', ') }]),
    )
  }
  const [now, before] = [values(here), values(there)]
  const shown = (text: string): string =>
    text === '' ? 'nothing' : code(clean(inNormalBrowser(text)))
  for (const key of new Set([...now.keys(), ...before.keys()])) {
    const [a, b] = [now.get(key), before.get(key)]
    if (a?.all === b?.all) continue
    const name = code(clean((a ?? b)!.name))
    if (a === undefined) out.push(`no ${name}`)
    else if (b === undefined) out.push(`${name} added, with ${shown(a.all)}`)
    else out.push(`${shown(a.all)} instead of ${shown(b.all)} in ${name}`)
  }
  return out
}

/** The steps, one per distinct sending. `clean` runs over everything taken from the evidence. */
export function requestStepsOf(
  requests: readonly RecordedRequest[],
  proof: ProofFacts,
  clean: Redactor,
  secrets: readonly NamedSecret[],
): readonly ReproductionStep[] {
  const sendings = sendingsOf(requests)
  const commands: string[] = []
  const filled: string[] = []
  return sendings.map((sending, i): ReproductionStep => {
    const { first: r, all } = sending
    const earlier = sendings.slice(0, i).map(s => s.first)
    const { command, fills } = redactedCommandOf(
      r,
      r.account === null ? null : accountName(r.account),
      clean,
      secrets,
    )
    const equal = commands.indexOf(command)
    commands.push(command)
    const needed = equal < 0 || earlier[equal]?.account !== r.account ? fills : []
    const known = filled.indexOf(JSON.stringify(needed))
    filled.push(JSON.stringify(needed))
    return {
      text: [
        actionOf(sending, equal, clean),
        equal < 0 ? changeOf(r, earlier, clean) : '',
        purposeOf(r, proof),
      ]
        .filter(Boolean)
        .join(' '),
      command: equal < 0 ? command : null,
      fills: needed.length > 0 && known >= 0 ? [`the same as in step ${known + 1}.`] : needed,
      look: [answersOf(all, clean), clueOf(r, earlier, proof, clean)].filter(Boolean).join(' '),
    }
  })
}

function actionOf(sending: Sending, equal: number, clean: Redactor): string {
  const { first: r, all } = sending
  const who = r.account === null ? 'Without signing in' : `As ${accountName(r.account)}`
  const what =
    equal < 0
      ? `send ${code(clean(`${r.method} ${r.pathname}`))}`
      : `send the request of step ${equal + 1} again`
  const times =
    all.length === 1
      ? ''
      : ` ${all.length} times${isTogether(sending) ? ', all at the same time' : ', one after the other'}`
  return `${who}, ${what}${times}.`
}

function changeOf(
  r: RecordedRequest,
  earlier: readonly RecordedRequest[],
  clean: Redactor,
): string {
  const at = earlier.findLastIndex(e => e.method === r.method && e.pathname === r.pathname)
  if (at < 0) return ''
  const parts = differencesOf(r, earlier[at]!, clean)
  return parts.length === 0
    ? ''
    : `It is the request of step ${at + 1} with ${parts.join(', and with ')}.`
}

function purposeOf(r: RecordedRequest, proof: ProofFacts): string {
  const out: string[] = []
  if (proof.storesContent && isStateChangingMethod(r.method)) out.push('It stores the content.')
  if (r.isControl) out.push('This is the control: the same thing done in a harmless way.')
  if (sendsKovoCheck(r))
    out.push('Kovo sent a check of its own here; the command has `alert` in its place.')
  return out.join(' ')
}

function answersOf(all: readonly RecordedRequest[], clean: Redactor): string {
  const { location } = all[0]!
  const statuses = new Set(all.map(r => r.status))
  const said =
    statuses.size === 1
      ? `The app answers ${[...statuses].join()}`
      : `The app answers ${all.map(r => r.status).join(', ')}`
  return location === null || all.length > 1
    ? `${said}.`
    : `${said} and sends the browser on to ${code(clean(inNormalBrowser(location)))}.`
}

function clueOf(
  r: RecordedRequest,
  earlier: readonly RecordedRequest[],
  proof: ProofFacts,
  clean: Redactor,
): string {
  const { location, answer } = r
  if (location !== null) {
    const echoed = r.sent.find(s => s.value !== '' && s.value === location)
    return echoed === undefined ? '' : `That is the address sent in ${code(clean(echoed.name))}.`
  }
  if (answer === null) return 'Kovo did not keep the whole answer.'
  const sentBefore = earlier.flatMap((e, step) =>
    isStateChangingMethod(e.method) ? e.sent.map(s => ({ ...s, step: step + 1 })) : [],
  )
  const from = (value: string): string => {
    const s = sentBefore.findLast(b => holdsValue(value, b.value))
    if (s !== undefined) return ` It is what step ${s.step} sent in ${code(clean(s.name))}.`
    const isNew = ![r, ...earlier].some(e => e.sent.some(own => own.value.includes(value)))
    return proof.computes && isNew
      ? ' No request sent this value: the app worked it out from what was sent.'
      : ''
  }
  const at = earlier.findLastIndex(e => e.method === r.method && e.pathname === r.pathname)
  const before = at < 0 ? null : (earlier[at]?.answer ?? null)
  if (before === null) {
    const back = sentBefore
      .filter(s => answerShows(answer, s.value))
      .sort((a, b) => b.value.length - a.value.length)[0]
    return back === undefined
      ? ''
      : `Look for ${code(clean(back.value))} in the answer. It is what step ${back.step} sent in ${code(clean(back.name))}.`
  }
  const latest = sentBefore.filter(s => s.step === sentBefore.at(-1)?.step && s.value !== '')
  const change = answerChangeOf(
    answer,
    before,
    latest.map(s => s.value),
  )
  switch (change.kind) {
    case 'same':
      return `The answer is the same as in step ${at + 1}.`
    case 'one': {
      const instead =
        change.before === null ? '' : `, where step ${at + 1} had ${code(clean(change.before))}`
      return `Look for ${code(clean(change.value))} in the answer${instead}.${from(change.value)}`
    }
    case 'several':
      return `The answer differs from the one of step ${at + 1} in several places; the run shows both.`
  }
}
