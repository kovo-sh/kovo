/**
 * Which of a signed-in session's credentials (its cookies, its bearer token) a request to one part of the app carries. A
 * page may send its token to one part only, and an app may refuse a credential it does not expect beside one it takes.
 *
 * What the page itself did decides for the requests it made, by method and path (`pageCredentialUses`). Anywhere else a request carries both,
 * until the app refuses that with a `401`: then the app is asked by harmless reads, and what it takes is remembered for that
 * part of it, which is the deepest directory above the path that holds such an answer. No path, product or framework is
 * named anywhere here.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { untilSettledOrDetached } from '../../core/async/ref-counted-flight.ts'
import type { CredentialPlace, CredentialUse, ResolvedPersona } from '../custody/vault-types.ts'
import { headerCI } from '../../core/http/header-read.ts'

/** What was sent to a page and the status it answered; `nothing`: signed out. */
export interface CredentialAnswer {
  readonly sent: CredentialPlace | 'nothing'
  readonly status: number
}

/** One harmless read, first hop only. `expired`: the shared session classifier calls it a signed-out answer. */
export interface CredentialRead {
  readonly status: number
  readonly expired: boolean
}

/** Null: the app gave no answer. */
export type ReadWith = (sent: CredentialAnswer['sent']) => Promise<CredentialRead | null>

/**
 * Why a question stayed open. `app_answered`: what the app said decides nothing, and it would say the same again.
 * `no_verdict`: a read got no answer, or one of a throttled or failing app, so a later request asks again.
 */
type UndecidedBy = 'app_answered' | 'no_verdict'

export type LearnedPlace =
  | {
      readonly kind: 'learned'
      readonly place: CredentialPlace
      readonly answers: readonly CredentialAnswer[]
    }
  | {
      readonly kind: 'undecided'
      readonly by: UndecidedBy
      readonly answers: readonly CredentialAnswer[]
    }

/** The request that asked is gone, its hold or its caller with it: the app's answer is still open. */
export interface AskerGone {
  readonly kind: 'asker_gone'
}
/** This request got no answer: its own refusal stands. */
interface Unanswered {
  readonly kind: 'unanswered'
}
const UNANSWERED: Unanswered = { kind: 'unanswered' }

/**
 * Where a place comes from: the page made that very request, the app was asked, the operator declared the token and it goes
 * everywhere, or nobody knows and both are sent.
 */
export interface KnownPlace {
  readonly place: CredentialPlace
  readonly from: 'page' | 'app' | 'declared' | 'nowhere'
}

const UNKNOWN_PLACE: KnownPlace = { place: 'both', from: 'nowhere' }
const DECLARED_PLACE: KnownPlace = { place: 'both', from: 'declared' }

/**
 * Whether a refusal of a request sent this way is worth asking the app about. What the page did or the operator said stands;
 * what the app said may be of the pages beside this one, so a page that refuses it is asked about by itself.
 */
export function mayAskAfter({ from }: KnownPlace): boolean {
  switch (from) {
    case 'page':
    case 'declared':
      return false
    case 'app':
    case 'nowhere':
      return true
    default:
      return assertNever(from)
  }
}

/** What the app takes on one path, as its reads showed. */
type AskedUse = Omit<CredentialUse, 'method'>

/** The directories above `path`, deepest first; the root is no part of an app, it is the whole one. */
function partsOf(path: string): string[] {
  const names = path.split('/').filter(Boolean)
  return names.map((_, at) => `/${names.slice(0, names.length - at).join('/')}/`)
}

/**
 * The place for a `method` request to `url`, from what the page did and what the app answered. An answer is only ever read on
 * its own origin. The page's own request of that method comes first: the app is asked by reads alone.
 */
export function placeAt(
  method: string,
  url: URL,
  page: readonly CredentialUse[],
  asked: readonly AskedUse[],
): KnownPlace {
  const here = ({ origin }: AskedUse) => origin === url.origin
  const same = (use: AskedUse) => here(use) && use.path === url.pathname
  const byPage = page.findLast(use => same(use) && use.method === method.toUpperCase())
  if (byPage) return { place: byPage.place, from: 'page' }
  const byApp = asked.findLast(same)
  if (byApp) return { place: byApp.place, from: 'app' }
  for (const part of partsOf(url.pathname)) {
    const under = (use: AskedUse) => here(use) && use.path.startsWith(part)
    const learned = asked.findLast(under)
    if (!learned) continue
    // Two kinds of place under one directory: it is not one part, so nothing is known of its other paths.
    const agrees = [...asked, ...page].filter(under).every(({ place }) => place === learned.place)
    return agrees ? { place: learned.place, from: 'app' } : UNKNOWN_PLACE
  }
  return UNKNOWN_PLACE
}

/** The app let the request in: it answered the page, or said that there is no such page or no such method on it. */
const letIn = ({ status, expired }: CredentialRead): boolean =>
  !expired && ((status >= 200 && status < 300) || status === 404 || status === 405)

/** An app that throttles, fails or stopped waiting for the request says nothing of the credential. */
const decides = ({ status }: CredentialRead): boolean =>
  status < 500 && status !== 429 && status !== 408

/**
 * Ask the app which credential it takes, after it refused `refused.sent`. A credential counts only when the app lets it in and
 * turns a signed-out request away: a page open to everyone tells nothing, and a refusal then stays one.
 */
export async function learnPlace(
  refused: { readonly sent: CredentialPlace; readonly status: number | null },
  read: ReadWith,
): Promise<LearnedPlace> {
  const answers: CredentialAnswer[] = []
  const ask = async (sent: CredentialAnswer['sent']): Promise<CredentialRead | null> => {
    const got = await read(sent)
    if (got !== null) answers.push({ sent, status: got.status })
    return got !== null && decides(got) ? got : null
  }
  const undecided = (by: UndecidedBy): LearnedPlace => ({ kind: 'undecided', by, answers })
  if (refused.status !== null) answers.push({ sent: refused.sent, status: refused.status })
  else {
    // The refused request was a write: only when a read is refused alike is the credential what the app objects to.
    const alike = await ask(refused.sent)
    if (alike === null) return undecided('no_verdict')
    if (letIn(alike)) return undecided('app_answered')
  }
  // A browser adds its cookies by itself, so the token alone comes last.
  for (const place of ['cookie', 'both', 'token'] as const) {
    if (place === refused.sent) continue
    const got = await ask(place)
    if (got === null) return undecided('no_verdict')
    if (!letIn(got)) continue
    const nobody = await ask('nothing')
    if (nobody === null) return undecided('no_verdict')
    return letIn(nobody) ? undecided('app_answered') : { kind: 'learned', place, answers }
  }
  return undecided('app_answered')
}

/**
 * Whether `persona`'s bearer token is its session's own, so the app says where it belongs. One the operator declared goes
 * where the operator said: everywhere.
 */
function sendsOwnToken(persona: ResolvedPersona): boolean {
  if (persona.authKind !== 'login') return false
  const declared = [persona.loginConfig?.headers, persona.extraHeaders, persona.routingHeaders]
  return declared.every(headers => headerCI(headers, 'authorization') === '')
}

/** Whether a credential header rides under `place`. A header that is neither cookie nor bearer always does. */
export function ridesAt(place: CredentialPlace, name: string): boolean {
  const lower = name.toLowerCase()
  switch (place) {
    case 'both':
      return true
    case 'cookie':
      return lower !== 'authorization'
    case 'token':
      return lower !== 'cookie'
    default:
      return assertNever(place)
  }
}

/** Whether the app's answer about a page serves every later request with the same credentials. */
function stands(outcome: LearnedPlace): boolean {
  switch (outcome.kind) {
    case 'learned':
      return true
    case 'undecided':
      return outcome.by === 'app_answered'
    default:
      return assertNever(outcome)
  }
}

interface AskedPage {
  /** The credentials the app was asked with: another sign-in asks again. */
  readonly credential: string
  /** The hold on the app the question is asked in; null: none. */
  readonly hold: string | null
  /** Never rejects: an error belongs to the request that asked. */
  readonly outcome: Promise<LearnedPlace | AskerGone | Unanswered>
  /** What the app said; null while it is asked. */
  answered: LearnedPlace | null
}

interface PersonaPlaces {
  /** What the app takes, by page; {@link placeAt} reads a page's whole part from it. */
  readonly uses: Map<string, AskedUse>
  /** By page: a page that refuses everything says nothing of the ones beside it. */
  readonly asked: Map<string, AskedPage>
}

const pageKey = (url: URL): string => url.origin + url.pathname

const pageUses = (persona: ResolvedPersona): readonly CredentialUse[] =>
  (persona.session?.custodyManifest ?? persona.custodyManifest)?.credentialUses ?? []

/** What the apps of each run answered, by persona; `disposeRun` drops a run's. */
export class CredentialPlaces {
  readonly #byRun = new Map<string, Map<string, PersonaPlaces>>()

  #of(runKey: string, personaId: string): PersonaPlaces {
    const run = this.#byRun.get(runKey) ?? new Map<string, PersonaPlaces>()
    this.#byRun.set(runKey, run)
    const places = run.get(personaId) ?? { uses: new Map(), asked: new Map() }
    run.set(personaId, places)
    return places
  }

  /** What a `method` request of `persona` to `url` carries. */
  at(runKey: string, persona: ResolvedPersona, method: string, url: URL): KnownPlace {
    if (!sendsOwnToken(persona)) return DECLARED_PLACE
    const learned = this.#byRun.get(runKey)?.get(persona.id)?.uses.values() ?? []
    return placeAt(method, url, pageUses(persona), [...learned])
  }

  /**
   * Ask the app once per page and sign-in; whoever is refused there meanwhile waits for the same answer, until its own
   * `deadline`. The question runs in the hold of the request that asks it, so when that one is gone, the next that waits
   * asks: one question at a time, and none once nobody is left. Only the one that asks gets the error of its question.
   * A request with a `hold` of its own on the app never waits for a question asked outside it, whose reads may be parked
   * until that very hold ends: it asks by itself. An answer that is no verdict goes to those that wait for it, and the next
   * request asks again.
   * Nothing is asked or remembered where the operator declared the token: {@link at} would not follow the answer.
   */
  async learn(
    at: { readonly runKey: string; readonly persona: ResolvedPersona; readonly url: URL },
    { credential, hold }: Pick<AskedPage, 'credential' | 'hold'>,
    deadline: AbortSignal,
    ask: () => Promise<LearnedPlace | AskerGone>,
  ): Promise<LearnedPlace | Unanswered> {
    if (!sendsOwnToken(at.persona)) return UNANSWERED
    const { uses, asked } = this.#of(at.runKey, at.persona.id)
    const key = pageKey(at.url)
    for (;;) {
      if (deadline.aborted) return UNANSWERED
      const before = asked.get(key)
      if (before?.credential !== credential) break
      if (before.answered !== null) {
        if (stands(before.answered)) return before.answered
        break
      }
      if (hold !== null && before.hold !== hold) break
      const waited = untilSettledOrDetached(
        before.outcome,
        deadline,
        () => undefined,
        ({ reason }) => reason,
      )
      // `outcome` never rejects: only this request's own deadline does.
      const got = await waited.catch(() => UNANSWERED)
      if (got.kind !== 'asker_gone') return got
    }
    const { promise, resolve } = Promise.withResolvers<LearnedPlace | AskerGone | Unanswered>()
    const page: AskedPage = { credential, hold, outcome: promise, answered: null }
    asked.set(key, page)
    // A request with a hold of its own may have asked since: then only that newer question settles what is known of the page.
    const isCurrent = () => asked.get(key) === page
    let outcome: LearnedPlace | AskerGone | Unanswered = UNANSWERED
    try {
      outcome = await ask()
      if (outcome.kind === 'asker_gone') return UNANSWERED
      page.answered = outcome
      const { origin, pathname: path } = at.url
      if (outcome.kind === 'learned' && isCurrent())
        uses.set(key, { origin, path, place: outcome.place })
      return outcome
    } finally {
      // Taken out before anybody wakes: the next one that waits finds the page free.
      const answered = outcome.kind === 'learned' || outcome.kind === 'undecided'
      if (!answered && isCurrent()) asked.delete(key)
      resolve(outcome)
    }
  }

  /** What the app answered when it was asked about `url` with this very `credential`; empty when it was not. */
  answersAt(
    runKey: string,
    persona: ResolvedPersona,
    url: URL,
    credential: string,
  ): readonly CredentialAnswer[] {
    const page = this.#byRun.get(runKey)?.get(persona.id)?.asked.get(pageKey(url))
    return page?.credential === credential ? (page.answered?.answers ?? []) : []
  }

  disposeRun(runKey: string): void {
    this.#byRun.delete(runKey)
  }
}
