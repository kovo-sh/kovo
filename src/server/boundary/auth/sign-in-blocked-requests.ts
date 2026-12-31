/**
 * The one record of what a sign-in's browsers did, in order: each opening of the sign-in page, every request that Kovo itself
 * refused (its egress proxy, its router, the judge of the page's writes in `form-login-write-guard.ts`), where the windows
 * went and what the lab's provider answered. Nothing is taken out of it while a sign-in goes on: what a control led to that the sign-in did not go
 * through stays, marked as that. `sign-in-cause.ts` chooses the cause from it once the sign-in has failed.
 *
 * A sign-in page whose script Kovo refused renders no form, which looks exactly like a wrong sign-in URL: naming the refused
 * request tells the two apart. Secret-free: `origin + pathname` only, and no hidden value (`hideValues`).
 */
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import type { EgressDenyCode } from '../egress/gateway.ts'
import { asksFirestore } from '../egress/lab-firestore-service.ts'
import { hideValues, shownAddress, shownPath } from './login-observation.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { unansweredNavigation, type UnansweredNavigation } from './sign-in-lab-reachability.ts'
import type { PageOpening } from './sign-in-observation.ts'
import { navigatesWindow } from './sign-in-page-activity.ts'
import type {
  HeldBackRequest,
  SignInBlockedRequest,
  SignInRefuser,
  UnopenedPage,
} from './sign-in-seen.ts'

/** A request the sign-in browser's own router stopped before it reached the proxy. */
export interface RefusedHop {
  readonly url: URL
  readonly resourceType: string
  readonly reason: string
  readonly refusedBy: Extract<SignInRefuser, 'kovo' | 'origin_limit'>
  /** It carried the password or the code Kovo had just typed. */
  readonly carriesSecret: boolean
  /** It was the sign-in page's own navigation, and its host resolved to no address at all. */
  readonly unresolvedNavigation: boolean
  /** It asked for the lab's own http address over https (`httpsAskedOfLab`): the page gets nothing of the app there. */
  readonly overHttps: boolean
}

interface ProxyDenial {
  readonly url: string
  readonly origin: string
  readonly code: EgressDenyCode
  readonly reason: string
}

/** A request the judge of the page's writes refused, or a redirect that would have repeated one. */
export interface RefusedWrite extends ProxyDenial {
  readonly method: string
  /** It may have been the sign-in itself; anything else the page sent in the background took nothing away. */
  readonly lostSignIn: boolean
  /** As in {@link HeldBackRequest}. */
  readonly makesNothing: boolean
}

/** What the CDP gate refused, by the rule that refused it: each kind holds only what its own rule can tell. */
export type SignInGateRefusal =
  | (RefusedWrite & { readonly kind: 'write' })
  /** At a sign-in service of the lab. `gotPast`: what Kovo typed has left since, so the page got past it and it cost nothing. */
  | (RefusedWrite & { readonly kind: 'at_service'; readonly gotPast: () => boolean })
  /** Where a redirect led is no address this sign-in may go to, whatever its method; what refused it says who can change that. */
  | ({ readonly kind: 'redirect' } & Pick<RefusedHop, 'url' | 'reason' | 'refusedBy' | 'overHttps'>)
  /** The lab lists that outside host, and the request was no part of the page that Kovo loads from one. */
  | { readonly kind: 'listed_host'; readonly url: URL; readonly reason: string }
  /** Nothing a sign-in page needs to send, or a request Kovo failed to judge. */
  | { readonly kind: 'kovo'; readonly url: URL; readonly reason: string }

/** How much a refused request can have cost: it handed over the secret, it may have been needed, or it took nothing away. */
type RefusalCost = 'nothing' | 'maybe' | 'secret'
const COSTS: readonly RefusalCost[] = ['nothing', 'maybe', 'secret']

/** One refusal of Kovo's own, whatever part of Kovo made it. */
interface Refusal extends ProxyDenial {
  /** Null for all but a {@link RefusedWrite}. */
  readonly method: string | null
  readonly refusedBy: SignInRefuser
  readonly overHttps: boolean
  /** The router knows it; for every other refusal the page tells it, and null until then. */
  readonly resourceType: string | null
  readonly cost: RefusalCost
  /** As in {@link HeldBackRequest}. */
  readonly makesNothing: boolean
  /** Asked once the sign-in is over: `cost` was nothing after all. */
  readonly gotPast: () => boolean
  readonly unresolvedNavigation: boolean
}

const at = ({ href, origin }: URL) => ({ url: href, origin, code: 'scope_denied' as const })
const PLAIN = {
  ...{ method: null, resourceType: null, overHttps: false, unresolvedNavigation: false },
  gotPast: () => false,
  makesNothing: false,
} as const

function gateRefusal(refusal: SignInGateRefusal): Refusal {
  switch (refusal.kind) {
    case 'write': {
      const { method, url, origin, code, reason, lostSignIn, makesNothing } = refusal
      const cost = lostSignIn ? 'maybe' : 'nothing'
      const by = { cost, makesNothing, refusedBy: 'write_gate' } as const
      return { ...PLAIN, method, url, origin, code, reason, ...by }
    }
    case 'at_service': {
      const { gotPast } = refusal
      return { ...gateRefusal({ ...refusal, kind: 'write' }), gotPast }
    }
    case 'redirect': {
      const { url, reason, refusedBy, overHttps } = refusal
      const by = refusedBy === 'origin_limit' ? 'redirect_address' : refusedBy
      return { ...PLAIN, ...at(url), reason, cost: 'maybe', refusedBy: by, overHttps }
    }
    case 'listed_host':
    case 'kovo': {
      const { kind, url, reason } = refusal
      const refusedBy = kind === 'kovo' ? 'kovo' : 'write_gate'
      return { ...PLAIN, ...at(url), reason, cost: 'nothing', refusedBy }
    }
    default:
      return assertNever(refusal)
  }
}

function hopRefusal(hop: RefusedHop): Refusal {
  const { url, reason, resourceType, refusedBy, overHttps, unresolvedNavigation } = hop
  const cost = hop.carriesSecret ? 'secret' : overHttps ? 'maybe' : 'nothing'
  const known = { resourceType, overHttps, unresolvedNavigation }
  return { ...PLAIN, ...known, ...at(url), reason, refusedBy, cost }
}

/** An address the sign-in went to without getting a page, and why. */
export interface FailedWindow {
  /** Host, port and path, never a query or a fragment. */
  readonly address: string
  /** Else a request of the page that a control led to. */
  readonly inWindow: boolean
  readonly why:
    /** `ledNowhere`: as in {@link SignInBlockedRequest}. */
    | { readonly kind: 'refused'; readonly reason: string; readonly ledNowhere: boolean }
    | { readonly kind: 'unanswered'; readonly observed: UnansweredNavigation['observed'] }
    /** Nothing had come back when Kovo stopped looking. */
    | { readonly kind: 'still_waiting' }
}

type WindowVisit = Exclude<FailedWindow['why'], { kind: 'refused' }> | { readonly kind: 'answered' }

/** What the lab's fake sign-in provider said of the account: `asked` until it sent the browser back to the app. */
export type ProviderAnswer = 'not_asked' | 'asked' | 'accepted'

type SignInSight =
  | { readonly kind: 'opening'; readonly opening: PageOpening }
  | { readonly kind: 'refused'; readonly refusal: Refusal }
  | { readonly kind: 'window'; readonly address: string; readonly visit: WindowVisit }
  | { readonly kind: 'provider'; readonly answer: ProviderAnswer }

/** One way the sign-in tried: from an opening of the page, or from the press of a control, until the next one. */
interface Attempt {
  ledNowhere: boolean
  /** Where each refusal of this attempt stands in the record: a page that asks again and again was refused once. */
  readonly refusals: Map<string, number>
}

const addressOf = ({ host, pathname }: URL): string => `${host}${pathname}`

/** The record of one sign-in. The proxy, the router and the gate tell it each refusal, the page what kind of resource it was. */
export interface SignInBlockRecorder {
  attach(page: Pick<AuthBrowserPage, 'on'>): void
  /** Follows where the windows of `context` go, its page and every popup. */
  attachWindows(context: Pick<AuthBrowserContext, 'on'>): void
  onDenied(denial: ProxyDenial): void
  onRefusedWrite(refusal: SignInGateRefusal): void
  onRefusedHop(hop: RefusedHop): void
  /** The sign-in page is opened in a new browser; the returned call tells how that went. */
  openPage(): (opening: PageOpening) => void
  onProvider(answer: Exclude<ProviderAnswer, 'not_asked'>): void
  /** The network of the computer changed under the sign-in, which now begins anew: what it saw so far says nothing of it. */
  startOver(): void
  /**
   * Returns a call for a control the sign-in did not go through: what was refused since, and until the page is opened again,
   * cost it nothing.
   */
  checkpoint(): () => void
  /** Every request Kovo refused, without `hidden` (`HiddenValues.everywhere`). */
  blockedRequests(hidden: readonly string[]): SignInBlockedRequest[]
  /**
   * The requests of the page that its judge kept from an origin that `counts`, without `hidden`: for a sign-in that worked. What
   * a control led to in vain, or the page got past, took nothing away.
   */
  heldBack(hidden: readonly string[], counts: (origin: string) => boolean): HeldBackRequest[]
  /** The sign-in page's own navigation the router stopped because its host resolved to no address, or null. */
  unresolvedNavigation(): UnansweredNavigation | null
  /** Every address the sign-in went to in vain: those of windows, and of requests a control led to. */
  failedWindows(hidden: readonly string[]): FailedWindow[]
  /** How the page was opened last. */
  opening(): PageOpening
  provider(): ProviderAnswer
}

/**
 * What one proxy refusal covers. A plain-HTTP refusal names the request's own URL. An HTTPS refusal happens at
 * CONNECT, before any path is sent: the proxy reports the bare origin (`url === origin`), and the refused tunnel
 * carried every request the page made to that origin.
 */
type RefusalScope = { kind: 'request'; url: string } | { kind: 'tunnel'; origin: string }

function refusalScope({ url, origin }: ProxyDenial): RefusalScope {
  return url === origin
    ? { kind: 'tunnel', origin: normalizedOrigin(origin) ?? origin }
    : { kind: 'request', url }
}

function normalizedOrigin(url: string): string | null {
  return URL.canParse(url) ? new URL(url).origin : null
}

interface AnnouncedRequest {
  readonly url: string
  readonly resourceType: string
}

/** The page's own requests a refusal covers, needed ones first; empty when the page announced none of them. */
function coveredRequests(
  scope: RefusalScope,
  announced: ReadonlyMap<string, string>,
): AnnouncedRequest[] {
  const covered: AnnouncedRequest[] = []
  switch (scope.kind) {
    case 'request': {
      const resourceType = announced.get(scope.url)
      if (resourceType !== undefined) covered.push({ url: scope.url, resourceType })
      break
    }
    case 'tunnel':
      for (const [url, resourceType] of announced) {
        if (normalizedOrigin(url) === scope.origin) covered.push({ url, resourceType })
      }
      break
    default:
      assertNever(scope)
  }
  return covered.sort(
    (a, b) => Number(canStopSignIn(b.resourceType)) - Number(canStopSignIn(a.resourceType)),
  )
}

/**
 * By rule, code, method, origin and path: a refused poll is sent again and again, each time with another query. One that makes
 * nothing never stands for another write to the same address.
 */
const placeOf = ({ refusedBy, code, method, origin, url, makesNothing }: Refusal): string =>
  [refusedBy, code, method, makesNothing, origin + new URL(url).pathname].join(' ')

const ofFirestore = ({ url }: { readonly url: string }): boolean => asksFirestore(new URL(url))

/** At Firestore all changes go to one address, and only the reason names what each was for. */
const keyOf = (refusal: Refusal): string =>
  ofFirestore(refusal) ? `${placeOf(refusal)} ${refusal.reason}` : placeOf(refusal)

const costOf = (cost: RefusalCost): number => COSTS.indexOf(cost)

export function createSignInBlockRecorder(): SignInBlockRecorder {
  const record: Array<{ readonly sight: SignInSight; readonly attempt: Attempt }> = []
  /** What the pages announced, to tell what kind of resource a refused request was. */
  const resourceTypes = new Map<string, string>()
  const newAttempt = (): Attempt => ({ ledNowhere: false, refusals: new Map() })
  let attempt = newAttempt()
  const note = (sight: SignInSight): void => void record.push({ sight, attempt })
  const noteRefusal = (refusal: Refusal): void => {
    const key = keyOf(refusal)
    // A page tries a refused change again when the sign-in is over, and then it is refused for that alone.
    if (
      refusal.cost === 'nothing' &&
      ofFirestore(refusal) &&
      record.some(
        ({ sight }) =>
          sight.kind === 'refused' &&
          sight.refusal.cost !== 'nothing' &&
          placeOf(sight.refusal) === placeOf(refusal),
      )
    )
      return
    const index = attempt.refusals.get(key)
    const known = index === undefined ? undefined : record[index]?.sight
    if (index === undefined || known?.kind !== 'refused') {
      attempt.refusals.set(key, record.length)
      note({ kind: 'refused', refusal })
    } else if (costOf(refusal.cost) >= costOf(known.refusal.cost))
      record[index] = { sight: { kind: 'refused', refusal }, attempt }
  }
  /**
   * Whether the page that was open at `index` of the record stands at `address`: a window went there last, and got an answer. The
   * sign-in page itself is none of these before its browser went on from it: what it writes there may be the sign-in.
   */
  const isOpenPage = (index: number, address: string): boolean => {
    const open = record.findLast(
      ({ sight: { kind } }, i) => i < index && (kind === 'window' || kind === 'opening'),
    )?.sight
    if (open?.kind !== 'window' || open.address !== address) return false
    const ended = record.findLast(
      ({ sight }) => sight.kind === 'window' && sight.address === address,
    )
    return ended?.sight.kind === 'window' && ended.sight.visit.kind === 'answered'
  }
  /** Each refusal with what kind of request it was, once per rule and address: of several attempts the one that counts. */
  const refusals = () => {
    const seen = new Map<
      string,
      Refusal & { url: string; couldStop: boolean; ledNowhere: boolean; toOwnPage: boolean }
    >()
    for (const [index, { sight, attempt: during }] of record.entries()) {
      if (sight.kind !== 'refused') continue
      const { refusal } = sight
      // Fail closed: only a request the page announced can attest that the refusal took something it needed.
      const [asked] =
        refusal.resourceType === null ? coveredRequests(refusalScope(refusal), resourceTypes) : []
      const cost = refusal.gotPast() ? 'nothing' : refusal.cost
      const resourceType = refusal.resourceType ?? asked?.resourceType ?? null
      const couldStop =
        cost === 'secret' ||
        (cost === 'maybe' && resourceType !== null && canStopSignIn(resourceType))
      const url = asked?.url ?? refusal.url
      const { ledNowhere } = during
      const key = keyOf(refusal)
      const known = seen.get(key)
      const counts =
        known === undefined ||
        (known.ledNowhere === ledNowhere ? couldStop && !known.couldStop : known.ledNowhere)
      if (!counts) continue
      const byScript = resourceType === 'fetch' || resourceType === 'xhr'
      const toOwnPage = byScript && isOpenPage(index, addressOf(new URL(url)))
      seen.set(key, { ...refusal, resourceType, url, couldStop, ledNowhere, toOwnPage })
    }
    return [...seen.values()]
  }
  const last = <Kind extends SignInSight['kind']>(kind: Kind) =>
    record.findLast(({ sight }) => sight.kind === kind)?.sight as
      | Extract<SignInSight, { kind: Kind }>
      | undefined
  return {
    attach(page) {
      page.on?.('request', (raw: unknown) => {
        const req = raw as { url?: () => string; resourceType?: () => string } | null
        const url = req?.url?.()
        const type = req?.resourceType?.()
        if (url !== undefined && type !== undefined) resourceTypes.set(url, type)
      })
    },
    attachWindows(context) {
      const visit = (raw: string, outcome: WindowVisit): void => {
        const url = URL.parse(raw)
        if (url?.protocol === 'http:' || url?.protocol === 'https:')
          note({ kind: 'window', address: addressOf(url), visit: outcome })
      }
      context.on?.('request', request => {
        if (navigatesWindow(request)) visit(request.url(), { kind: 'still_waiting' })
      })
      context.on?.('response', response => {
        const request = response.request()
        if (!navigatesWindow(request)) return
        const none = unansweredNavigation(response)
        const { observed } = none ?? {}
        visit(
          request.url(),
          observed === undefined ? { kind: 'answered' } : { kind: 'unanswered', observed },
        )
      })
      context.on?.('requestfailed', request => {
        if (!navigatesWindow(request)) return
        // A navigation that another one replaced, or that turned into a download, was given up by the browser itself.
        const gaveUp = request.failure?.()?.errorText === 'net::ERR_ABORTED'
        visit(
          request.url(),
          gaveUp ? { kind: 'answered' } : { kind: 'unanswered', observed: 'failed' },
        )
      })
    },
    // The proxy's credential challenge is the start of every connection (Chromium answers it and sends the request
    // again), never a refusal. A page that retries a refused request is one refusal.
    onDenied({ url, origin, code, reason }) {
      if (code === 'proxy_auth_required') return
      noteRefusal({ ...PLAIN, url, origin, code, reason, cost: 'maybe', refusedBy: 'kovo' })
    },
    onRefusedWrite: refusal => noteRefusal(gateRefusal(refusal)),
    onRefusedHop: hop => noteRefusal(hopRefusal(hop)),
    openPage() {
      attempt = newAttempt()
      const tell = (opening: PageOpening): void => note({ kind: 'opening', opening })
      // It answers for itself from now on, also when its browser never starts.
      tell({ kind: 'not_yet' })
      return tell
    },
    onProvider: answer => note({ kind: 'provider', answer }),
    startOver() {
      record.length = 0
      attempt = newAttempt()
    },
    checkpoint() {
      const started = newAttempt()
      attempt = started
      return () => void (started.ledNowhere = true)
    },
    opening: () => last('opening')?.opening ?? { kind: 'not_yet' },
    provider: () => last('provider')?.answer ?? 'not_asked',
    unresolvedNavigation() {
      const hop = refusals().find(refusal => refusal.unresolvedNavigation && !refusal.ledNowhere)
      return hop === undefined ? null : { url: new URL(hop.url), observed: 'host_unresolved' }
    },
    failedWindows(hidden) {
      const shown = (address: string): string => {
        const slash = address.indexOf('/')
        return address.slice(0, slash) + shownPath(address.slice(slash), hidden)
      }
      const refusedAt = new Map(
        refusals().map(refusal => [addressOf(new URL(refusal.url)), refusal]),
      )
      const why = ({ reason, ledNowhere }: { reason: string; ledNowhere: boolean }) =>
        ({ kind: 'refused', reason: hideValues(reason, hidden, []), ledNowhere }) as const
      const windows = new Map<string, WindowVisit>()
      for (const { sight } of record)
        if (sight.kind === 'window') {
          // Where a window went last stands last.
          windows.delete(sight.address)
          windows.set(sight.address, sight.visit)
        }
      const visited = [...windows].flatMap(([where, visit]): FailedWindow[] => {
        const refusal = refusedAt.get(where)
        const address = shown(where)
        if (refusal !== undefined) return [{ address, inWindow: true, why: why(refusal) }]
        return visit.kind === 'answered' ? [] : [{ address, inWindow: true, why: visit }]
      })
      const asked = [...refusedAt]
        .filter(
          ([where, { ledNowhere, couldStop }]) => ledNowhere && couldStop && !windows.has(where),
        )
        .map(([where, refusal]) => ({ address: shown(where), inWindow: false, why: why(refusal) }))
      return [...visited, ...asked]
    },
    blockedRequests(hidden) {
      const said = refusals().map((refusal): SignInBlockedRequest & { cost: RefusalCost } => {
        const { resourceType, url, code, reason, couldStop, refusedBy, overHttps } = refusal
        const { method, ledNowhere, cost } = refusal
        return {
          ...{ method, resourceType, url: shownAddress(url, hidden), code },
          ...{ reason: hideValues(reason, hidden, []), needed: couldStop && !ledNowhere },
          ...{ refusedBy, overHttps, ledNowhere, cost },
        }
      })
      // The request that handed over the secret is the sign-in itself, so it is said first.
      const first = (blocked: { cost: RefusalCost }) => Number(blocked.cost === 'secret')
      return said.sort((a, b) => first(b) - first(a)).map(({ cost: _, ...blocked }) => blocked)
    },
    heldBack: (hidden, counts) =>
      refusals().flatMap(refusal => {
        const { method, url, origin, reason, ledNowhere, gotPast } = refusal
        const { makesNothing, toOwnPage } = refusal
        const shown = shownAddress(url, hidden)
        if (method === null || shown === null || ledNowhere || gotPast() || !counts(origin))
          return []
        const said = { url: shown, reason: hideValues(reason, hidden, []) }
        return [{ method, ...said, makesNothing, toOwnPage }]
      }),
  }
}

/** Chromium's presentational resource types (CDP `Network.ResourceType`) never decide whether a sign-in works. */
export function canStopSignIn(resourceType: string): boolean {
  switch (resourceType) {
    case 'image':
    case 'font':
    case 'media':
    case 'stylesheet':
      return false
    default:
      return true
  }
}

/**
 * What to say of the request `first` that Kovo itself refused and the sign-in needed; `requests`: how many it refused of
 * them. The address never stands right before a colon: `token: …` reads as a credential to every redactor downstream, which
 * would then hide the path.
 */
export function blockedRequestMessage(first: SignInBlockedRequest, requests: number): string {
  const more = requests > 1 ? `, and ${requests - 1} more` : ''
  const reason = first.reason.endsWith('.') ? first.reason.slice(0, -1) : first.reason
  const lost = (): string => {
    const data = URL.parse(first.url ?? '')
    if (data !== null && asksFirestore(data))
      return (
        `The page asked the lab's Firestore for something that Kovo does not let it do, and this is the likely reason why the ` +
        `sign-in did not finish: ${reason}${more}. If the page wants to make a record there, let the lab's seed make it.`
      )
    const what = first.resourceType === 'script' ? 'a script' : 'a request'
    const path = first.url === null ? 'an unknown address' : new URL(first.url).pathname
    const whose = first.overHttps
      ? 'The app has to use its http address in the lab: Kovo cannot answer for https there.'
      : 'This is a Kovo problem, not your URL.'
    return `Kovo blocked ${what} the sign-in page needs, ${path} (${reason}${more}). ${whose}`
  }
  switch (first.refusedBy) {
    case 'origin_limit':
      return (
        `Kovo did not let the sign-in page send the credentials to ${first.url ?? 'an unknown address'} because this ` +
        'account may not sign in at that origin. The app never got them.'
      )
    case 'redirect_address':
      // A script that moved is one the page lacks; the sign-in itself went nowhere.
      if (first.resourceType === 'script') return lost()
      return (
        `Kovo did not follow a redirect of the sign-in to ${first.url ?? 'an unknown address'} because of that ` +
        `address (${reason}${more}).`
      )
    case 'kovo':
    case 'write_gate':
      return lost()
    default:
      return assertNever(first.refusedBy)
  }
}

const listed = (items: Iterable<string>): string => [...new Set(items)].join(', ')

/**
 * The hosts of the page scripts that Kovo's rules for outside hosts kept out, or '' when there were none. A page shows its
 * controls all the same and they do nothing, so nothing else tells why. `inLab`: its lab file can list a host.
 */
export function blockedScriptsNote(
  blocked: readonly SignInBlockedRequest[],
  inLab: boolean,
): string {
  const scripts = blocked.flatMap(({ resourceType, url, refusedBy, reason }) => {
    const at = resourceType === 'script' && url !== null ? URL.parse(url) : null
    return at === null ? [] : [{ at, refusedBy, reason }]
  })
  const outside = scripts.filter(({ refusedBy }) => refusedBy === 'origin_limit')
  const known = scripts.filter(({ refusedBy }) => refusedBy === 'write_gate')
  const said: string[] = []
  if (outside.length > 0) {
    said.push(
      `Kovo's sign-in browser blocked scripts of the page from ${listed(outside.map(({ at }) => at.host))}, so its ` +
        'controls may do nothing.',
    )
    const plain = outside.filter(({ at }) => at.protocol === 'http:')
    if (inLab && plain.length < outside.length)
      said.push(
        'To allow a host, list it under `externalServices` in .kovo/lab.json and boot the lab again: Kovo then loads the ' +
          "scripts, styles and fonts there that the page's own files name, and nothing that a script asks for.",
      )
    if (plain.length > 0)
      said.push(
        `Kovo never loads one over http, as the page asked of ${listed(plain.map(({ at }) => at.host))}.`,
      )
  }
  if (known.length > 0)
    said.push(
      `Kovo blocked a script from ${listed(known.map(({ at }) => at.host))}, although the lab lists that host ` +
        `(${listed(known.map(({ reason }) => reason))}).`,
    )
  return said.join(' ')
}

function whyNoWindow(why: FailedWindow['why']): string {
  switch (why.kind) {
    case 'refused':
      return `Kovo did not allow it (${why.reason.endsWith('.') ? why.reason.slice(0, -1) : why.reason})`
    case 'still_waiting':
      return 'it had not answered yet when Kovo stopped waiting'
    case 'unanswered':
      break
    default:
      return assertNever(why)
  }
  switch (why.observed) {
    case 'host_unresolved':
      return 'nothing answered there (its host name does not resolve)'
    case 'time_limit':
      return "it did not answer within Kovo's own time limit"
    case 'connection_refused':
      return 'nothing answered there (it refused the connection)'
    case 'connection_reset':
      return 'it closed the connection before it answered'
    case 'unreadable_answer':
      return 'its answer was not readable as HTTP'
    case 'failed':
      return 'nothing answered there'
    default:
      return assertNever(why.observed)
  }
}

/**
 * Where the browser of a sign-in that worked was led last, when that page did not open: it then stands on an error page of its
 * own, at no web address. A page that is still on its way is none.
 */
export function unopenedPage(
  standsAt: string,
  failed: readonly FailedWindow[],
): UnopenedPage | null {
  if (URL.parse(standsAt)?.protocol !== 'chrome-error:') return null
  const last = failed.findLast(({ inWindow }) => inWindow)
  if (last === undefined || last.why.kind === 'still_waiting') return null
  return { address: last.address, reason: whyNoWindow(last.why) }
}

/** Where the sign-in's page, the windows it opened and its controls went in vain, one sentence for each address; '' when nowhere. */
export function failedWindowsNote(failed: readonly FailedWindow[]): string {
  return failed
    .map(({ address, inWindow, why }) => {
      const went = inWindow ? 'The sign-in opened' : 'A control of the page led to'
      return `${went} ${address}, but ${whyNoWindow(why)}.`
    })
    .join(' ')
}
