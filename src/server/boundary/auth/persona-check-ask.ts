/**
 * How a sign-in check (`persona-auth-probe.ts`) asks the app: every request of a check goes out here, and each answer has its
 * own limit. There is none for all of them together: a check takes up to `MOST_ANSWERS`, so an app that is slow and still
 * answers is checked to the end. The first request without an answer in time ends the check, which then names that request.
 * How far a check is, `kovo persona test` asks while it waits (`personaCheckProgress`).
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import { randomUUID } from 'node:crypto'
import { scanTargetRefusal } from '../../../domain/project-inputs.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { redact } from '../../redact.ts'
import type { AddressedRequest, PersonaCheckRequest } from '../custody/persona-sign-in-check.ts'
import { personaCompanionHeaders } from '../custody/vault-header-custody.ts'
import { personaSecrets, type resolveRunPersonas, type ResolvedPersona } from '../custody/vault.ts'
import type { BrokerExchangeResult, RequestBroker } from '../transport/broker.ts'
import type { BrokerRawCapture } from '../transport/broker-exact-wire-view.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from '../transport/persona-auth-custody.ts'
import type { CredentialAnswer } from './credential-place.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import { roundJarSessionHandle } from './broker-session-keys.ts'
import { madeUpAccountOf } from './made-up-account.ts'
import { checkWire, resolveSameOriginRedirectPath } from './persona-check-request.ts'
import { checkAnswer, MOST_ANSWERS, type CheckAnswer } from './signed-out-differential.ts'

/** How long the app has for one answer. Waiting for a turn (Kovo's own request rate) does not count. */
const ANSWER_TIMEOUT_MS = 20_000

/** What the running check has learned so far, so a check that throws is still recorded with the request it sent. */
export interface PendingCheck {
  request: PersonaCheckRequest
  /** Where `request` goes; null until that is known. */
  origin: CanonicalOrigin | null
  accountKeys: string[]
  /** The request to save with the persona when the check passes; null for the default or already saved one. */
  save: AddressedRequest | null
  /** `undecidedCheckKey` of the check; null until its request is known. */
  key: string | null
  /** The last sign-in made for this same check left it undecided, and nothing changed since. */
  undecidedBefore: boolean
  /** The request the app did not answer in time, in words; null as long as it answered each. It ends the check. */
  unanswered: string | null
}

/** A sign-in check belongs to no scan: what the app answers it is kept under this key, apart from every scan's. */
const OUTSIDE_ANY_RUN = normalizeRunKey(null)

/** Everything one check asks the app with: the persona, its page, and the kill switch over it. */
export interface CheckScope {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly project: ReturnType<Store['project']>
  readonly resolved: ReturnType<typeof resolveRunPersonas>
  readonly persona: ResolvedPersona
  readonly origin: CanonicalOrigin
  /** Every address the check may use (`checkOriginsOf`); the persona's first address comes first. */
  readonly origins: readonly CanonicalOrigin[]
  readonly request: PersonaCheckRequest
  /** Who chose `request`: the caller or the one saved with the persona, or nobody (the app root). */
  readonly checkPage: 'named' | 'default'
  readonly signal: AbortSignal
  readonly check: PendingCheck
  /** The name this check runs under (`withCheckSessions`). */
  readonly name: string
}

/** How far the check of a persona is. `answers`: those of the app on the page it asks for now, of at most `most`. */
export type PersonaCheckProgress =
  | { readonly kind: 'none' }
  | { readonly kind: 'signing_in' }
  | {
      readonly kind: 'asking'
      readonly asked: string
      readonly answers: number
      readonly most: number
    }

/** How far each check under way is, by persona. A check removes its own when it ends. */
class ChecksUnderWay {
  readonly #byPersona = new Map<string, PersonaCheckProgress>()

  of(personaId: string): PersonaCheckProgress {
    return this.#byPersona.get(personaId) ?? { kind: 'none' }
  }

  /** Run the check of `personaId`, with its progress to ask for. */
  async track<T>(personaId: string, check: () => Promise<T>): Promise<T> {
    try {
      return await check()
    } finally {
      this.#byPersona.delete(personaId)
    }
  }

  signingIn(personaId: string): void {
    this.#byPersona.set(personaId, { kind: 'signing_in' })
  }

  /** A comparison of one page begins: its answers are counted from here. */
  startsPage(personaId: string): void {
    this.#byPersona.delete(personaId)
  }

  asks(personaId: string, asked: string): void {
    const now = this.of(personaId)
    const answers = now.kind === 'asking' ? now.answers : 0
    this.#byPersona.set(personaId, { kind: 'asking', asked, answers, most: MOST_ANSWERS })
  }

  /** The app has given one answer, after the redirect it may have taken. */
  answered(personaId: string): void {
    const now = this.of(personaId)
    if (now.kind === 'asking') this.#byPersona.set(personaId, { ...now, answers: now.answers + 1 })
  }
}

export const checksUnderWay = new ChecksUnderWay()

export const personaCheckProgress = (personaId: string): PersonaCheckProgress =>
  checksUnderWay.of(personaId)

/** Who a request asks as, in the words of a message. */
export type CheckAsker = 'as the account' | 'signed out' | 'with a made-up credential'

/** What to tell the user of a request that the app did not answer in time. */
export const noAnswerInTime = (asked: string): string =>
  `The app did not answer ${asked} within ${ANSWER_TIMEOUT_MS / 1_000} seconds`

/**
 * How every request of a check is sent: as a session liveness probe whose rejection is the answer the check asked for.
 * The broker never signs in behind it, and a dead held session never fences the fresh one that replaces it. Its limit starts
 * when the request goes out.
 */
const CHECK_REQUEST = {
  followRedirects: false,
  hopCustody: 'shared_explore',
  egress: { plane: 'auth_handshake', roundId: null },
  probeClass: PERSONA_LIVENESS_PROBE_CLASS,
  disableAutoReauth: true,
  timeoutMs: ANSWER_TIMEOUT_MS,
} as const

/**
 * Run one check under a name of its own, and give back every session it held when it ends, however it ends. Two checks at
 * once, also of the same account, never share one.
 */
export async function withCheckSessions<T>(
  broker: RequestBroker,
  check: (name: string) => Promise<T>,
): Promise<T> {
  const name = roundJarSessionHandle(`account-check:${randomUUID()}`)
  try {
    return await check(name)
  } finally {
    broker.releaseRoundSessionJar(OUTSIDE_ANY_RUN, name)
  }
}

/** The jar a request rides: the check's own for an account, none for a signed-out request, which carries no cookie. */
const jarOf = (name: string, persona: string | undefined) =>
  persona === undefined ? {} : ({ session: name, jarIsolation: 'isolated' } as const)

/** The limit of {@link CHECK_REQUEST} passed: the broker's clock is the only one that ends a request with this error. */
const ranOutOfTime = (err: unknown): boolean =>
  err instanceof DOMException && err.name === 'TimeoutError'

/**
 * Headers the app insists on that are no credential (`SignInHeaderCustody.companions`), sent signed in and signed out
 * alike, so the two answers differ by the session alone.
 */
const companions = ({ persona, origin }: CheckScope): Record<string, string> =>
  Object.fromEntries(personaCompanionHeaders(persona, new URL(origin)))

export const allowsLocalLab = (project: ReturnType<Store['project']>) => isLabProject(project)

/** The broker grant of a check: this persona alone, on its own origins. Throws for an app outside the local labs. */
export function checkGrant({ project, resolved, persona, origin }: CheckScope) {
  const refusal = scanTargetRefusal([origin])
  if (refusal !== null) throw new Error(refusal)
  return {
    origin,
    ...(project.tenantId != null ? { tenantId: project.tenantId } : {}),
    tier: 2 as const,
    maxRpsPerOrigin: 6,
    allowLocalLab: allowsLocalLab(project),
    personas: resolved,
    secrets: personaSecrets(resolved),
    canRead: (target: string) => persona.originAllowlist.includes(target),
    audit: () => {
      /* health check only */
    },
  }
}

/** What goes out for a request of the check, beside who asks. */
export const checkWireOf = (scope: CheckScope, request: PersonaCheckRequest) =>
  checkWire(request, new URL(scope.origin), companions(scope))

/** Send one request of the check and wait for its answer. */
export async function sendCheck(
  scope: CheckScope,
  request: PersonaCheckRequest,
  who: CheckAsker,
  as: {
    readonly persona?: string
    readonly onRawResponse?: (capture: BrokerRawCapture) => void
  },
  grant: ReturnType<typeof checkGrant> = checkGrant(scope),
) {
  const { broker, origin, signal, persona, check } = scope
  const { pathname } = new URL(request.path, origin)
  const asked = redact(`${request.method} ${origin}${pathname} ${who}`, grant.secrets)
  checksUnderWay.asks(persona.id, asked)
  try {
    const own = { assignmentId: scope.name, ...jarOf(scope.name, as.persona) }
    const wire = { origin, ...checkWireOf(scope, request), ...as, ...own, ...CHECK_REQUEST }
    return await broker.executeHttp(wire, grant, signal)
  } catch (err) {
    if (signal.aborted || !ranOutOfTime(err)) throw err
    check.unanswered = asked
    throw new Error(`${noAnswerInTime(asked)}.`, { cause: err })
  }
}

/** Who a request of the check goes out as, and the grant that holds the credentials for it. */
interface Asker {
  readonly as: { readonly persona?: string }
  readonly grant: ReturnType<typeof checkGrant>
}

/**
 * Ask for the check page once more, as whoever `askerAt` names for the request, following a redirect only where the first answer's
 * led (`followed`).
 */
async function askAs(
  scope: CheckScope,
  who: CheckAsker,
  followed: string | null,
  askerAt: (page: PersonaCheckRequest) => Asker,
): Promise<CheckAnswer> {
  const { origin, request } = scope
  const send = (page: PersonaCheckRequest) => {
    const { as, grant } = askerAt(page)
    return sendCheck(scope, page, who, as, grant)
  }
  let res = await send(request)
  const location = headerCI(res.respHeaders, 'location')
  const redirectPath =
    request.method === 'GET' && res.status >= 300 && res.status < 400 && location
      ? resolveSameOriginRedirectPath(origin, location)
      : null
  if (redirectPath !== null && redirectPath === followed)
    res = await send({ method: 'GET', path: redirectPath })
  checksUnderWay.answered(scope.persona.id)
  return checkAnswer(res, redirectPath)
}

/** {@link askAs} as the account (`persona`) or signed out. */
export function askAgain(
  scope: CheckScope,
  who: CheckAsker,
  as: { readonly persona?: string },
  followed: string | null,
): Promise<CheckAnswer> {
  const asker: Asker = { as, grant: checkGrant(scope) }
  return askAs(scope, who, followed, () => asker)
}

/**
 * Ask for the check page with a made-up credential of the persona's own form, on the persona's own origin: made-up cookies, a
 * made-up token or both, exactly as the account's own request carries them.
 */
export function askMadeUp(scope: CheckScope, followed: string | null): Promise<CheckAnswer> {
  const { persona: real, origin, broker } = scope
  return askAs(scope, 'with a made-up credential', followed, ({ method, path }) => {
    const at = { runKey: OUTSIDE_ANY_RUN, persona: real, method, url: new URL(path, origin) }
    const made = madeUpAccountOf(real, origin, broker.credentialPlaceAt(at))
    if (made === null) throw new Error('the account sends no credential Kovo could make up')
    const { persona, secrets } = made
    const grant = checkGrant(scope)
    return {
      as: { persona: persona.handle },
      grant: {
        ...grant,
        personas: new Map([[persona.handle, persona]]),
        secrets: [...grant.secrets, ...secrets],
      },
    }
  })
}

/** What each request to a refused page was sent with and its status: the check's own, then every one Kovo tried after it. */
export function triedCredentials(
  { broker, persona, origin }: CheckScope,
  path: string,
  { status, wireCredentialProvenance: wire }: BrokerExchangeResult,
): readonly CredentialAnswer[] {
  const asked = broker.credentialAnswersAt({
    ...{ runKey: OUTSIDE_ANY_RUN, persona },
    url: new URL(path, origin),
  })
  if (asked.length > 0) return asked
  const cookie = (wire?.cookieNames.length ?? 0) > 0
  const token = wire?.vaultHeaderNames.includes('authorization') === true
  if (!cookie && !token) return []
  return [{ sent: cookie && token ? 'both' : cookie ? 'cookie' : 'token', status }]
}

function sentWords(sent: CredentialAnswer['sent']): string {
  switch (sent) {
    case 'both':
      return 'the session cookies and the token together'
    case 'cookie':
      return 'the session cookies alone'
    case 'token':
      return 'the token alone'
    case 'nothing':
      return 'neither (signed out)'
    default:
      return assertNever(sent)
  }
}

/** `answers` in words, with the cause only where they show one; null when there are none. */
export function describeTried(answers: readonly CredentialAnswer[]): string | null {
  if (answers.length === 0) return null
  const said = answers.map(({ sent, status }) => `HTTP ${status} to ${sentWords(sent)}`).join(', ')
  const open = answers.some(
    ({ sent, status }) => sent === 'nothing' && status >= 200 && status < 300,
  )
  const why = open
    ? 'the page is open to everyone who sends no token, so it tells nothing of the account'
    : 'the answers do not say why'
  return `The app answered ${said}: ${why}`
}
