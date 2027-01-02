/**
 * Whom a credential minted on a `kovo.jar()` signs in (`layer: verify`, pure over recorded exchanges). The jar seal
 * (`prove-auth-jar-transition.ts`) proves that a fresh credential rode a read, never whose it is; the read's own answer
 * says that, at a JSON or HTML leaf that serves an identity the host attests for one persona. Shared by the login-stage step-up
 * settlement and the account takeover producer (`prove-auth-jar-takeover.ts`).
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { assertNever } from '../../run-status.ts'
import { classifyTargetLoadStatus } from '../../target-load-policy.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { proberIdentityAttestationOf } from './prove-prior-run-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** A recorded exchange by its id and sender; its answer is read from the fact log. */
type ActorExchange = Pick<RecordedProveExchange, 'exchangeId' | 'actorPersona'>

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const isNonEmptyScalar = (v: unknown): v is string | number =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))

function readJsonLeaf(root: unknown, segs: readonly string[]): unknown {
  let cur = root
  for (const seg of segs) {
    if (!isRecord(cur) || !Object.hasOwn(cur, seg)) return undefined
    cur = cur[seg]
  }
  return cur
}

/** A recorded answer as the principal binding reads it. */
type AccountAnswer =
  | { readonly kind: 'json'; readonly root: Readonly<Record<string, unknown>> }
  /** The page's text nodes and attribute values, each by its place in the markup. */
  | { readonly kind: 'html'; readonly leaves: ReadonlyMap<string, string> }
  /** No account was served: a whole `4xx` refusal (a plain-text `401`), or a whole answer that is empty or JSON `null`. */
  | { readonly kind: 'not_served' }
  /**
   * An answer that says nothing about who is signed in: a throttle, timeout or server error, whatever its body, or a body
   * the host cannot read whole (cut, or neither a JSON object nor an HTML page), which may name anyone.
   */
  | { readonly kind: 'served_unreadable' }

/** The target decided the request; a throttle (`429`), a timeout (`408`) or a server error (`5xx`) decided nothing. */
export const isSettledStatus = (status: number): boolean => {
  const load = classifyTargetLoadStatus(status)
  return load === 'healthy' || (load === 'client_error' && status !== 408)
}

function accountAnswerOf(factLog: HostFactLog, exchangeId: string): AccountAnswer {
  const step = factLog.toImpactStep(exchangeId)
  if (step === undefined) return { kind: 'served_unreadable' }
  const { responseHeaders: headers, body, json, status } = step
  if (typeof status === 'number' && !isSettledStatus(status)) return { kind: 'served_unreadable' }
  if (isRecord(json)) return { kind: 'json', root: json }
  const isWhole = body !== undefined && !carriesBrokerCutMark(headers)
  if (isWhole && json === undefined && hasMediaType(headers, 'text/html')) {
    const page = responseLeaves({ body, json: undefined }, 'exact')
    if (page.kind === 'markup') return { kind: 'html', leaves: page.leaves }
  }
  const isRefused = typeof status === 'number' && status >= 400
  const isEmpty = json === null || body?.trim() === ''
  return { kind: isWhole && (isRefused || isEmpty) ? 'not_served' : 'served_unreadable' }
}

/** The leaf `answer` serves at `path`: an own-property path of a JSON answer, or the one place of an HTML leaf. */
function leafAt(answer: AccountAnswer, path: readonly string[]): unknown {
  switch (answer.kind) {
    case 'json':
      return readJsonLeaf(answer.root, path)
    case 'html':
      return path.length === 1 ? answer.leaves.get(path[0]!) : undefined
    case 'not_served':
    case 'served_unreadable':
      return undefined
    default:
      return assertNever(answer, 'AccountAnswer')
  }
}

/** Where an answer names a persona, or why the host looked at no place of it. */
export type PrincipalLeafPaths =
  /** The answer was read whole (no paths: it names someone else). */
  | { readonly kind: 'read'; readonly paths: readonly (readonly string[])[] }
  | { readonly kind: 'no_account_served' }
  | { readonly kind: 'answer_unreadable' }
  /** The host attests no identity for the persona, so no value can name it. */
  | { readonly kind: 'identity_unknown' }

/**
 * Every place of the exchange's answer that serves an identity the host attests for `persona`: an own-property path of a
 * JSON object, or a whole text node or attribute value of an HTML page. These are the leaves
 * {@link resolveElevatedPrincipal} can bind that persona at.
 */
export function principalLeafPathsOf(
  factLog: HostFactLog,
  persona: string,
  { exchangeId }: Pick<RecordedProveExchange, 'exchangeId'>,
): PrincipalLeafPaths {
  const identity = proberIdentityAttestationOf(factLog, persona)
  if (identity.kind !== 'attested') return { kind: 'identity_unknown' }
  const answer = accountAnswerOf(factLog, exchangeId)
  switch (answer.kind) {
    case 'not_served':
      return { kind: 'no_account_served' }
    case 'served_unreadable':
      return { kind: 'answer_unreadable' }
    case 'html': {
      const named = [...answer.leaves].filter(([, v]) => identity.identities.has(v))
      return { kind: 'read', paths: named.map(([at]) => [at]) }
    }
    case 'json':
      return { kind: 'read', paths: jsonPathsOf(answer.root, identity.identities) }
    default:
      return assertNever(answer, 'AccountAnswer')
  }
}

/** The own-property paths of `root` at which a scalar is one of `identities`. */
function jsonPathsOf(
  root: Readonly<Record<string, unknown>>,
  identities: ReadonlySet<string>,
): readonly (readonly string[])[] {
  const paths: (readonly string[])[] = []
  const stack: (readonly [Readonly<Record<string, unknown>>, readonly string[]])[] = [
    [root, []],
  ]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [node, at] = next
    for (const [key, value] of Object.entries(node)) {
      if (isRecord(value)) stack.push([value, [...at, key]])
      else if (isNonEmptyScalar(value) && identities.has(String(value)))
        paths.push([...at, key])
    }
  }
  return paths
}

/** {@link hasPrincipalLeafMismatch} over two pages: a place that names the enrolled principal now names another. */
const hasPageMismatch = (
  enroll: ReadonlyMap<string, string>,
  after: ReadonlyMap<string, string>,
  identities: ReadonlySet<string>,
): boolean =>
  [...enroll].some(([at, v]) => {
    const shown = after.get(at)?.toLowerCase()
    return identities.has(v.toLowerCase()) && shown !== undefined && shown !== v.toLowerCase()
  })

/**
 * True iff `enroll` carries a leaf equal to one of `identities` (the enrolled persona id / named tenant) at some
 * own-property JSON path where `after` carries a DIFFERENT non-empty scalar (another principal elevated).
 */
function hasPrincipalLeafMismatch(
  enrollJson: unknown,
  afterJson: unknown,
  identities: ReadonlySet<string>,
): boolean {
  if (!isRecord(enrollJson) || !isRecord(afterJson) || identities.size === 0) return false
  const stack: Array<
    readonly [Readonly<Record<string, unknown>>, Readonly<Record<string, unknown>>]
  > = [[enrollJson, afterJson]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [eObj, aObj] = next
    for (const [k, ev] of Object.entries(eObj)) {
      if (!Object.hasOwn(aObj, k)) continue
      const av = aObj[k]
      if (isRecord(ev) && isRecord(av)) {
        stack.push([ev, av])
      } else if (
        typeof ev === 'string' &&
        identities.has(ev.trim().toLowerCase()) &&
        isNonEmptyScalar(av) &&
        String(av).trim().toLowerCase() !== ev.trim().toLowerCase()
      ) {
        return true
      }
    }
  }
  return false
}

/**
 * Principal attributed to `afterRead` once `AuthCredentialTransitionFact` seals the fresh session the probe minted (a
 * cookie or a JSON bearer). The jar seal proves only that this credential rode `afterRead`, never WHOM it
 * authenticates, so the enrolled persona is attributed only when both sealed readbacks serve a value attested for the
 * enrolled persona, and the credential-free `beforeRead` does not (one served but unreadable binds nobody). A shared scalar chosen by the script
 * cannot stand in for the vault's identity attestation.
 */
export function resolveElevatedPrincipal(
  core: Pick<ProveHostCore, 'personaMap'>,
  factLog: HostFactLog,
  identityPath: readonly string[],
  enroll: ActorExchange,
  before: ActorExchange,
  after: ActorExchange,
):
  | { readonly kind: 'bound'; readonly principal: string }
  | { readonly kind: 'unmatched' }
  | { readonly kind: 'unattested' } {
  const unmatched = { kind: 'unmatched' } as const
  const enrollInfo = personaInfoOf(core, enroll.actorPersona)
  if (!enrollInfo.authenticated) return unmatched
  const [enrolled, prior, shown] = [enroll, before, after].map(e =>
    accountAnswerOf(factLog, e.exchangeId),
  ) as [AccountAnswer, AccountAnswer, AccountAnswer]
  const eLeaf = leafAt(enrolled, identityPath)
  if (!isNonEmptyScalar(eLeaf) || leafAt(shown, identityPath) !== eLeaf) return unmatched
  // A control the host could not read whole may name the same principal; a refused one served nobody's account.
  if (prior.kind === 'served_unreadable') return unmatched
  if (leafAt(prior, identityPath) === eLeaf) return unmatched
  // One more element above it moves every later place of a page, so a page may name the principal nowhere at all.
  if (prior.kind === 'html' && [...prior.leaves.values()].includes(String(eLeaf))) return unmatched
  const identity = proberIdentityAttestationOf(factLog, enroll.actorPersona)
  if (identity.kind !== 'attested' || !identity.identities.has(String(eLeaf)))
    return { kind: 'unattested' }
  const identities = new Set<string>([enroll.actorPersona.trim().toLowerCase()])
  if (enrollInfo.tenant && enrollInfo.tenant !== 'unresolved') {
    identities.add(enrollInfo.tenant.trim().toLowerCase())
  }
  for (const id of identity.identities) identities.add(id.toLowerCase())
  const isMismatch =
    enrolled.kind === 'html' && shown.kind === 'html'
      ? hasPageMismatch(enrolled.leaves, shown.leaves, identities)
      : enrolled.kind !== 'json' ||
        shown.kind !== 'json' ||
        hasPrincipalLeafMismatch(enrolled.root, shown.root, identities)
  if (isMismatch) return unmatched
  return { kind: 'bound', principal: enroll.actorPersona }
}
