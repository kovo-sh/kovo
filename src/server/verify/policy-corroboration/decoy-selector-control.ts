/**
 * A decoy control: the very request under review with one value swapped for one that names nothing, and refused. It shows
 * that the swapped value, and nothing else of the request, is what the operation answered. Pure over the sealed facts; any
 * doubt is `null`. It imports the sibling readings directly, never `wire-facts.ts`, whose public-serving reading uses it.
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { authDenialOf, foldOutcome } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { isExactId } from './exact-id.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { jsonScalarsIn } from './json-scalars.ts'
import { windowOf } from './recorded-window.ts'
import { identitiesOf } from './shared-account.ts'
import { outcomeExchangeOf } from './wire-answer.ts'
import { isAnonymousKisFact } from './wire-request.ts'

type Slots = ReadonlyMap<string, unknown>

/** The body by slot: each scalar of a JSON body, each field of a form, or the whole text. `null`: a numeral was rounded. */
function bodySlotsOf(f: KisFact): readonly (readonly [slot: string, value: unknown])[] | null {
  const { requestBody: body } = f
  if (body === undefined || body === null || body === '') return []
  const parsed =
    typeof body === 'string' ? parseJsonSafe(body) : { ok: true as const, value: body as unknown }
  if (parsed.ok) {
    const scalars = jsonScalarsIn(parsed.value, 'body', (at, name, i) =>
      JSON.stringify([at, name ?? i]),
    )
    return scalars.every(([, value]) => isExactId(value)) ? scalars : null
  }
  const type = headerCI(f.requestHeaders, 'content-type').toLowerCase()
  if (!type.startsWith('application/x-www-form-urlencoded')) return [['text', body]]
  return [...new URLSearchParams(String(body))].map(([name, v], i) => [`form ${i} ${name}`, v])
}

const decodedSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch (err) {
    if (err instanceof URIError) return segment
    throw err
  }
}

/** Every value a request sends, by where it stands; `null`: one is masked or was rounded, so two requests may differ unseen. */
export function requestSlotsOf(f: KisFact): Slots | null {
  const body = bodySlotsOf(f)
  if (body === null || f.requestHeaders === undefined) return null
  const slots = new Map<string, unknown>([
    ...f.path.split('/').map((seg, i) => [`path ${i}`, decodedSegment(seg)] as const),
    ...kisQueryPairsOf(f).map(([name, v], i) => [`query ${i} ${name}`, v] as const),
    ...Object.entries(f.requestHeaders).flatMap(([name, v]) =>
      isTransportHeaderKey(name) ? [] : [[`header ${name.toLowerCase()}`, String(v)] as const],
    ),
    ...body,
  ])
  return [...slots.values()].some(v => typeof v === 'string' && v.includes(REDACTED)) ? null : slots
}

/**
 * What `f` sent in every place where `asked` sent `value`, when the two requests are equal otherwise; `null`: they are not,
 * or `asked` never sent `value` as one whole path segment, argument or header.
 */
export function swappedValueOf(asked: KisFact, f: KisFact, value: string): string | null {
  if (f === asked || f.origin !== asked.origin || f.method !== asked.method) return null
  const [theirs, mine] = [requestSlotsOf(asked), requestSlotsOf(f)]
  if (theirs === null || mine === null || theirs.size !== mine.size) return null
  const swapped = new Set<string>()
  for (const [slot, sent] of theirs) {
    if (!mine.has(slot)) return null
    const other = mine.get(slot)
    if (String(sent) !== value) {
      if (other !== sent) return null
      continue
    }
    if (typeof other !== typeof sent) return null
    swapped.add(String(other))
  }
  const [decoy, ...rest] = swapped
  return decoy === undefined || rest.length > 0 || decoy === '' || decoy === value ? null : decoy
}

const vaultSecretAbsentFrom = ({ wireAuthCustody: wire }: KisFact): boolean =>
  wire?.kind === 'projected' && wire.custody.vaultSecretAbsent === true

/** The fewest digits a mailed or texted one-time code has. */
const ONE_TIME_CODE_DIGITS = 4

/**
 * Whether `value` may be what let the request in: a server may have issued it, or it is a bare number as long as a one-time
 * code (`4821`, `48-213`). The same number may be a count or a serial, which `readsAsIssued` takes it for: its other callers
 * credit an issued value, so there the doubt falls the other way.
 */
function mayBeSecret(value: string): boolean {
  const digits = value.replaceAll(' ', '').replaceAll('-', '')
  const isNumber = [...digits].every(ch => ch >= '0' && ch <= '9')
  return (isNumber && digits.length >= ONE_TIME_CODE_DIGITS) || readsAsIssued(value.toLowerCase())
}

/**
 * The refusal that shows an anonymous `probe` was let in by naming one of `owners`. It is the same request, sent before the
 * probe with nothing written in between, which named nobody the host knows and was refused on authentication (a `404` only
 * says that nobody has that name, as a public profile does).
 *
 * The name must be no secret: an identity the host attests for that owner, on a request in which the broker found no vault
 * secret, and beside which nothing was sent that may be one (`mayBeSecret`: a mailed code would be what let the probe in).
 */
export function decoySelectorRefusalOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owners: ReadonlySet<string>,
): KisFact | null {
  if (!isAnonymousKisFact(snapshot, probe) || !vaultSecretAbsentFrom(probe)) return null
  if (stateUniverseOf(probe).kind === 'unattested') return null
  const slots = requestSlotsOf(probe)
  if (slots === null) return null
  const named = new Set([...owners].flatMap(who => [...identitiesOf(snapshot, who)]))
  const known = new Set(snapshot.personas.flatMap(p => [...identitiesOf(snapshot, p.handle)]))
  const sent = [...slots.values()].map(String)
  const selector = sent.find(v => named.has(selfIdNorm(v)))
  if (selector === undefined) return null
  if (sent.some(v => v !== selector && mayBeSecret(v))) return null
  const { precedes, isQuiet } = windowOf(snapshot, probe)
  return (
    snapshot.facts.find(f => {
      if (!isAnonymousKisFact(snapshot, f) || !comparableReadWith(probe, f)) return false
      const decoy = swappedValueOf(probe, f, selector)
      if (decoy === null || known.has(selfIdNorm(decoy))) return false
      const denial = authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false }))
      return denial.kind === 'denied' && precedes(f, probe) && isQuiet(f, probe)
    }) ?? null
  )
}
