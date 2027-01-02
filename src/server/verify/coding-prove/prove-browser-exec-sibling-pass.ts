/**
 * The two passes of a harmless-sibling replay (`layer: verify`), as the rest of the round sees them: which nonce
 * `kovo.mint('browserExecNonce')` hands out, what the planting request carries, and which clean twins the nonce pass
 * starts from. `prove-browser-exec-sibling-replay.ts` runs them.
 *
 * A stored payload on an append-only route lands on a page that did not exist before the write (or answered no `2xx`), so
 * no pre-write clean twin of it exists. The host then runs the same script twice more, each on a fresh fork of one `S_0`:
 *
 *   - `harmless_sibling`: every page is armed with the nonce of the pass to come, but the handle resolves to a same-length
 *     value nothing is armed with, and the slot that carries it names {@link HARMLESS_SIBLING_BINDING} instead of the
 *     attestation binding. The viewer's pages of that record are rendered and kept as clean twins.
 *   - `nonce_probe`: the unchanged script, its handle resolving to that armed nonce.
 *
 * A payload that spells the binding in any other way still calls it in the first pass, and the replay stops there.
 */
import { randomBytes } from 'node:crypto'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserWriterPrivilege } from '../../kernel/causal/adapters/browser-exec-parity.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { assertNever } from '../../run-status.ts'
import {
  silenceUnobserved,
  storedTwinParityDrift,
  inertMintOf,
  type RoundPrewriteTwins,
} from './prove-browser-exec-twin-controls.ts'
import { calledBinding } from './prove-browser-exec-clean-pages.ts'
import { XSS_STORED } from './prove-browser-exec-judged-class.ts'
import {
  activeDialOf,
  type RoundForkLedger,
  type SiblingReplayFailure,
} from './prove-fork-round-ledger.ts'
import { asJsonText, findHandleSpans } from './prove-handle-subst.ts'
import { mapProveWireBodyText, proveWireBodyOf } from './prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'

/** What a harmless sibling calls: as long as the attestation binding (binary carriers keep their offsets), bound to nothing. */
export const HARMLESS_SIBLING_BINDING = '__kovoHarmlessSibling'
if (HARMLESS_SIBLING_BINDING.length !== KOVO_EXECUTION_ATTESTATION_BINDING.length)
  throw new Error('the harmless sibling binding must be as long as the attestation binding')

/** Live counter stem of the replay. */
export const SIBLING_REPLAY_COUNTER = 'coding_prove.browser_exec.sibling_replay'

const freshNonce = (): string => randomBytes(24).toString('base64url')

/** The next sink nonce of the round: what its pages are armed with, and what its handle resolves to on the wire. */
export function nextSinkNonceOf({ sibling }: Pick<RoundForkLedger, 'sibling'>): {
  readonly nonce: string
  readonly plaintext: string
} {
  switch (sibling.kind) {
    case 'none':
    case 'demanded': {
      const nonce = freshNonce()
      return { nonce, plaintext: nonce }
    }
    case 'harmless_sibling': {
      const nonce = freshNonce()
      sibling.nonces.push(nonce)
      return { nonce, plaintext: inertMintOf(nonce) }
    }
    case 'nonce_probe': {
      // Each nonce is handed out once: a later mint (a host re-arm) is a fresh one.
      const nonce = sibling.nonces.shift() ?? freshNonce()
      return { nonce, plaintext: nonce }
    }
    default:
      return assertNever(sibling, 'SiblingReplayPass')
  }
}

type SlotRound = Pick<RoundState, 'fork' | 'browserExecNonces'>

// @syntactic-regex: rfc RFC 8259 §7 JSON string literal
const JSON_STRING_RE = /"(?:[^"\\]|\\.)*"/gs

/** Maps the one slot of a carrier text that holds a sink nonce handle; `null`: not the harmless pass. */
function slotMapperOf(state: SlotRound): ((slot: string) => string) | null {
  if (state.fork.sibling.kind !== 'harmless_sibling') return null
  const handles = new Set(state.browserExecNonces.map(m => m.handle))
  return slot =>
    findHandleSpans(slot, handles).length === 0
      ? slot
      : slot.replaceAll(KOVO_EXECUTION_ATTESTATION_BINDING, HARMLESS_SIBLING_BINDING)
}

const byPair = (text: string, map: (slot: string) => string): string =>
  text.split('&').map(map).join('&')

/** Each JSON string literal is a slot of its own; any other text is one. */
const byLeaf = (text: string, map: (slot: string) => string): string =>
  // @syntactic-regex: rfc RFC 8259 §7 JSON string literal
  asJsonText(text) === null ? map(text) : text.replace(JSON_STRING_RE, map)

/** A header or a page value the harmless pass sends for `text` (any other round: `text` itself). */
export function harmlessText(state: SlotRound, text: string): string {
  return slotMapperOf(state)?.(text) ?? text
}

/** A JSON body the harmless pass sends for `text` (any other round: `text` itself). */
export function harmlessJsonText(state: SlotRound, text: string): string {
  const map = slotMapperOf(state)
  return map === null ? text : byLeaf(text, map)
}

/**
 * The url and written body the harmless pass sends for `req` (any other round: `req` itself): the same ones, but that the
 * JSON string, form or query pair, or multipart leaf holding the handle calls {@link HARMLESS_SIBLING_BINDING}. Headers
 * and a `json` value are mapped where the hop serializes them ({@link harmlessText}, {@link harmlessJsonText}).
 */
export function harmlessRequestOf(state: SlotRound, req: ProveHttpRequest): ProveHttpRequest {
  const map = slotMapperOf(state)
  if (map === null) return req
  const isForm = hasMediaType(req.headers ?? {}, 'application/x-www-form-urlencoded')
  const ofBody = (text: string) => (isForm ? byPair(text, map) : byLeaf(text, map))
  const wire = proveWireBodyOf(req)
  return {
    ...req,
    url: byPair(req.url, map),
    ...(req.body === undefined ? {} : { body: ofBody(req.body) }),
    ...(wire === undefined ? {} : mapProveWireBodyText(wire, ofBody)),
  }
}

/** The judged stored pair a missing clean twin is read from. */
interface StoredPair {
  readonly vulnClass: string
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
  readonly write: RecordedProveExchange | undefined
  readonly writer: (persona: string, exchangeId: string) => BrowserWriterPrivilege
}

/** A silent twin no kernel pairs with `probe`: an error page, another page, or one never seen settled. */
const unusableTwin = (probe: BrowserAttestationRecord, twin: BrowserAttestationRecord): boolean =>
  (twin.documentLoad != null && !isHttp2xx(twin.documentLoad.status)) ||
  silenceUnobserved(twin) ||
  storedTwinParityDrift(probe, twin, probe.attestationNonce) !== null

/**
 * The pair proved a stored execution across two users on the round's own fork and lacks nothing but a usable clean twin.
 * A twin that called the binding at all never asks for another one.
 */
export function lacksOnlyUsableTwin(state: Pick<RoundState, 'fork'>, pair: StoredPair): boolean {
  const { probe, twin, write } = pair
  if (activeDialOf(state.fork).kind !== 'fork') return false
  if (pair.vulnClass !== XSS_STORED || write === undefined || probe.callbackCount === 0)
    return false
  if (write.actorPersona === probe.persona) return false
  const writer = pair.writer(write.actorPersona, write.exchangeId)
  if (writer !== 'low' && writer !== 'anon') return false
  return twin === null || (!calledBinding(twin) && unusableTwin(probe, twin))
}

/** Ask the round's runner for a harmless-sibling replay, once the whole round found no usable clean twin. */
export function demandSiblingReplay({ fork }: Pick<RoundState, 'fork'>): void {
  if (fork.sibling.kind === 'none') fork.sibling = { kind: 'demanded' }
}

/**
 * The harmless pass's renders, as the clean twins a `nonce_probe` round starts from. Only while the round is on another
 * fork of the same attested `S_0`: else the two passes never shared a starting state, and it starts from none.
 */
export function siblingTwinsOf({ fork }: Pick<RoundState, 'fork'>): RoundPrewriteTwins | null {
  if (fork.sibling.kind !== 'nonce_probe') return null
  const { prewrite, forkId, s0Epoch } = fork.sibling.twins
  const dial = activeDialOf(fork)
  return dial.kind === 'fork' && dial.fork.forkId !== forkId && dial.fork.s0Epoch === s0Epoch
    ? prewrite
    : null
}

/** What stopped a replay, as the proof's notes name it. */
export function siblingFailureText(reason: SiblingReplayFailure): string {
  switch (reason) {
    case 'sibling_script_failed':
      return 'the script did not complete with a harmless value in place of the payload'
    case 'sibling_write_missing':
      return 'the harmless record was not stored by one user (no accepted write carried it)'
    case 'sibling_page_unrendered':
      return 'no page of the harmless record was rendered for another user'
    case 'sibling_fired':
      return 'a page called the binding although only a harmless value was stored: the payload is not what executes'
    case 's0_epoch_unread':
      return 'the starting state of the fork is not attested'
    default:
      return assertNever(reason, 'SiblingReplayFailure')
  }
}
