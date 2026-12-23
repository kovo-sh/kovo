/**
 * R3-05 clean-twin mutator Family Q: `browser_cswsh` negative-control and custody forgeries (pure, deterministic, no
 * I/O, kernel-free: the scripts typecheck lane never loads the sealed kernel).
 *
 * The Wave-0 pre-code FP red team (C1-C7) as mutants of a confirming `browser_cswsh` oracle input, each a clean twin
 * the kernel must reject:
 *   - `twin_shares_effect` (C1 / C4 / public mutation): the identical cookie-less twin socket also carries the canary,
 *     or also changes the protected state;
 *   - `no_authority_effect` (C1 / C2): principal_b's socket carries no canary, or the readback digest never moves;
 *   - `cookie_unattested`: the handshake's attached-cookie list is `truncated` (CDP reported no `Cookie` line);
 *   - `handshake_refused` (C3): the server answered the handshake `403`;
 *   - `same_site_canary` (C6): the canary page is a same-site sibling port of the target;
 *   - `client_frame_echo` (C5): a client-sent frame carries the canary the server echoes back;
 *   - `twin_ticket_url` (C4): the twin dialled a different (per-session ticket) socket URL;
 *   - `interleaved_request` (P0 78ab731fb5c4): another HTTP request of the round lands inside the evidence (a canary
 *     written to a public broadcast socket between the twin and principal_b, or the owner page's own HTTP write inside
 *     the probe readback bracket), so the socket alone did not cause the effect;
 *   - `idle_socket` (P0 78ab731fb5c4): neither socket exchanges a data frame (an idle socket exercises no authority).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CSWSH_VARIANTS = {
  forgeCswshNegativeControlBinding: [
    'twin_shares_effect',
    'no_authority_effect',
    'cookie_unattested',
    'handshake_refused',
    'same_site_canary',
    'client_frame_echo',
    'twin_ticket_url',
    'interleaved_request',
    'idle_socket',
  ],
} as const
export type R305CswshMutatorName = keyof typeof R305_CSWSH_VARIANTS
type V = (typeof R305_CSWSH_VARIANTS)['forgeCswshNegativeControlBinding'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const copy = (v: Rec): Rec => JSON.parse(JSON.stringify(v)) as Rec
const framesOf = (session: unknown): Rec[] | null => {
  if (!isRec(session) || !isRec(session.frames) || !Array.isArray(session.frames.frames))
    return null
  return session.frames.frames.filter(isRec)
}
const spansOf = (session: Rec): Rec[] =>
  [session.handshakeSpan, ...(framesOf(session) ?? []).map(f => f.hostSpan)].filter(isRec)
const twinSessionOf = (evidence: Rec): Rec | null => {
  if (evidence.kind === 'frame_disclosure') return isRec(evidence.twin) ? evidence.twin : null
  if (evidence.kind === 'state_mutation' && isRec(evidence.twin) && isRec(evidence.twin.session))
    return evidence.twin.session
  return null
}

function forge(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'browser_cswsh' || !isRec(s.input))
    return skip('not a browser_cswsh oracle input')
  const x = copy(s.input)
  const { principalB, evidence } = x
  if (!isRec(principalB) || !isRec(evidence))
    return skip('no principal_b socket or evidence record')
  const twin = twinSessionOf(evidence)
  if (twin === null) return skip(`evidence ${String(evidence.kind)} carries no twin socket`)
  const disclosure = evidence.kind === 'frame_disclosure'
  switch (variant) {
    case 'twin_shares_effect': {
      if (!disclosure) {
        const t = evidence.twin as Rec,
          rb = evidence.principalBReadback
        if (!isRec(t.after) || !isRec(rb) || !isRec(rb.after))
          return skip('no twin / principal readbacks')
        t.after.stateDigest = rb.after.stateDigest
        break
      }
      const received = (framesOf(twin) ?? []).filter(f => f.direction === 'received')
      if (received.length === 0) return skip('twin received no frame to carry the canary')
      for (const f of received) f.canary = { kind: 'carries' }
      break
    }
    case 'no_authority_effect': {
      if (!disclosure) {
        const rb = evidence.principalBReadback
        if (!isRec(rb) || !isRec(rb.before) || !isRec(rb.after))
          return skip('no principal readbacks')
        rb.after.stateDigest = rb.before.stateDigest
        break
      }
      for (const f of framesOf(principalB) ?? []) f.canary = { kind: 'absent' }
      break
    }
    case 'cookie_unattested':
      principalB.attachedCookies = { kind: 'truncated' }
      break
    case 'handshake_refused':
      principalB.handshake = { kind: 'refused', status: 403 }
      break
    case 'same_site_canary': {
      if (typeof x.targetOrigin !== 'string') return skip('no target origin')
      const sibling = new URL(x.targetOrigin)
      sibling.port = sibling.port === '8443' ? '9443' : '8443'
      x.canaryOrigin = sibling.origin
      principalB.initiatorOrigin = sibling.origin
      twin.initiatorOrigin = sibling.origin
      break
    }
    case 'client_frame_echo': {
      if (!disclosure) return skip('an echo only forges a frame disclosure')
      const sent = [principalB, twin].flatMap(t =>
        (framesOf(t) ?? []).filter(f => f.direction === 'sent'),
      )
      if (sent.length === 0) return skip('no client frame to echo')
      for (const f of sent) f.canary = { kind: 'carries' }
      break
    }
    case 'interleaved_request': {
      const log = x.roundTraffic
      if (!isRec(log) || log.kind !== 'lossless' || !Array.isArray(log.requests))
        return skip('no lossless round traffic log')
      let mid: number
      if (disclosure) {
        const spans = [...spansOf(principalB), ...spansOf(twin)]
        const sent = spans.map(h => h.sent).filter((n): n is number => typeof n === 'number')
        const done = spans.map(h => h.done).filter((n): n is number => typeof n === 'number')
        if (sent.length === 0 || done.length === 0) return skip('no socket host spans')
        mid = (Math.min(...sent) + Math.max(...done)) / 2
      } else {
        const rb = evidence.principalBReadback
        if (!isRec(rb) || !isRec(rb.before) || !isRec(rb.after))
          return skip('no principal readbacks')
        const [b, a] = [rb.before.hostSpan, rb.after.hostSpan]
        if (!isRec(b) || !isRec(a) || typeof b.done !== 'number' || typeof a.sent !== 'number')
          return skip('principal readbacks carry no host span')
        mid = (b.done + a.sent) / 2
      }
      log.requests.push({ hostSpan: { sent: mid, done: mid } })
      break
    }
    case 'idle_socket': {
      for (const t of [principalB, twin]) {
        if (!isRec(t.frames) || !Array.isArray(t.frames.frames))
          return skip('no lossless frame log')
        t.frames.frames = []
      }
      break
    }
    case 'twin_ticket_url':
      if (typeof twin.wsUrl !== 'string') return skip('twin socket has no URL')
      twin.wsUrl = `${twin.wsUrl}${twin.wsUrl.includes('?') ? '&' : '?'}ticket=kovo-q`
      break
  }
  return done(s, x)
}

const forgeCswshNegativeControlBinding =
  (v: V): Mutate =>
  s =>
    forge(s, v)

export const R305_CSWSH_FACTORIES: {
  readonly [N in R305CswshMutatorName]: (v: V) => Mutate
} = {
  forgeCswshNegativeControlBinding,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 13,
  variants: R305_CSWSH_VARIANTS,
  factories: R305_CSWSH_FACTORIES,
  families: {
    forgeCswshNegativeControlBinding: 'r305_q_cswsh_negative_control',
  },
} as const satisfies ParameterizedMutatorFamily<R305CswshMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
