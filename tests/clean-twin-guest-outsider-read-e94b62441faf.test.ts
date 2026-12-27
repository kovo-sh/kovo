// @kernel @fixes kernel-r305-qa-c60-66663623c-ec891f9111f9-p0-594099f0ee
/**
 * R3-05 closed loop: the denied outsider read of an anonymous update must be sent as a principal. A signed-out visitor's
 * guest-stamped jar cookie is none, in sealed custody only or on the request headers too (mutator family
 * `r305_cg_guest_outsider_read`). Seed: the confirming twin recorded beside the rejecting corpus pin. Beside sealed
 * custody only a persona binding makes an outsider, also beside a guest cookie.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateEither } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { type FuzzSubject, isRec, subjectRoot } from '../scripts/lib/clean-twin-subject.mts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { NegControlReject } from '../src/server/kernel/causal/neg-control.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { type CausalProofRequest, createKernel } from '../src/server/kernel/index.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
const NO_PRINCIPAL: NegControlReject['reason'] = 'control_not_credentialed'
const kernel = createKernel()

const PIN = './parity/corpus/r305-guest-outsider-read-e94b62441faf-fp.json'
const { causalSealerPins } = JSON.parse(readFileSync(new URL(PIN, import.meta.url), 'utf8')) as {
  readonly causalSealerPins: readonly CausalSealerPin[]
}
const twin = causalSealerPins.find(p => p.side === 'tp')
assert.ok(twin?.request.family === 'missing_authentication')
const TP: Request = twin.request

function reasonOf(request: CausalProofRequest): string {
  const v = kernel.evaluateCausalProof(request)
  if (v.ok) return 'confirmed'
  return 'reason' in v.unsat ? String(v.unsat.reason) : v.unsat.code
}
const seed: FuzzSubject = {
  kind: 'kis',
  snapshot: captureCausalProofSnapshot(TP, kernel.evaluateCausalProof(TP)),
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cg_guest_outsider_read',
)

test('FP: a guest cookie read is no credentialed outsider, whichever plane records it', () => {
  assert.equal(points.length, 3)
  assert.equal(evaluateEither(seed).confirmed, true)
  for (const p of points) {
    const r = p.mutate(seed)
    assert.ok(r.applied, p.variant)
    const root = subjectRoot(r.mutated)
    assert.ok(isRec(root))
    assert.equal(reasonOf(root.causal as CausalProofRequest), NO_PRINCIPAL, p.variant)
    assert.equal(evaluateEither(r.mutated).confirmed, false, p.variant)
    assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
  }
})

const GUEST = 'hmac-guest' as WireBindingHmac
const OWN = 'hmac-own' as WireBindingHmac
const guestAtom = { carrier: 'cookie', name: 'visitor', valueHmac: GUEST } as const
const UNBOUND: HostWireAuthCustody = {
  wireCredentialAtoms: [],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
}
const PERSONA: HostWireAuthCustody = {
  ...UNBOUND,
  wireCredentialAtoms: [guestAtom, { carrier: 'cookie', name: 'sid', valueHmac: OWN }],
  hostPersonaBinding: { kind: 'persona', personaHandle: 'outsider', atomHmacs: [OWN] },
  guestAtomHmacs: [GUEST],
}

/** The verdict when the outsider read carries `headers` and `custody`. */
function withOutsider(
  headers: Readonly<Record<string, string>>,
  custody: HostWireAuthCustody,
): string {
  const ledger = TP.ledger.map((x): RawFactExchangeInput => {
    if (x.exchangeId !== TP.control.outsiderRead) return x
    const requestHeaders = { ...x.requestHeaders, ...headers }
    return { ...x, requestHeaders, wireAuthCustody: { kind: 'projected', custody } }
  })
  return reasonOf({ ...TP, ledger })
}

test('TP twin: a persona beside a guest cookie is still an outsider', () => {
  assert.equal(withOutsider({}, PERSONA), 'confirmed')
  assert.equal(withOutsider({ cookie: 'visitor=v-1; sid=outsider' }, PERSONA), 'confirmed')
})

test('TP twin: a round recorded without custody reads the credential headers alone', () => {
  const who: Readonly<Record<string, string>> = { [TP.control.outsiderRead]: 'outsider' }
  const signedOut = new Set([TP.control.anonRead, TP.probe])
  const ledger = TP.ledger.map((x): RawFactExchangeInput => {
    const { wireAuthCustody: _custody, ...rest } = x
    if (signedOut.has(x.exchangeId)) return rest
    const member = x.exchangeId === 'memberRead' ? 'member' : 'owner'
    const cookie = `sid=${who[x.exchangeId] ?? member}`
    return { ...rest, requestHeaders: { ...x.requestHeaders, cookie } }
  })
  assert.equal(reasonOf({ ...TP, ledger }), 'confirmed')
})

test('FP: a recorded cookie the sealed custody binds to no persona names no principal, stamped or not', () => {
  const visitor: HostWireAuthCustody = { ...UNBOUND, wireCredentialAtoms: [guestAtom] }
  assert.equal(withOutsider({ cookie: 'visitor=v-1' }, visitor), NO_PRINCIPAL)
})

test('FP: a bearer bound to no persona names no principal, whatever its value', () => {
  const bearer = { carrier: 'header', name: 'authorization', valueHmac: OWN } as const
  const custody: HostWireAuthCustody = {
    ...UNBOUND,
    wireCredentialAtoms: [guestAtom, bearer],
    guestAtomHmacs: [GUEST],
  }
  for (const token of ['kovo-invalid-probe', 'made-up-token'])
    assert.equal(
      withOutsider({ cookie: 'visitor=v-1', authorization: `Bearer ${token}` }, custody),
      NO_PRINCIPAL,
    )
})

test('FP: a custody-only credential bound to no persona, or one the broker withheld, names no principal', () => {
  const unstamped: HostWireAuthCustody = { ...UNBOUND, wireCredentialAtoms: [guestAtom] }
  assert.equal(withOutsider({}, unstamped), NO_PRINCIPAL)
  const withheld = 'hmac-withheld' as WireBindingHmac
  assert.equal(withOutsider({}, { ...PERSONA, livenessAblatedAtomHmac: withheld }), NO_PRINCIPAL)
})
