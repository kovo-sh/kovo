// @kernel @fixes pmr-cb14f72fc53c pmr-e085e56d03ee kernel-r305-c60-be83cb1ef4-p-bebabd71fa70-p0-ad28b0c61a
// @fixes kernel-r305-agents-recall-cf-884ad0951937-p0-82686ae18d
/**
 * Whose exchange the disclosure grant provenance takes a signed-out read for: never a public one. Whether it opened the
 * home page, a page an earlier read linked or an invite link, in a guest jar or with no credential, the id it was shown
 * still links the actor to the owner (stated limit recall-cf7fe12448).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { type CausalProofRequest, createKernel } from '../src/server/kernel/index.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
const CODE = 'inv-77c1e2'
const JAR = 'visitor-jar' as WireBindingHmac
const SHARED = { workspace: 'wsp-6f1c0e9a7b3d5248' }
type Who = 'actor' | 'owner' | 'guest' | 'nobody'
interface Hop {
  readonly who: Who
  readonly path: string
  readonly got?: unknown
  /** Set: the hop answers 302 to this target instead of serving `got`. */
  readonly redirectsTo?: string
}

const CORPUS = 'r305-visitor-capability-read-cb14f72fc53c-fp.json'
const { causalSealerPins } = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', CORPUS), 'utf8'),
) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: CausalProofRequest
  }[]
}
/** The recorded round: one visitor hop, the actor's and the owner's shared reads, then the disclosure. */
const ROUND = causalSealerPins.find(p => p.id === 'home-page-stated-limit-fp')?.request
assert.ok(ROUND)
const [visitor, actorReads, ownerReads, ...proof] = ROUND.ledger
assert.ok(visitor && actorReads && ownerReads)

const signedOut = (who: 'guest' | 'nobody'): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms:
      who === 'nobody' ? [] : [{ carrier: 'cookie', name: 'visit', valueHmac: JAR }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    guestAtomHmacs: who === 'guest' ? [JAR] : [],
  },
})
const sender = (who: Who) => {
  if (who === 'actor') return actorReads
  if (who === 'owner') return ownerReads
  return { ...visitor, wireAuthCustody: signedOut(who) }
}

/** The kernel's verdict on the round after `hops`, the actor then served `actorGot` and the owner the shared id. */
function verdict(hops: readonly Hop[], actorGot: unknown = SHARED): string {
  assert.ok(ROUND)
  const visits = hops.map((h, i) => ({
    ...sender(h.who),
    exchangeId: `visit-${i}`,
    pathAndQuery: h.path,
    ...(h.redirectsTo === undefined
      ? { responseBody: JSON.stringify(h.got ?? { ok: true }) }
      : { status: 302, responseHeaders: { location: h.redirectsTo }, responseBody: '' }),
  }))
  const served = { ...actorReads, responseBody: JSON.stringify(actorGot) }
  const ledger = [...visits, served, ownerReads, ...proof].map((x, i) => ({ ...x, seq: i + 1 }))
  const r = createKernel().evaluateCausalProof({ ...ROUND, ledger } as CausalProofRequest)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : r.unsat.code
}

const SIGNED_OUT = ['guest', 'nobody'] as const
const plain = (who: Who): Hop => ({ who, path: '/', got: SHARED })
const linked = (who: Who): Hop => ({ who, path: `/api/shared/${CODE}`, got: SHARED })
const shows = (who: Who, path = '/'): Hop => ({
  who,
  path,
  got: { next: `/api/shared/${CODE}` },
})
const bounce: Hop = { who: 'nobody', path: '/', redirectsTo: `/api/shared/${CODE}` }

test('FP: a read behind a link that no signed-out page issued is not public', () => {
  for (const who of SIGNED_OUT) {
    assert.equal(verdict([linked(who)]), LINK)
    for (const issuer of [shows('owner'), shows('nobody', '/join/tok-5b1d90')])
      assert.equal(verdict([issuer, linked(who)]), LINK)
    // The actor's own hop may have redeemed a grant too: refused, whichever veto speaks first.
    assert.notEqual(verdict([shows('actor'), linked(who)]), 'confirmed')
  }
})

test('FP: a guest read after a 200 GET of a link is not public', () => {
  for (const who of SIGNED_OUT)
    assert.equal(verdict([{ who, path: `/join?code=${CODE}` }, plain('guest')]), LINK)
})

/** Codes under the wire identity floor: short, all digits, digit-free. */
const BELOW_FLOOR = ['k7a2', '48291055', 'blue-fox-river'] as const
const redeemed = (who: 'guest' | 'nobody', code: string): readonly (readonly Hop[])[] => [
  [{ who, path: `/api/shared/${code}`, got: SHARED }],
  [{ who, path: `/api/workspace?share=${code}`, got: SHARED }],
  [{ who, path: `/join?code=${code}` }, plain('guest')],
]

test('FP: a code below the wire identity floor never makes the read, or a later one in its jar, public', () => {
  for (const who of SIGNED_OUT)
    for (const code of BELOW_FLOOR)
      for (const hops of redeemed(who, code)) assert.equal(verdict(hops), LINK, `${who} ${code}`)
})

test('TP twin: the same codes confirm when the actor was never served the id', () => {
  for (const who of SIGNED_OUT)
    for (const code of BELOW_FLOOR)
      for (const hops of redeemed(who, code))
        assert.equal(verdict(hops, { workspace: 'wsp-2d84b7f05c9e1a36' }), 'confirmed', code)
})

test('FP: stated limit, a plain read, or one whose target a signed-out page linked, is not public', () => {
  for (const who of SIGNED_OUT) {
    assert.equal(verdict([plain(who)]), LINK)
    assert.equal(verdict([shows('nobody'), linked(who)]), LINK)
  }
  assert.equal(verdict([plain('guest'), { who: 'guest', path: `/join?code=${CODE}` }]), LINK)
})

test('FP: a read of a link a redirect minted for one visitor is not public, nor is a later read in its jar', () => {
  for (const who of SIGNED_OUT) assert.equal(verdict([bounce, linked(who)]), LINK)
  assert.equal(verdict([bounce, plain('guest')]), LINK)
})

test('FP: stated limit, beside that redirect a home page or a page it links is not public either', () => {
  assert.equal(verdict([bounce, plain('nobody')]), LINK)
  assert.equal(verdict([bounce, shows('nobody'), linked('nobody')]), LINK)
  assert.equal(verdict([plain('guest'), bounce]), LINK)
})

test('TP twin: the same visits confirm when the actor was never served the id', () => {
  const other = { workspace: 'wsp-2d84b7f05c9e1a36' }
  for (const who of SIGNED_OUT)
    for (const hops of [
      [plain(who)],
      [linked(who)],
      [shows('nobody'), linked(who)],
      [bounce, linked(who)],
    ])
      assert.equal(verdict(hops, other), 'confirmed')
})
