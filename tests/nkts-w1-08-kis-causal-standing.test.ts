/**
 * NKTS W1-08: a persisted `authn` causal capsule decodes every kernel `CredentialStanding` arm. A capsule citing a
 * `revoked_access_grant` was refused as `invalid_capsule`, which blanks its whole run's sealed selection. Clean twins:
 * an unknown standing, or a revoked one missing a cited arm, is still refused whole.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalKisVerdictOf,
  isKisCausalCapsule,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { isCredentialStanding } from '../src/server/verify/replay/kis-causal-standing.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'

type Disclosure = Extract<CausalProofRequest, { readonly family: 'sensitive_disclosure' }>
type Authn = Extract<Disclosure['boundary'], { readonly dimension: 'authn' }>
type Standing = Authn['entitlement']['standing']

const SECRET = '0123456789abcdef0123456789abcdef'
const read = (seq: number, who: string | null, status: number, note: string) =>
  ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: 'https://app.example.test',
    method: seq === 1 || seq === 3 ? 'POST' : 'GET',
    pathAndQuery: '/api/notes/n-1',
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who}` }),
    },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'n-1', note }),
  }) satisfies RawFactExchangeInput

/** ex-1 plant, ex-2 low read, ex-3 revoke, ex-4 denied after it, ex-5 anonymous denial, ex-6 exposure probe. */
const request = (standing: Standing): Disclosure => ({
  family: 'sensitive_disclosure',
  ledger: [
    read(1, 'owner', 201, SECRET),
    read(2, 'guest', 200, ''),
    read(3, 'owner', 200, ''),
    read(4, 'guest', 403, ''),
    read(5, null, 401, ''),
    read(6, 'guest', 200, SECRET),
  ],
  premises: [],
  boundary: {
    dimension: 'authn',
    probe: 'ex-6',
    control: { kind: 'anon_denied', ctrl: 'ex-5' },
    entitlement: { kind: 'credential_custody', standing },
  },
  disclosure: {
    kind: 'secret_mint',
    mint: { mintId: 'm-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
    plant: 'ex-1',
    viewerBaseline: { kind: 'observed', arm: 'ex-2' },
    exposure: 'ex-6',
    fieldPath: [{ kind: 'key', key: 'note' }],
    anonControl: 'ex-5',
    otherWrites: [],
  },
})

const cited = { revoke: 'ex-3', deniedAfter: 'ex-4' } as const
/** Keyed by the kernel union, so a new standing arm needs a row here to compile. */
const STANDINGS: { readonly [K in Standing['kind']]: Extract<Standing, { readonly kind: K }> } = {
  never_issued: { kind: 'never_issued' },
  revoked_grant: { kind: 'revoked_grant', ...cited },
  revoked_access_grant: { kind: 'revoked_access_grant', ...cited },
}

const REFUSED: Readonly<Record<string, unknown>> = {
  'an unknown tag': { kind: 'expired_grant', ...cited },
  'an inherited object key as tag': { kind: 'toString', ...cited },
  'no tag': cited,
  'a non-string tag': { kind: ['revoked_access_grant'], ...cited },
  'revoked_access_grant without revoke': { kind: 'revoked_access_grant', deniedAfter: 'ex-4' },
  'revoked_access_grant without deniedAfter': { kind: 'revoked_access_grant', revoke: 'ex-3' },
  'revoked_access_grant with a non-string arm': {
    kind: 'revoked_access_grant',
    revoke: 3,
    deniedAfter: 'ex-4',
  },
  'revoked_grant without revoke': { kind: 'revoked_grant', deniedAfter: 'ex-4' },
  'revoked_grant without deniedAfter': { kind: 'revoked_grant', revoke: 'ex-3' },
  'a non-record': 'revoked_access_grant',
  null: null,
}

const capsuleOf = (standing: Standing) => {
  const req = request(standing)
  const live = createKernel().evaluateCausalProof(req)
  const snapshot = sanitizeKernelInputSnapshot(
    captureCausalProofSnapshot(req, live, { opId: 'op-1' }),
  )
  return { live, json: JSON.stringify(snapshot) }
}

describe('W1-08: authn capsule credential standings', () => {
  for (const standing of Object.values(STANDINGS)) {
    test(`${standing.kind}: the persisted capsule reads back and replays the live verdict`, () => {
      assert.equal(isCredentialStanding(standing), true)
      assert.equal(isKisCausalCapsule(request(standing)), true)
      const { live, json } = capsuleOf(standing)
      const back = readKernelInputSnapshot(json, KIS_INLINE_ONLY)
      assert.ok(back.ok, JSON.stringify(back))
      const replay = evaluateSnapshot(back.snapshot)
      assert.ok(replay)
      const { confirmed, reasonCode, reason } = replay
      assert.deepEqual({ confirmed, reasonCode, reason }, causalKisVerdictOf(live))
      // Decoding the arm grants nothing: this ledger carries no broker custody, so the kernel itself still rejects.
      assert.equal(confirmed, false)
    })
  }

  for (const [name, standing] of Object.entries(REFUSED)) {
    test(`clean twin: ${name} is refused whole`, () => {
      assert.equal(isCredentialStanding(standing), false)
      const { json } = capsuleOf(STANDINGS.revoked_access_grant)
      const forged = JSON.parse(json)
      assert.equal(isKisCausalCapsule(forged.causal), true, 'only the standing is corrupted')
      forged.causal.boundary.entitlement.standing = standing
      assert.equal(isKisCausalCapsule(forged.causal), false)
      assert.deepEqual(readKernelInputSnapshot(JSON.stringify(forged), KIS_INLINE_ONLY), {
        ok: false,
        reason: 'invalid_capsule',
      })
    })
  }
})
