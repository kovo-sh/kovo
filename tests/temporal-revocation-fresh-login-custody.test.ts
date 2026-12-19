/**
 * GEN10 sign-off P0 `temporal_revocation` `fresh_login_denied` mint binding (@kernel): on a vault-scrubbed request
 * plane the redacted cookie text can never prove the login minted the baseline credential, so the control reads the
 * broker's run-scoped HMAC custody instead (the login's minted `Set-Cookie` atom vs. the baseline's cookie atom).
 * Pins the corpus case `gen10-signoff-fresh-login-custody-fp`: scrubbed password-reset / account-disable twins confirm,
 * and every missing, one-sided, malformed, mismatched, cleared, duplicated or cross-carrier custody rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { scrubbedPlaneCustodyGap } from '../src/server/verify/coding-prove/prove-temporal-revocation-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'gen10-signoff-fresh-login-custody-fp'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly description: string
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly Pin[]
}

/** JSON `witness` strings -> host witness brand + seal (deserialized JSON never carries either). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}
const inputOf = (p: Pin): TemporalRevocationInput =>
  brand(p.request).input as unknown as TemporalRevocationInput
const pin = (id: string): Pin => pinCase.c23Pins.find(p => p.id === id)!
/** `p` with every arm's `wireAuthCustody` under a JSON path `drop` selects removed (before branding and sealing). */
function withoutCustody(p: Pin, drop: (at: string) => boolean): Pin {
  const strip = (v: unknown, at: string): unknown =>
    Array.isArray(v)
      ? v.map((x, i) => strip(x, `${at}/${i}`))
      : v && typeof v === 'object'
        ? Object.fromEntries(
            Object.entries(v)
              .filter(([k]) => !(k === 'wireAuthCustody' && drop(at)))
              .map(([k, x]) => [k, strip(x, `${at}/${k}`)]),
          )
        : v
  return { ...p, request: strip(p.request, '') as UniversalImpactInput }
}

describe('temporal_revocation fresh-login mint custody corpus pins (@kernel)', () => {
  it('corpus case is a rejecting FP case covering the oracle and its mint-binding module', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/oracles/temporal-revocation.ts',
      'src/server/kernel/support/fresh-login-mint.ts',
    ])
      assert.ok(pinCase.covers.files.includes(f), f)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 8)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(
        evaluateUniversalImpact(p.request).confirmed,
        false,
        'unbranded JSON never confirms',
      )
    })
  }

  it('each scrubbed TP rejects once its custody is dropped (custody is the only binding witness)', () => {
    for (const p of pinCase.c23Pins.filter(x => x.side === 'tp')) {
      // Every arm unprojected: the redacted replay plane never binds the baseline.
      const all = evaluateTemporalRevocation(inputOf(withoutCustody(p, () => true)))
      assert.equal(all.confirmed, false, p.id)
      assert.equal(all.rejectedBy, 'replay_credential_binding_mismatch', p.id)
      // Only the login pair unprojected: the redacted baseline cookie never binds the login's mint.
      const login = evaluateTemporalRevocation(
        inputOf(withoutCustody(p, at => at.startsWith('/input/freshLoginDenied/'))),
      )
      assert.equal(login.confirmed, false, p.id)
      assert.equal(login.rejectedBy, 'fresh_login_granted_not_minting', p.id)
    }
  })

  it('a custody confirmation cites arms by id and never an HMAC or credential value', () => {
    const v = evaluateTemporalRevocation(inputOf(pin('scrubbed-plane-custody-minted-reset')))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence['freshLoginGrantedId'], 'w-g10w2-login-granted')
    assert.doesNotMatch(JSON.stringify(v), /a1a1a1a1|gen10-member-session|fixture-pre-reset-secret/)
  })
})

/**
 * R3-05 bypass pins of the GEN10 sign-off review (`r305-gen10-signoff-kernel-p0s-nr2-c3bbe64dac94-fp`). The case is
 * pinned in `kernel-parity-pin.test.ts` through `paths.universalImpact` (every variant replayed through
 * `evaluateUniversalImpact`; `temporal_revocation` is a v8 family with no single-hop receipt rule). Each variant is also
 * pinned non-vacuous here: it is its confirming twin above with edits confined to the arms' sealed `wireAuthCustody`
 * (read only by the credential-binding stages), so it reaches `temporal-revocation.ts` and is rejected at one of them.
 */
const R305_ID = 'r305-gen10-signoff-kernel-p0s-nr2-c3bbe64dac94-fp'
/** The custody-reading stages: replay-vs-baseline binding, login-pair binding, fresh-login mint binding. */
const CUSTODY_STAGE_CODES: ReadonlySet<string> = new Set([
  'replay_credential_binding_mismatch',
  'fresh_login_control_not_bound',
  'fresh_login_granted_not_minting',
])
const r305 = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${R305_ID}.json`), 'utf8'),
) as typeof pinCase

/** JSON paths where two values differ (`a` vs `b`). */
function diffPaths(a: unknown, b: unknown, at = ''): string[] {
  if (
    a &&
    b &&
    typeof a === 'object' &&
    typeof b === 'object' &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)])
    return [...keys].flatMap(k =>
      diffPaths((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], `${at}/${k}`),
    )
  }
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [at]
}
const twinOf = (p: Pin): Pin => {
  const kind = (p.request.input as TemporalRevocationInput).revocationKind
  const twins = pinCase.c23Pins.filter(
    t =>
      t.side === 'tp' &&
      (t.request.input as TemporalRevocationInput).revocationKind === kind &&
      diffPaths(t.request, p.request).every(d => d.includes('/wireAuthCustody/')),
  )
  assert.ok(
    twins.length > 0,
    `${p.id}: no confirming twin differs from it only in fresh-login custody`,
  )
  return twins[0]!
}

describe('R3-05 GEN10 sign-off custody bypass variants reach the mint binding (@kernel)', () => {
  it('the review case pins 8 rejecting variants and stays a rejecting FP case', () => {
    assert.equal(r305.id, R305_ID)
    assert.equal(r305.side, 'fp')
    assert.equal(r305.expected.confirmed, false)
    assert.equal(r305.c23Pins.length, 8)
    assert.ok(r305.c23Pins.every(p => p.side === 'fp' && !p.expected.confirmed))
    for (const f of [
      'src/server/kernel/oracles/temporal-revocation.ts',
      'src/server/kernel/support/fresh-login-mint.ts',
    ])
      assert.ok(r305.covers.files.includes(f), f)
  })

  for (const p of r305.c23Pins) {
    it(`FP ${p.id}: its custody-only twin confirms, the variant rejects at the mint binding`, () => {
      const twin = twinOf(p)
      const t = evaluateUniversalImpact(brand(twin.request))
      assert.equal(t.confirmed, true, `${p.id}: twin ${twin.id} must confirm (${t.reason})`)
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      assert.equal(v.oracleId, 'temporal_revocation', p.id)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      // P0-7: an unsealable custody record already leaves the replay / login-pair binding unobservable.
      assert.ok(CUSTODY_STAGE_CODES.has(v.rejectedBy ?? ''), `${p.id}: ${v.rejectedBy}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.match(
        p.description,
        /reject/i,
        `${p.id}: an FP pin must not be described as confirming`,
      )
    })
  }
})

/**
 * Prove-host custody gate (`prove-temporal-revocation-custody.ts`) for the fresh-login pair on a vault-scrubbed round:
 * the login requests are their own binding group (the kernel compares them only with each other, and binds the
 * granted login's mint to the baseline through HMAC custody), so a cookieless login sent under the persona never
 * splits that persona's session arms; the pair must still ride one atom set and carry broker custody (fail closed).
 */
describe('scrubbed-plane custody partitions the fresh-login pair from the session arms', () => {
  type Role =
    | 'baselineAuthRead'
    | 'postRevokeReplay'
    | 'anonControl'
    | 'freshLoginGranted'
    | 'freshLoginDenied'
    | 'loginRepeat'
  const PAIR: readonly Role[] = ['freshLoginGranted', 'freshLoginDenied']
  const atom = (
    name: string,
    value: string,
    carrier: WireCredentialAtom['carrier'] = 'cookie',
  ): WireCredentialAtom => ({ carrier, name, valueHmac: `hmac-${value}` as WireBindingHmac })
  const custody = (atoms: readonly WireCredentialAtom[]): HostWireAuthCustody => ({
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  })
  interface Hop {
    readonly persona: string | null
    readonly atoms: readonly WireCredentialAtom[] | null
  }
  const session = [atom('sid', 's1')]
  const hops = (over: Partial<Record<Role, Hop>> = {}): Record<Role, Hop> => ({
    baselineAuthRead: { persona: 'member', atoms: session },
    postRevokeReplay: { persona: 'member', atoms: session },
    anonControl: { persona: null, atoms: [] },
    // Sent under the member persona from a cookieless jar: the session the granted login mints does not exist yet.
    freshLoginGranted: { persona: 'member', atoms: [] },
    freshLoginDenied: { persona: 'member', atoms: [] },
    loginRepeat: { persona: 'member', atoms: [atom('sid', 's2')] },
    ...over,
  })
  function gap(h: Record<Role, Hop>, loginPair: readonly Role[] = PAIR) {
    const facts = new Map<string, Readonly<HostExchangeFact>>()
    const arms = new Map<Role, { exchangeId: string; actorPersona: string | null }>()
    for (const [role, hop] of Object.entries(h) as [Role, Hop][]) {
      const exchangeId = `ex-${role}`
      arms.set(role, { exchangeId, actorPersona: hop.persona })
      facts.set(exchangeId, {
        exchangeId,
        requestPlaneVaultScrubbed: true,
        ...(hop.atoms === null ? {} : { wireAuthCustody: custody(hop.atoms) }),
      } as unknown as HostExchangeFact)
    }
    return scrubbedPlaneCustodyGap(arms, { sibling: 'loginRepeat', loginPair }, id => facts.get(id))
  }

  it('a cookieless persona login pair beside one session binding reaches the kernel', () => {
    assert.equal(gap(hops()), null)
  })

  it('regression: grouped with the session arms, the same honest round diverged before the kernel', () => {
    assert.equal(gap(hops(), [])?.code, 'temporal_revocation_credential_binding_diverged')
  })

  it('clean twin: granted and denied logins rode different credentials behind one scrubbed plane', () => {
    const g = gap(hops({ freshLoginDenied: { persona: 'member', atoms: [atom('sid', 's1')] } }))
    assert.equal(g?.code, 'temporal_revocation_credential_binding_diverged')
    assert.match(g.hint, /freshLoginGranted/)
  })

  it('clean twin: a pair split across personas is still compared as one login request', () => {
    const g = gap(
      hops({ freshLoginDenied: { persona: null, atoms: [atom('authorization', 't', 'header')] } }),
    )
    assert.equal(g?.code, 'temporal_revocation_credential_binding_diverged')
  })

  it('the exemption never excuses the session arms: a re-minted replay still diverges', () => {
    const g = gap(hops({ postRevokeReplay: { persona: 'member', atoms: [atom('sid', 's2')] } }))
    assert.equal(g?.code, 'temporal_revocation_credential_binding_diverged')
    assert.match(g.hint, /member/)
  })

  for (const role of PAIR) {
    it(`fail closed: a ${role} arm without broker custody`, () => {
      const g = gap(hops({ [role]: { persona: 'member', atoms: null } }))
      assert.equal(g?.code, 'temporal_revocation_credential_plane_scrubbed')
      assert.match(g.hint, new RegExp(`ex-${role}`))
    })
  }
})
