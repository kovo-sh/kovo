/**
 * GEN10 sign-off P0 `temporal_revocation` `fresh_login_denied` mint binding (@kernel): on a vault-scrubbed request
 * plane the redacted cookie text can never prove the login minted the baseline credential, so the control reads the
 * broker's run-scoped HMAC custody instead (the login's minted `Set-Cookie` atom vs. the baseline's cookie atom).
 * Pins the corpus case `gen10-signoff-fresh-login-custody-fp` on the causal kernel (2B-4): the scrubbed account-disable
 * twin confirms (the scrubbed password-reset twins are refused as `replay_is_issuer_session`, a recall gap), and every
 * missing, one-sided, malformed, mismatched, cleared, duplicated or cross-carrier custody rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { scrubbedPlaneCustodyGap } from '../src/server/verify/coding-prove/prove-temporal-revocation-custody.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  legacyTemporalCausalRequest,
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'gen10-signoff-fresh-login-custody-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly description: string
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly Pin[]
}
const corpus = (id: string): PinCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8')) as PinCase
const pinCase = corpus(CASE_ID)
const pin = (id: string): Pin => pinCase.c23Pins.find(p => p.id === id)!
/** The pins whose causal verdict confirms (the scrubbed password-reset twins are a 2B-4 recall gap). */
const confirming = pinCase.c23Pins.filter(p => p.expected.confirmed)

/** `input` with every arm's `wireAuthCustody` under a JSON path `drop` selects removed. */
function withoutCustody(
  input: TemporalRevocationInput,
  drop: (at: string) => boolean,
): TemporalRevocationInput {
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
  return strip(input, '') as TemporalRevocationInput
}

describe('temporal_revocation fresh-login mint custody corpus pins (@kernel)', () => {
  it('corpus case is a rejecting FP case covering the causal adapter, with a confirming custody twin', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
    assert.ok(confirming.length >= 1)
    assert.ok(confirming.every(p => p.side === 'tp'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 8)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = settle(p.request.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('each confirming scrubbed TP rejects once its custody is dropped (custody is the only binding witness)', () => {
    for (const p of confirming) {
      // Every arm unprojected: the redacted replay plane never binds the baseline credential.
      const all = settle(withoutCustody(p.request.input, () => true))
      assert.equal(all.confirmed, false, p.id)
      assert.equal(all.rejectedBy, 'effect_witness_unbound', p.id)
      // Only the login pair unprojected: the redacted baseline cookie never binds the login's mint.
      const login = settle(
        withoutCustody(p.request.input, at => at.startsWith('/freshLoginDenied/')),
      )
      assert.equal(login.confirmed, false, p.id)
      assert.equal(login.rejectedBy, 'fresh_login_granted_not_minting', p.id)
    }
  })

  it('a custody confirmation never carries an HMAC or credential value', () => {
    const t = legacyTemporalCausalRequest(
      CASE_ID,
      pin('scrubbed-plane-custody-minted-disable').request.input,
    )
    assert.equal(t.kind, 'request')
    if (t.kind !== 'request') return
    const r = createKernel().evaluateCausalProof(t.request)
    assert.ok(r.ok && r.confirmed)
    assert.doesNotMatch(JSON.stringify(r), /a1a1a1a1|gen10-member-session|fixture-pre-reset-secret/)
  })
})

/**
 * R3-05 bypass pins of the GEN10 sign-off review (`r305-gen10-signoff-kernel-p0s-nr2-c3bbe64dac94-fp`), replayed on
 * the causal kernel by `kernel-parity-pin.test.ts`. Each variant is also pinned non-vacuous here: it is a twin of the
 * case above with edits confined to the arms' `wireAuthCustody` (read only by the credential-binding stages), so it is
 * rejected at one of them.
 */
const R305_ID = 'r305-gen10-signoff-kernel-p0s-nr2-c3bbe64dac94-fp'
/** The custody-reading stages: effect / replay credential binding, the issuer-session veto, the fresh-login mint. */
const CUSTODY_STAGE_CODES: ReadonlySet<string> = new Set([
  'effect_witness_unbound',
  'replay_is_issuer_session',
  'fresh_login_granted_not_minting',
])
const r305 = corpus(R305_ID)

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
  const kind = p.request.input.revocationKind
  const twins = pinCase.c23Pins.filter(
    t =>
      t.side === 'tp' &&
      t.request.input.revocationKind === kind &&
      diffPaths(t.request, p.request).every(d => d.includes('/wireAuthCustody/')),
  )
  assert.ok(twins.length > 0, `${p.id}: no TP twin differs from it only in fresh-login custody`)
  return twins[0]!
}

describe('R3-05 GEN10 sign-off custody bypass variants reject at a custody stage (@kernel)', () => {
  it('the review case pins 8 rejecting variants and stays a rejecting FP case', () => {
    assert.equal(r305.id, R305_ID)
    assert.equal(r305.side, 'fp')
    assert.equal(r305.expected.confirmed, false)
    assert.equal(r305.c23Pins.length, 8)
    assert.ok(r305.c23Pins.every(p => p.side === 'fp' && !p.expected.confirmed))
    assert.ok(r305.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
  })

  for (const p of r305.c23Pins) {
    it(`FP ${p.id}: a custody-only twin of a TP, rejected at a custody stage`, () => {
      const twin = twinOf(p)
      assert.equal(settle(twin.request.input).confirmed, twin.expected.confirmed, twin.id)
      const v = settle(p.request.input)
      assert.equal(v.confirmed, false, `${p.id}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
      // P0-7: an unsealable custody record already leaves the replay / login-pair binding unobservable.
      assert.ok(CUSTODY_STAGE_CODES.has(v.rejectedBy ?? ''), `${p.id}: ${v.rejectedBy}`)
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
