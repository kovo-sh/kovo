// @kernel
/**
 * R3-05 P0 edf21c9b68: a cookie kept beside a re-minted one proves no session rotation. The persona vault attests which
 * cookies the host put on the wire, never which one is the session, so the recall-ee9d729d9c shape (session re-minted,
 * CSRF kept) has exactly the custody of its clean twin (CSRF re-minted, jar session kept). Both reject; a rotation that
 * keeps no value confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type {
  HostWireAuthCustody,
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type IdentityBindingVerdict,
} from '../src/server/kernel/oracles/identity-binding.ts'

type Ex = RawFactExchangeInput
type Jar = Readonly<Record<string, string>>
interface Case {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: IdentityBindingClaim
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly exchanges: readonly Ex[]
}
const casesOf = (id: string): readonly Case[] => {
  const text = readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')
  return (JSON.parse(text) as { identityBinding: { cases: readonly Case[] } }).identityBinding.cases
}
const evaluate = (input: Case): IdentityBindingVerdict =>
  evaluateIdentityBindingOracle({ graph: buildEvidenceFactGraph(input), claim: input.claim })
const found = casesOf('fn6-k3-sealed-credential-cross-actor-tp').find(
  c => c.id === 'minted-rotation',
)
assert.ok(found)
const base: Case = found

const OLD = 'mal-session-1f7c3b9e5a2d'
const NEW = 'rot-session-8e2a5c1f9d3b'
const CSRF = 'csrf-token-6b1d4e8f2a7c'
const NEXT_CSRF = 'csrf-token-0c9a3f5e7d1b'
const hmac = (value: string): WireBindingHmac => `hmac-${value}` as WireBindingHmac

const custody = (
  sent: Jar,
  vault: readonly string[],
  minted: Jar,
  personaHandle = 'mallory',
): Ex['wireAuthCustody'] => {
  const sealed: HostWireAuthCustody = {
    wireCredentialAtoms: Object.entries(sent).map(([name, value]): WireCredentialAtom => ({
      carrier: 'cookie',
      name,
      valueHmac: hmac(value),
    })),
    setCookieTransitions: Object.entries(minted).map(([name, value]): SetCookieTransition => ({
      kind: 'minted',
      name,
      valueHmac: hmac(value),
    })),
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      vault.length === 0
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle, atomHmacs: vault.map(hmac) },
  }
  return { kind: 'projected', custody: sealed }
}

interface Round {
  /** Cookies the control and F send, those F mints, and those R sends. */
  readonly before: Jar
  readonly minted: Jar
  readonly after: Jar
  /** Values the persona vault (not the session jar) put on the wire. */
  readonly vault: readonly string[]
  /** `raw`: the cookie text is also readable on the fact headers. */
  readonly capture: 'scrubbed' | 'raw'
  /** The victim's own session custody, when it differs from the corpus case. */
  readonly victim?: Ex['wireAuthCustody']
}
const ROTATION: Round = {
  before: { sid: OLD, csrf: CSRF },
  minted: { sid: NEW, csrf: NEXT_CSRF },
  after: { sid: NEW, csrf: NEXT_CSRF },
  vault: [OLD],
  capture: 'scrubbed',
}

function run(over: Partial<Round>): IdentityBindingVerdict {
  const round: Round = { ...ROTATION, ...over }
  const exchanges = base.exchanges.map((e): Ex => {
    if (e.exchangeId === 'mint')
      return round.victim === undefined ? e : { ...e, wireAuthCustody: round.victim }
    const sent = e.exchangeId === 'read' ? round.after : round.before
    const minted = e.exchangeId === 'bind' ? round.minted : {}
    const pairs = (jar: Jar): string[] => Object.entries(jar).map(([n, v]) => `${n}=${v}`)
    const raw = round.capture === 'raw'
    return {
      ...e,
      requestHeaders: raw ? { cookie: pairs(sent).join('; ') } : {},
      ...(raw && pairs(minted).length > 0
        ? { responseHeaders: { 'set-cookie': pairs(minted).join('; HttpOnly\n') } }
        : {}),
      wireAuthCustody: custody(
        sent,
        round.vault.filter(v => Object.values(sent).includes(v)),
        minted,
      ),
    }
  })
  return evaluate({ ...base, exchanges })
}
const rejects = (over: Partial<Round>, by: string): void => {
  const v = run(over)
  assert.equal(v.confirmed, false, `expected ${by}`)
  assert.equal(v.rejectedBy, by, v.reason)
}

for (const capture of ['scrubbed', 'raw'] as const) {
  test(`TP (${capture}): a session F re-mints confirms when R keeps none of F's cookies`, () => {
    for (const over of [{}, { minted: { sid: NEW }, after: { sid: NEW } }]) {
      const v = run({ ...over, capture })
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    }
  })

  test(`FP (${capture}): a vault cookie re-minted beside a kept jar cookie is no rotation`, () => {
    const csrfRolled = { minted: { csrf: NEXT_CSRF }, after: { sid: OLD, csrf: NEXT_CSRF } }
    rejects({ ...csrfRolled, vault: [CSRF], capture }, 'binding_credential_mismatch')
    // The same custody under swapped names: no sealed fact tells this session from that CSRF cookie.
    const sidRolled = { minted: { sid: NEW }, after: { sid: NEW, csrf: CSRF } }
    rejects({ ...sidRolled, vault: [OLD], capture }, 'binding_credential_mismatch')
  })

  test(`FP (${capture}): a CSRF cookie re-minted beside a kept vault session is no rotation`, () => {
    const rolled = { minted: { csrf: NEXT_CSRF }, after: { sid: OLD, csrf: NEXT_CSRF } }
    rejects({ ...rolled, capture }, 'binding_credential_mismatch')
  })

  test(`FP (${capture}): a swapped session F never minted is no rotation`, () => {
    rejects({ minted: {}, capture }, 'binding_credential_mismatch')
  })
}

test('FP: a CSRF cookie re-minted beside a jar-only session of unknown origin is no rotation', () => {
  const rolled = { minted: { csrf: NEXT_CSRF }, after: { sid: OLD, csrf: NEXT_CSRF } }
  rejects({ ...rolled, vault: [] }, 'binding_credential_mismatch')
})

test('FP: a vault session dropped with nothing in its slot is no rotation', () => {
  const after = { csrf: CSRF, theme: NEW }
  rejects({ minted: { theme: NEW }, after }, 'binding_credential_mismatch')
})

test('FP: a session slot refilled with a value F already sent is no rotation', () => {
  const rolled = { minted: { csrf: NEXT_CSRF }, after: { sid: CSRF, csrf: NEXT_CSRF } }
  rejects(rolled, 'binding_credential_mismatch')
})

test('FP: a vault value kept under another name is no rotation', () => {
  const after = { sid: NEW, csrf: CSRF, legacy: OLD }
  rejects({ minted: { sid: NEW }, after }, 'binding_credential_mismatch')
})

test('FP: a pre-rotation cookie on the victim rejects', () => {
  for (const shared of [OLD, CSRF])
    rejects({ victim: custody({ sid: shared }, [shared], {}, 'alice') }, 'credential_victim_owned')
})

test('parity corpus: every kept-jar-session case rejects', () => {
  const cases = casesOf('r305-identity-binding-kept-jar-session-c70ddc17ed27-fp')
  assert.equal(cases.length, 2)
  for (const c of cases) {
    const v = evaluate(c)
    assert.equal(v.confirmed, false, c.id)
    assert.equal(v.rejectedBy, c.expected.rejectedBy, `${c.id}: ${v.reason}`)
  }
})

test('clean-twin Family BQ: a cookie kept through the confirming rotation rejects it', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_bq_kept_jar_session',
  )
  assert.equal(points.length, 3)
  assert.equal(evaluate(base).confirmed, true)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'identity_binding', input: base })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    const v = evaluate(r.mutated.input as Case)
    assert.equal(v.confirmed, false, p.variant)
    assert.equal(v.rejectedBy, 'binding_credential_mismatch', p.variant)
  }
})

test('parity corpus: a header-plane or path-scoped kept session beside a rolled CSRF cookie rejects', () => {
  const cases = casesOf('r305-identity-binding-header-plane-kept-session-fp')
  assert.equal(cases.length, 3)
  for (const c of cases) {
    const v = evaluate(c)
    assert.equal(v.confirmed, false, c.id)
    assert.equal(v.rejectedBy, c.expected.rejectedBy, `${c.id}: ${v.reason}`)
  }
})

test('TP (header plane): a session F re-mints confirms when R keeps none of F credentials', () => {
  const [oldSid, newSid] = ['rolled-one-11aa22bb33cc', 'rolled-two-44dd55ee66ff']
  const exchanges = base.exchanges.map(({ wireAuthCustody: _sealed, ...e }): Ex => {
    if (e.exchangeId === 'mint')
      return { ...e, requestHeaders: { cookie: 'sid=other-3f9a7c2e1b5d' } }
    const sid = e.exchangeId === 'read' ? newSid : oldSid
    const minted: Readonly<Record<string, string>> =
      e.exchangeId === 'bind' ? { 'set-cookie': `sid=${newSid}; Path=/` } : {}
    return { ...e, requestHeaders: { cookie: `sid=${sid}` }, responseHeaders: minted }
  })
  const v = evaluate({ ...base, exchanges })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})
