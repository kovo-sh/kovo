// @kernel
/**
 * recall-ee9d729d9c: a binding step that re-mints the vault session confirms `identity_binding` even when an ambient or
 * CSRF cookie rides unchanged beside it. The persona vault names the session cookie, so a CSRF cookie re-minted beside a
 * kept session, a kept vault value or a session F never minted still rejects.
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
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type IdentityBindingVerdict,
} from '../src/server/kernel/oracles/identity-binding.ts'

type Ex = RawFactExchangeInput
type Jar = Readonly<Record<string, string>>
interface Case {
  readonly id: string
  readonly claim: IdentityBindingClaim
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly exchanges: readonly Ex[]
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/fn6-k3-sealed-credential-cross-actor-tp.json', import.meta.url),
    'utf8',
  ),
) as { readonly identityBinding: { readonly cases: readonly Case[] } }
const found = corpus.identityBinding.cases.find(c => c.id === 'minted-rotation')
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
  minted: { sid: NEW },
  after: { sid: NEW, csrf: CSRF },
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
        ? { responseHeaders: { 'set-cookie': `${pairs(minted).join('')}; HttpOnly` } }
        : {}),
      wireAuthCustody: custody(
        sent,
        round.vault.filter(v => Object.values(sent).includes(v)),
        minted,
      ),
    }
  })
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: base.mintedCanaries })
  return evaluateIdentityBindingOracle({ graph, claim: base.claim })
}
const rejects = (over: Partial<Round>, by: string): void => {
  const v = run(over)
  assert.equal(v.confirmed, false, `expected ${by}`)
  assert.equal(v.rejectedBy, by, v.reason)
}

for (const capture of ['scrubbed', 'raw'] as const) {
  test(`TP (${capture}): a vault session F re-mints beside an unchanged cookie confirms`, () => {
    const v = run({ capture })
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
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
  rejects({ after }, 'binding_credential_mismatch')
})

test('FP: the pre-rotation session or the unchanged cookie on the victim rejects', () => {
  for (const shared of [OLD, CSRF])
    rejects({ victim: custody({ sid: shared }, [shared], {}, 'alice') }, 'credential_victim_owned')
})
