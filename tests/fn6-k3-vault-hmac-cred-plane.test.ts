// @kernel
/**
 * C-16 / N-B1-1: `identity_binding` and `auth_state_machine` read a live credential from the sealed run-scoped HMAC atoms
 * (`wireAuthCustody`), because the broker keeps vault and jar credentials off the fact's request headers. Each guard that
 * used to scan header text (cross-actor, rotation, victim-derived, same-shape control) has its rejecting clean twin here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type {
  HostWireAuthCustody,
  SetCookieTransition,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import {
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
} from '../src/server/kernel/oracles/identity-binding.ts'

type Ex = RawFactExchangeInput
interface Case<C> {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: C
  readonly exchanges: readonly Ex[]
}
interface Doc {
  readonly authStateMachine: { readonly cases: readonly Case<AuthStateMachineClaim>[] }
  readonly identityBinding: {
    readonly cases: readonly (Case<IdentityBindingClaim> & {
      readonly mintedCanaries: readonly MintedCanaryInput[]
    })[]
  }
}
type Verdict = { confirmed: boolean; rejectedBy: string | null; reason: string }

const load = (side: 'fp' | 'tp'): Doc =>
  JSON.parse(
    readFileSync(
      new URL(
        `./parity/corpus/fn6-k3-sealed-credential-cross-actor-${side}.json`,
        import.meta.url,
      ),
      'utf8',
    ),
  ) as Doc
const TP = load('tp')
const tpAsm = TP.authStateMachine.cases
const tpIb = TP.identityBinding.cases
const pick = <T extends { readonly id: string }>(cases: readonly T[], id: string): T => {
  const hit = cases.find(c => c.id === id)
  assert.ok(hit, `corpus case ${id}`)
  return hit
}

type Edit = (exs: readonly Ex[]) => readonly Ex[]
const reseq = (exs: readonly Ex[]): Ex[] => exs.map((e, i) => ({ ...e, seq: i + 1 }))
const asm = (id: string, edit: Edit = x => x, flawedParameter = 'role'): Verdict => {
  const c = pick(tpAsm, id)
  const graph = buildEvidenceFactGraph({ exchanges: reseq(edit(c.exchanges)), mintedCanaries: [] })
  return evaluateAuthStateMachineOracle({ graph, claim: { ...c.claim, flawedParameter } })
}
const ib = (id: string, edit: Edit = x => x): Verdict => {
  const c = pick(tpIb, id)
  const graph = buildEvidenceFactGraph({
    exchanges: reseq(edit(c.exchanges)),
    mintedCanaries: c.mintedCanaries,
  })
  return evaluateIdentityBindingOracle({ graph, claim: c.claim })
}
const patch =
  (id: string, over: Partial<Ex>): Edit =>
  exs =>
    exs.map(e => (e.exchangeId === id ? { ...e, ...over } : e))
const before =
  (id: string, added: Ex): Edit =>
  exs =>
    exs.flatMap(e => (e.exchangeId === id ? [added, e] : [e]))
const body = (json: unknown): Partial<Ex> => ({
  requestBody: JSON.stringify(json),
  requestJson: json,
})

const mint = (session: string, name = 'sid'): SetCookieTransition => ({
  kind: 'minted',
  name,
  valueHmac: `hmac-${session}` as WireBindingHmac,
})
/** Sealed custody of one session cookie; `persona: null` = the jar (not the vault) put it on the wire. */
const custody = (
  session: string | null,
  persona: string | null,
  setCookieTransitions: readonly SetCookieTransition[] = [],
): NonNullable<Ex['wireAuthCustody']> => {
  const valueHmac = `hmac-${session}` as WireBindingHmac
  const sealed: HostWireAuthCustody = {
    wireCredentialAtoms: session === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac }],
    setCookieTransitions,
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      persona === null || session === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: persona, atomHmacs: [valueHmac] },
  }
  return { kind: 'projected', custody: sealed }
}
const ex = (id: string, method: string, path: string, over: Partial<Ex>): Ex => ({
  exchangeId: id,
  seq: 1,
  origin: 'https://app.test',
  method,
  pathAndQuery: path,
  actorPersona: 'mallory',
  status: 200,
  requestHeaders: {},
  responseBody: '{"ok":true}',
  responseJson: { ok: true },
  ...over,
})
const confirms = (v: Verdict): void => assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
const rejects = (v: Verdict, by: string): void => {
  assert.equal(v.confirmed, false, `expected ${by}`)
  assert.equal(v.rejectedBy, by, v.reason)
}

for (const side of ['fp', 'tp'] as const)
  test(`parity corpus fn6-k3-sealed-credential-cross-actor-${side}: every pinned case holds`, () => {
    const doc = load(side)
    for (const c of doc.authStateMachine.cases) {
      const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] })
      const v = evaluateAuthStateMachineOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, side === 'tp', `${c.id}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.rejectedBy, c.expected.rejectedBy ?? null, c.id)
    }
    for (const c of doc.identityBinding.cases) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const v = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, side === 'tp', `${c.id}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.rejectedBy, c.expected.rejectedBy ?? null, c.id)
    }
  })

test('TP twin: a vault-injected session confirms both oracles with no credential on the fact headers', () => {
  confirms(asm('own-vault-session'))
  confirms(ib('own-vault-session'))
})
test('TP twin: a rotated session minted by the transition / binding step confirms both oracles', () => {
  confirms(asm('minted-rotation'))
  confirms(ib('minted-rotation'))
})

test('FP cross-actor: a session another principal was issued, or whose custody is missing, never binds', () => {
  const issued = { wireAuthCustody: custody('alice', 'alice', [mint('mallory')]) }
  rejects(asm('own-vault-session', patch('peer', issued)), 'credential_cross_actor')
  rejects(ib('own-vault-session', patch('mint', issued)), 'credential_victim_owned')
  const unread: Partial<Ex> = {
    wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
  }
  rejects(asm('own-vault-session', patch('peer', unread)), 'credential_cross_actor')
  rejects(ib('own-vault-session', patch('mint', unread)), 'credential_victim_owned')
})
test('FP cross-actor: a rotation never launders a pre-rotation session another principal carries', () => {
  const shared = { wireAuthCustody: custody('mallory', 'alice') }
  rejects(asm('minted-rotation', patch('peer', shared)), 'credential_cross_actor')
  rejects(ib('minted-rotation', patch('mint', shared)), 'credential_victim_owned')
})

test('FP credential_victim_derived: a sign-in naming the victim that minted the session rejects', () => {
  const signIn = (wireAuthCustody: NonNullable<Ex['wireAuthCustody']>): Edit =>
    before('mint', ex('login', 'POST', '/login', { ...body({ user: 'u_alice_k3' }), wireAuthCustody }))
  rejects(
    ib('own-vault-session', signIn(custody(null, null, [mint('mallory')]))),
    'credential_victim_derived',
  )
  rejects(
    ib('own-vault-session', signIn({ kind: 'unprojected', reason: 'broker_unprojected' })),
    'credential_victim_derived',
  )
})

test('FP sameShape: a pre-binding control under another session is no control', () => {
  const other = patch('ctl', { wireAuthCustody: custody('other', 'mallory') })
  rejects(ib('own-vault-session', other), 'pre_binding_control_missing')
  rejects(ib('minted-rotation', other), 'pre_binding_control_missing')
})

test('FP rotation: a body-only token, an earlier-issued session or an unread earlier hop never attests', () => {
  const token = { token: 'rot-session-8e2a5c1f9d3b7a' }
  const bodyOnly: Partial<Ex> = {
    wireAuthCustody: custody('mallory', 'mallory'),
    responseBody: JSON.stringify(token),
    responseJson: token,
  }
  rejects(asm('minted-rotation', patch('step', bodyOnly)), 'credential_swap_unattested')
  rejects(ib('minted-rotation', patch('bind', bodyOnly)), 'binding_credential_mismatch')
  const earlier = { wireAuthCustody: custody('mallory', 'mallory', [mint('rotated')]) }
  rejects(asm('minted-rotation', patch('base', earlier)), 'credential_swap_unattested')
  rejects(ib('minted-rotation', patch('ctl', earlier)), 'binding_credential_mismatch')
  const unread: Partial<Ex> = {
    wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
  }
  rejects(ib('minted-rotation', patch('ctl', unread)), 'binding_credential_mismatch')
  const renamed = { wireAuthCustody: custody('mallory', 'mallory', [mint('rotated', 'theme')]) }
  rejects(asm('minted-rotation', patch('step', renamed)), 'credential_swap_unattested')
})

test('FP rotation: a caller-supplied session the transition only echoes never attests', () => {
  const sid = 'rot-session-8e2a5c1f9d3b7a'
  const echoing = (responseHeaders: Record<string, string>): Edit => {
    const ctl = patch('ctl', body({ code: 'inv-1', sid }))
    const step = patch('step', { ...body({ code: 'inv-1', sid, role: 'admin' }), responseHeaders })
    return exs => step(ctl(exs))
  }
  // The recorded mint is readable: its text is on the request. Masked: the token-sized value may be it.
  const readable = echoing({ 'set-cookie': `sid=${sid}; HttpOnly` })
  rejects(asm('minted-rotation', readable), 'credential_swap_unattested')
  const masked = echoing({ 'set-cookie': '[redacted]' })
  rejects(asm('minted-rotation', masked), 'credential_swap_unattested')
})
test('TP twin: a readable fresh mint confirms beside a token-sized invite code', () => {
  const code = 'invite-code-4417-aa'
  const ctl = patch('ctl', body({ code }))
  const step = patch('step', {
    ...body({ code, role: 'admin' }),
    responseHeaders: { 'set-cookie': 'sid=rot-session-8e2a5c1f9d3b7a; HttpOnly' },
  })
  confirms(asm('minted-rotation', exs => step(ctl(exs))))
})

test('FP credential_weak: a lone jar cookie of unknown origin or a repeated cookie slot is no credential', () => {
  const jar = { wireAuthCustody: custody('mallory', null) }
  const all: Edit = exs => exs.map(e => (e.actorPersona === 'mallory' ? { ...e, ...jar } : e))
  rejects(asm('own-vault-session', all), 'credential_weak')
  rejects(ib('own-vault-session', all), 'credential_weak')
  const one = custody('mallory', 'mallory')
  assert.equal(one.kind, 'projected')
  const repeated: NonNullable<Ex['wireAuthCustody']> = {
    kind: 'projected',
    custody: {
      ...one.custody,
      wireCredentialAtoms: [
        ...one.custody.wireCredentialAtoms,
        { carrier: 'cookie', name: 'sid', valueHmac: 'hmac-second' as WireBindingHmac },
      ],
    },
  }
  const twice: Edit = exs =>
    exs.map(e => (e.actorPersona === 'mallory' ? { ...e, wireAuthCustody: repeated } : e))
  rejects(ib('own-vault-session', twice), 'credential_weak')
})
test('TP twin: a jar session minted by an earlier exchange of the same actor confirms', () => {
  const jar = { wireAuthCustody: custody('mallory', null) }
  const login = ex('login', 'POST', '/login', {
    ...body({ user: 'mallory' }),
    wireAuthCustody: custody(null, null, [mint('mallory')]),
  })
  const all: Edit = exs =>
    before('base', login)(exs.map(e => (e.actorPersona === 'mallory' ? { ...e, ...jar } : e)))
  confirms(asm('own-vault-session', all))
})

test('FP held secret: a step-up that needs the sign-in password is no flawed transition', () => {
  const password = 'hunter2-correct-horse'
  // The sign-in returned its token in a masked body, so no custody record names the session it issued.
  const login = ex('login', 'POST', '/login', {
    ...body({ user: 'mallory', password }),
    wireAuthCustody: custody(null, null),
  })
  const stepUp = patch('step', body({ code: 'inv-1', password }))
  const edit: Edit = exs => before('base', login)(stepUp(exs))
  rejects(
    asm('own-vault-session', edit, 'password'),
    'transition_missing_flawed_parameter',
  )
  const masked = patch('step', body({ code: 'inv-1', session: '[redacted]' }))
  rejects(
    asm('own-vault-session', masked, 'session'),
    'transition_missing_flawed_parameter',
  )
})
