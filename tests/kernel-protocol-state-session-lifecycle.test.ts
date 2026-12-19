/**
 * C104a session-lifecycle `protocol_state` sub-oracles (@kernel): replays the
 * `tests/parity/corpus/r305-c104a-session-lifecycle-fp.json` `sessionLifecyclePins` against the real kernel. Each
 * confirming input confirms (directly and through `evaluateProtocolStateOracle`), and every clean-twin negative control
 * rejects with its pinned code.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type ProtocolReadArm,
  type ProtocolStateVerdict,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  evaluateForcedSessionInvalidation,
  type CredentialRedemptionInput,
  type ForcedSessionInvalidationInput,
  type SessionActorTier,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

type Oracle = 'forced_session_invalidation' | 'credential_redemption'
type Fields = Record<string, unknown>
interface Control {
  readonly id: string
  readonly side: 'fp'
  readonly patch: Readonly<Record<string, Partial<ProtocolReadArm> | null>>
  readonly extraTranscript?: readonly ProtocolReadArm[]
  readonly actorTier?: SessionActorTier
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
interface OraclePins {
  readonly confirming: Fields
  readonly clean_twin_negative_control: readonly Control[]
}

interface SessionLifecycleCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sessionLifecyclePins: Readonly<Partial<Record<Oracle, OraclePins>>>
}
const loadCase = (id: string): SessionLifecycleCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as SessionLifecycleCase

const corpus = loadCase('r305-c104a-session-lifecycle-fp') as SessionLifecycleCase & {
  readonly sessionLifecyclePins: Readonly<Record<Oracle, OraclePins>>
}
/**
 * R3-05 reviewer counterexamples: the probe, or another actor exchange beside it (an uncited in-window call, the cited
 * baseline), presents the victim's own session token outside the auth headers.
 */
const VICTIM_TOKEN_CASES = [
  'r305-c104a-fsi-probe-presents-victim-token-fp',
  'r305-c104a-fsi-window-actor-carries-victim-token-fp',
] as const

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

/** Applies per-arm shallow patches (`null` drops the arm); the transcript is every present arm plus extras. */
function inputOf(
  oracle: Oracle,
  control?: Control,
  pins: SessionLifecycleCase['sessionLifecyclePins'] = corpus.sessionLifecyclePins,
): Fields {
  const base = pins[oracle]!.confirming
  const out: Fields = { ...base }
  for (const [k, p] of Object.entries(control?.patch ?? {})) {
    out[k] = p === null ? null : { ...(base[k] as ProtocolReadArm), ...p }
  }
  if (control?.actorTier) out.actorTier = control.actorTier
  const arms = Object.values(out).filter(isArm)
  out.transcript = [...arms, ...(control?.extraTranscript ?? [])].sort((a, b) => a.seq - b.seq)
  return out
}

const evaluate = (oracle: Oracle, input: Fields): ProtocolStateVerdict =>
  oracle === 'forced_session_invalidation'
    ? evaluateForcedSessionInvalidation(input as unknown as ForcedSessionInvalidationInput)
    : evaluateCredentialRedemption(input as unknown as CredentialRedemptionInput)

describe('C104a session-lifecycle protocol_state sub-oracles (@kernel)', () => {
  it('corpus case is a rejecting FP pin with confirming twins and distinct controls', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const oracle of ['forced_session_invalidation', 'credential_redemption'] as const) {
      const ids = corpus.sessionLifecyclePins[oracle].clean_twin_negative_control.map(c => c.id)
      assert.ok(ids.length >= 12, oracle)
      assert.equal(new Set(ids).size, ids.length, oracle)
    }
  })

  for (const oracle of ['forced_session_invalidation', 'credential_redemption'] as const) {
    it(`${oracle}: the confirming input confirms, directly and through the protocol_state dispatcher`, () => {
      const verdict = evaluate(oracle, inputOf(oracle))
      assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
      assert.equal(verdict.oracleId, oracle)
      const routed = evaluateProtocolStateOracle({ oracle, input: inputOf(oracle) } as never)
      assert.equal(routed.confirmed, true, JSON.stringify(routed))
    })

    for (const control of corpus.sessionLifecyclePins[oracle].clean_twin_negative_control) {
      it(`${oracle}: rejects clean twin ${control.id}`, () => {
        const verdict = evaluate(oracle, inputOf(oracle, control))
        assert.equal(verdict.confirmed, false)
        assert.equal(verdict.rejectedBy, control.expected.rejectedBy, verdict.reason)
      })
    }
  }

  for (const caseId of VICTIM_TOKEN_CASES)
    describe(`forced_session_invalidation: actor carrier presenting a victim / bystander-held token (${caseId})`, () => {
      const victimTokenCase = loadCase(caseId)
      const pins = victimTokenCase.sessionLifecyclePins
      const fsi = pins.forced_session_invalidation!
      it('is a rejecting FP pin whose confirming twin (credentials on the wire, none carried) confirms', () => {
        assert.equal(victimTokenCase.side, 'fp')
        assert.equal(victimTokenCase.expected.confirmed, false)
        const verdict = evaluate(
          'forced_session_invalidation',
          inputOf('forced_session_invalidation', undefined, pins),
        )
        assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
      })
      for (const control of fsi.clean_twin_negative_control) {
        it(`rejects ${control.id}`, () => {
          const input = inputOf('forced_session_invalidation', control, pins)
          const verdict = evaluate('forced_session_invalidation', input)
          assert.equal(verdict.confirmed, false)
          assert.equal(verdict.rejectedBy, control.expected.rejectedBy, verdict.reason)
        })
      }
    })

  it('forced_session_invalidation: a missing arm or an absent transcript fails closed', () => {
    const missing = inputOf('forced_session_invalidation')
    missing.victimAfter = null
    assert.equal(
      evaluate('forced_session_invalidation', missing).rejectedBy,
      'forced_session_invalidation_missing_arm',
    )
    const untranscribed = inputOf('forced_session_invalidation')
    untranscribed.transcript = null
    assert.equal(
      evaluate('forced_session_invalidation', untranscribed).rejectedBy,
      'forced_session_invalidation_missing_transcript',
    )
  })

  it('credential_redemption: malformed leaf paths and a missing own-credential twin fail closed', () => {
    const proto = inputOf('credential_redemption')
    proto.secretLeafPath = ['__proto__']
    assert.equal(
      evaluate('credential_redemption', proto).rejectedBy,
      'credential_redemption_malformed_paths',
    )
    const noOwn = inputOf('credential_redemption')
    noOwn.ownProbe = null
    assert.equal(
      evaluate('credential_redemption', noOwn).rejectedBy,
      'credential_redemption_missing_arm',
    )
  })
})
