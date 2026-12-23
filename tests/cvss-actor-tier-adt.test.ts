/**
 * CVSS actor provenance + composite Critical grade (hermetic, <1s):
 *   - `CvssActorTier` ADT: `unauthenticated -> PR:N`, `low_privilege -> PR:L`, `high_privilege -> PR:H`;
 *   - a kernel custody receipt persists its actor tier: host-attested `anonymous` is the ONLY actor scored `PR:N`,
 *     `viewer` / `member` score `PR:L`, `admin` / `owner` score `PR:H`, and `unattested` fails closed to `PR:L`;
 *   - pure host `gradeComposite` (vector from the kernel verdict + host persona / tenant facts only):
 *     (a) a cross-tenant composite (`S:C` from host tenants) grades `critical` 9.6;
 *     (b) the 4 grade-level c82 W0-P corpus pins (self-browser, callback-only, email-write-only, same-tier-action)
 *         grade `not_critical` even if the kernel had confirmed them;
 *     (c) a same-tenant same-tier composite stays <= 8.8, and a browser chain without host-attested `A:H` is 8.7 High.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  gradeComposite,
  type CompositeArchetype,
  type CompositeGrade,
  type CompositeGradeInput,
  type CompositeHostPersona,
} from '../src/server/verify/composite-grade.ts'
import {
  confirmedCvssOf,
  kernelCustodyReceiptRow,
  type KernelCustodyActor,
} from '../src/server/verify/confirmed-finding-copy.ts'
import {
  deriveVerifiedCvss31,
  privilegeRequiredOf,
  type CvssActorTier,
} from '../src/server/verify/cvss-v31.ts'

describe('CvssActorTier -> PR', () => {
  it('maps every tier exhaustively', () => {
    const cases: readonly (readonly [CvssActorTier, 'N' | 'L' | 'H', number])[] = [
      ['unauthenticated', 'N', 9.8],
      ['low_privilege', 'L', 8.8],
      ['high_privilege', 'H', 7.2],
    ]
    for (const [actorTier, pr, score] of cases) {
      assert.equal(privilegeRequiredOf(actorTier), pr)
      const cvss = deriveVerifiedCvss31({
        vulnClass: 'command_injection',
        method: 'POST',
        actorTier,
        crossTenant: false,
      })
      assert.equal(cvss?.components.PR, pr, actorTier)
      assert.equal(cvss?.score, score, actorTier)
    }
  })

  it('authenticated-only classes take PR:H for a host-attested high tier, never PR:N', () => {
    const bola = (actorTier: CvssActorTier) =>
      deriveVerifiedCvss31({ vulnClass: 'bola', method: 'GET', actorTier, crossTenant: true })
        ?.components.PR
    assert.equal(bola('unauthenticated'), 'L')
    assert.equal(bola('low_privilege'), 'L')
    assert.equal(bola('high_privilege'), 'H')
  })
})

describe('KernelCustodyActor -> persisted actorTier -> PR', () => {
  const row = (actor: KernelCustodyActor) =>
    kernelCustodyReceiptRow({
      vulnClass: 'command_injection',
      target: { origin: 'http://127.0.0.1:1', method: 'POST', pathAndQuery: '/render' },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      actor,
      tenancy: { kind: 'not_crossed' },
      confirmed: true,
      rule: 'coding_prove:compute_expr',
      reason: 'kernel_confirmed',
      observed: 'kernel_confirmed',
    })
  const pr = (actor: KernelCustodyActor, hostCustody = true) =>
    confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'command_injection',
      receipt: row(actor),
      hostCustody,
    })?.components.PR

  it('anonymous (host-attested, zero credential) persists unauthenticated and scores PR:N', () => {
    const receipt = row({ kind: 'anonymous' }).receipt
    assert.equal(receipt.actorTier, 'unauthenticated')
    assert.equal(receipt.requiredRole, undefined)
    assert.equal(pr({ kind: 'anonymous' }), 'N')
    assert.equal(pr({ kind: 'anonymous' }, false), 'L', 'only host custody may attest anonymity')
  })

  it('attested viewer / member -> PR:L; admin / owner -> PR:H', () => {
    for (const [privilege, tier, expected] of [
      ['viewer', 'low_privilege', 'L'],
      ['member', 'low_privilege', 'L'],
      ['admin', 'high_privilege', 'H'],
      ['owner', 'high_privilege', 'H'],
    ] as const) {
      const actor: KernelCustodyActor = { kind: 'attested', privilege }
      assert.deepEqual(
        [row(actor).receipt.requiredRole, row(actor).receipt.actorTier],
        [privilege, tier],
      )
      assert.equal(pr(actor), expected, privilege)
    }
  })

  it('unattested (ambiguous or missing provenance) fails closed to PR:L', () => {
    assert.equal(row({ kind: 'unattested' }).receipt.actorTier, 'unattested')
    assert.equal(pr({ kind: 'unattested' }), 'L')
  })
})

const persona = (
  personaId: string,
  tier: CompositeHostPersona['tier'],
  tenant: string | null,
): CompositeHostPersona => ({ personaId, tier, tenant })

const MEMBER_A = persona('member_a', 'low_privilege', 'tenant-a')
const HELPER_A = persona('helper_a', 'low_privilege', 'tenant-a')
const ADMIN_A = persona('admin_a', 'high_privilege', 'tenant-a')
const MEMBER_B = persona('member_b', 'low_privilege', 'tenant-b')

const input = (overrides: Partial<CompositeGradeInput> = {}): CompositeGradeInput => ({
  verification: { confirmed: true, terminalVulnClass: 'cryptographic_scope_replay' },
  hopSurfaces: ['http', 'http'],
  terminalMethod: 'POST',
  terminalDataClass: 'metadata',
  attacker: MEMBER_A,
  terminalOwner: MEMBER_B,
  availability: 'none',
  archetype: { kind: 'direct' },
  ...overrides,
})

function notCritical(grade: CompositeGrade): Extract<CompositeGrade, { kind: 'not_critical' }> {
  assert.equal(grade.kind, 'not_critical', grade.vector.vector)
  assert.notEqual(
    grade.vector.severity,
    'critical',
    'a vetoed grade never carries a Critical vector',
  )
  return grade as Extract<CompositeGrade, { kind: 'not_critical' }>
}

describe('gradeComposite: (a) host-proven crossings grade critical', () => {
  it('cross-tenant composite is S:C critical 9.6', () => {
    const grade = gradeComposite(input())
    assert.equal(grade.kind, 'critical')
    assert.equal(grade.vector.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N')
    assert.equal(grade.vector.score, 9.6)
    assert.deepEqual(grade.kind === 'critical' && grade.basis, {
      crossing: { kind: 'cross_tenant', attackerTenant: 'tenant-a', victimTenant: 'tenant-b' },
      archetype: 'direct',
    })
  })

  it('an unconfirmed kernel verdict never grades critical', () => {
    const grade = notCritical(
      gradeComposite(
        input({
          verification: { confirmed: false, terminalVulnClass: 'cryptographic_scope_replay' },
        }),
      ),
    )
    assert.deepEqual(grade.veto, { kind: 'kernel_unconfirmed' })
    assert.equal(grade.vector.components.S, 'U')
  })

  it('email write with token redemption into another principal session is critical', () => {
    const grade = gradeComposite(
      input({
        verification: { confirmed: true, terminalVulnClass: 'auth_bypass' },
        archetype: {
          kind: 'email_write',
          takeover: { stage: 'token_redeemed', sessionPrincipal: MEMBER_B },
        },
      }),
    )
    assert.equal(grade.kind, 'critical')
    assert.equal(grade.vector.score, 9.6)
  })
})

interface CorpusPin {
  readonly id: string
  readonly personas: readonly { handle: string; role: string; tenant: string }[]
  readonly exchanges: readonly { id: string; method: string; persona: string }[]
  readonly composite: {
    readonly terminalVulnClass: string
    readonly attackerPersonas: readonly string[]
    readonly causalEdges: readonly { targetExchangeId: string }[]
  }
}

/** Host facts of a c82 W0-P corpus pin, as if the kernel had confirmed it (grade-level reject branch). */
function pinInput(
  file: string,
  archetype: (personas: ReadonlyMap<string, CompositeHostPersona>) => CompositeArchetype,
  hopSurfaces: CompositeGradeInput['hopSurfaces'],
): CompositeGradeInput {
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${file}.json`, import.meta.url), 'utf8'),
  ) as CorpusPin
  assert.equal(pin.id, file)
  const personas = new Map(
    pin.personas.map(p => {
      const tier = p.role === 'admin' || p.role === 'owner' ? 'high_privilege' : 'low_privilege'
      return [p.handle, persona(p.handle, tier, p.tenant)] as const
    }),
  )
  const attacker = personas.get(pin.composite.attackerPersonas[0]!)!
  const terminalId = pin.composite.causalEdges.at(-1)!.targetExchangeId
  const terminal = pin.exchanges.find(x => x.id === terminalId)!
  return {
    verification: { confirmed: true, terminalVulnClass: pin.composite.terminalVulnClass },
    hopSurfaces,
    terminalMethod: terminal.method,
    terminalDataClass: 'metadata',
    attacker,
    terminalOwner: personas.get(terminal.persona) ?? null,
    availability: 'none',
    archetype: archetype(personas),
  }
}

describe('gradeComposite: (b) the 4 grade-level c82 W0-P corpus pins are not_critical', () => {
  it('c82-self-browser-xss-fp: the only executing browser is the attacker itself', () => {
    const grade = notCritical(
      gradeComposite(
        pinInput(
          'c82-self-browser-xss-fp',
          p => ({ kind: 'stored_markup', executingBrowser: p.get('member_a')! }),
          ['http', 'browser'],
        ),
      ),
    )
    assert.deepEqual(grade.veto, { kind: 'stored_markup_viewer_unproven' })
    assert.equal(grade.vector.components.UI, 'R')
  })

  it('c82-ssrf-callback-only-fp: a bare outbound callback has no secret readback or state change', () => {
    const grade = notCritical(
      gradeComposite(
        pinInput(
          'c82-ssrf-callback-only-fp',
          () => ({ kind: 'outbound_fetch', effect: 'callback_only' }),
          ['http', 'http'],
        ),
      ),
    )
    assert.deepEqual(grade.veto, { kind: 'outbound_fetch_callback_only' })
  })

  it('c82-email-write-no-takeover-fp: an email write with no delivered / redeemed token', () => {
    const grade = notCritical(
      gradeComposite(
        pinInput(
          'c82-email-write-no-takeover-fp',
          () => ({ kind: 'email_write', takeover: { stage: 'write_only' } }),
          ['http', 'http'],
        ),
      ),
    )
    assert.deepEqual(grade.veto, { kind: 'email_write_takeover_unproven', stage: 'write_only' })
  })

  it('c82-same-tier-admin-action-fp: an admin performing an admin action crosses no boundary', () => {
    const grade = notCritical(
      gradeComposite(
        pinInput('c82-same-tier-admin-action-fp', () => ({ kind: 'direct' }), ['http', 'http']),
      ),
    )
    assert.equal(grade.veto.kind, 'below_critical_band')
    assert.equal(grade.vector.components.PR, 'H')
    assert.equal(grade.vector.components.S, 'U')
  })

  it('browser / OOB terminals without archetype evidence fail closed', () => {
    for (const [terminalVulnClass, required] of [
      ['xss_stored', 'stored_markup'],
      ['ssrf', 'outbound_fetch'],
    ] as const) {
      const grade = notCritical(
        gradeComposite(input({ verification: { confirmed: true, terminalVulnClass } })),
      )
      assert.deepEqual(grade.veto, { kind: 'terminal_archetype_unattested', required })
      assert.equal(grade.vector.components.S, 'U', 'the unproven crossing is dropped')
    }
  })

  it('redemption into the attacker own session and a non-distinct credential principal are vetoed', () => {
    const selfSession = notCritical(
      gradeComposite(
        input({
          verification: { confirmed: true, terminalVulnClass: 'auth_bypass' },
          archetype: {
            kind: 'email_write',
            takeover: { stage: 'token_redeemed', sessionPrincipal: MEMBER_A },
          },
        }),
      ),
    )
    assert.deepEqual(selfSession.veto, {
      kind: 'email_write_takeover_unproven',
      stage: 'token_redeemed',
    })
    for (const credentialPrincipal of [null, MEMBER_A]) {
      const grade = notCritical(
        gradeComposite(input({ archetype: { kind: 'query_to_credential', credentialPrincipal } })),
      )
      assert.deepEqual(grade.veto, { kind: 'credential_principal_not_distinct' })
    }
    assert.equal(
      gradeComposite(
        input({ archetype: { kind: 'query_to_credential', credentialPrincipal: MEMBER_B } }),
      ).kind,
      'critical',
    )
  })
})

describe('gradeComposite: (c) calibrated bands below critical', () => {
  it('same-tenant same-tier composite stays <= 8.8', () => {
    const grade = notCritical(gradeComposite(input({ terminalOwner: HELPER_A })))
    assert.equal(grade.vector.components.S, 'U')
    assert.ok(grade.vector.score <= 8.8, String(grade.vector.score))
    assert.deepEqual(grade.veto, { kind: 'below_critical_band', score: grade.vector.score })
  })

  it('browser chain into a distinct admin browser without A:H is 8.7 High; host-attested A:H is critical', () => {
    const browserChain = input({
      verification: { confirmed: true, terminalVulnClass: 'bfla' },
      hopSurfaces: ['http', 'browser'],
      terminalOwner: ADMIN_A,
      archetype: { kind: 'stored_markup', executingBrowser: ADMIN_A },
    })
    const high = notCritical(gradeComposite(browserChain))
    assert.equal(high.vector.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N')
    assert.deepEqual([high.vector.score, high.vector.severity], [8.7, 'high'])
    const critical = gradeComposite({ ...browserChain, availability: 'attested_high' })
    assert.equal(critical.kind, 'critical')
    assert.equal(critical.vector.score, 9)
    assert.deepEqual(critical.kind === 'critical' && critical.basis.crossing, {
      kind: 'privilege_raise',
      from: 'low_privilege',
      to: 'high_privilege',
    })
  })

  it('a same-tier executing browser never proves the stored-markup crossing', () => {
    const grade = notCritical(
      gradeComposite(
        input({
          verification: { confirmed: true, terminalVulnClass: 'bfla' },
          hopSurfaces: ['http', 'browser'],
          terminalOwner: HELPER_A,
          archetype: { kind: 'stored_markup', executingBrowser: HELPER_A },
        }),
      ),
    )
    assert.deepEqual(grade.veto, { kind: 'stored_markup_viewer_unproven' })
  })
})

describe('confirmedCvssOf flows composite severity through gradeComposite', () => {
  it('a composite input scores the grade vector, an uncalibrated terminal stays uncalibrated', () => {
    const composite = input()
    const cvss = confirmedCvssOf({ kind: 'composite', composite })
    assert.deepEqual(cvss, gradeComposite(composite).vector)
    assert.equal(cvss?.severity, 'critical')
    const uncalibrated = input({
      verification: { confirmed: true, terminalVulnClass: 'novel_class' },
    })
    assert.equal(confirmedCvssOf({ kind: 'composite', composite: uncalibrated }), null)
  })

  it('a vetoed composite chain never falls back to single-hop scoring of its terminal', () => {
    // A browser chain without host-attested A:H: gradeComposite caps it below critical, while single-hop scoring
    // of the same terminal (class, method, cross-tenant receipt) would grade the terminal alone.
    const composite = input({ hopSurfaces: ['http', 'browser'] })
    const graded = confirmedCvssOf({ kind: 'composite', composite })
    assert.deepEqual(graded, gradeComposite(composite).vector)
    const singleHop = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: composite.verification.terminalVulnClass,
      method: composite.terminalMethod,
      hostCustody: true,
      receipt: {
        receipt: { resourceTenant: 'tenant-b', actorTier: 'low_privilege' },
        verification: { confirmed: true },
      },
    })
    assert.ok(graded && singleHop, 'both arms are calibrated for the terminal class')
    assert.notEqual(
      graded.vector,
      singleHop.vector,
      'the composite arm is graded, not single-hop scored',
    )
    assert.equal(
      graded.components.UI,
      'R',
      'the browser hop surface is read only by gradeComposite',
    )
  })

  it('the grading arm is a required discriminant (a composite input without `kind` does not compile)', () => {
    const composite = input()
    // @ts-expect-error -- no `kind`: the pre-ADT optional `composite?` shape is unrepresentable
    const legacy: Parameters<typeof confirmedCvssOf>[0] = {
      vulnClass: 'x',
      hostCustody: true,
      composite,
    }
    // @ts-expect-error -- the composite arm carries its host facts (never an empty composite)
    const hollow: Parameters<typeof confirmedCvssOf>[0] = { kind: 'composite' }
    assert.ok(legacy && hollow)
  })
})
