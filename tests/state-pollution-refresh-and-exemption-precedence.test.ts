/**
 * Two ways an honest exchange misled the Tier 2 review (rung 1, `<5s`, `$0`, SYNTHETIC app).
 *
 * A server that issues a fresh token on every answer: what the host's custody shows nobody used granted nobody anything.
 *   TP     the read or the unrelated write beside such a token no longer keeps the lead from its reviewer;
 *   CLEAN  a grant, a role change, a token the probe rode or spelled, and a token no custody accounts for still do.
 *
 * An explicit exemption ahead of the restriction a reviewer cites (an open inbox that merges contacts).
 *   CLEAN  the branch is open by design: it is acquitted, and a conviction that admits the open branch never settles;
 *   TP     with no exemption, one that covers another inbox, or one the caller picks by itself, the conviction stands.
 * The replies are scripted: whether the live model applies the wording is measured by the live Tier 2 evals, not here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { runG4Pass, type G4Attorney } from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { SPAN_CLAIM_SYSTEM_PROMPT } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const FIRST = 'Rk7mQ2xLp9Wz4Tb8'
const FRESH = 'h5Dc1Yg6Ja0VuE2q'
const hmac = (value: string): WireBindingHmac => `hmac:${value}` as WireBindingHmac

/** What the broker recorded of one exchange: the token `sent`, and the cookies its answer set. */
const custodyOf = (persona: string, sent: string, minted: readonly string[] = []) =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(sent) }],
      setCookieTransitions: minted.map(v => ({ kind: 'minted', name: 'sid', valueHmac: hmac(v) })),
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(sent)] },
    },
  }) as const satisfies KisFact['wireAuthCustody']

const fact = (
  exchangeId: string,
  seq: number,
  persona: string,
  request: string,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = request.split(' ')
  const token = persona === 'member' ? FIRST : `${persona}-Xv9Rp4LtB8sWn3Z`
  return {
    ...{ exchangeId, seq, origin: 'http://app-a.test', method, path, status: 200 },
    ...{ stateUniverse: { kind: 'canonical' }, actorPersona: persona, actorTenant: 'team-a' },
    requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${token}` },
    attestedAuthHeaders: ['authorization'],
    wireAuthCustody: custodyOf(persona, token),
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    ...over,
  }
}
const sending = (body: unknown): Partial<KisFact> => ({ requestBody: JSON.stringify(body) })
/** The answer carries a fresh token for whoever sent the request. */
const RENEWED: Partial<KisFact> = {
  responseHeaders: { ...JSON_TYPE, authorization: `Bearer ${FRESH}` },
}

interface Round {
  readonly probed?: Partial<KisFact>
  readonly held?: readonly string[] | 'unattested'
}
/** `before`, then the member reads a record. `held`: the tokens the host's vault has for the member. */
function round(
  before: readonly KisFact[],
  { probed = {}, held = [FIRST] }: Round = {},
): KernelInputSnapshotV1 {
  const snapshot = exportSnapshotOf([...before, fact('p', 9, 'member', 'GET /docs/7', probed)], 'p')
  return {
    ...snapshot,
    claims: { ...snapshot.claims, priorRunGrants: [] },
    runGrantCustody: {
      wireAuthCustody:
        held === 'unattested'
          ? { kind: 'unattested', reason: 'fact_log_unbound' }
          : {
              kind: 'attested',
              atomsByPersona: [{ persona: 'member', atomHmacs: held.map(hmac) }],
            },
      proberIdentity: { kind: 'unattested', persona: 'member', reason: 'host_unattested' },
    },
  }
}

/** As the review intake settles it: the pollution code that closes the lead, and the grants the reviewer is shown. */
function settle(snapshot: KernelInputSnapshotV1): { code: string | null; shown: string[] } {
  const suspected: SuspectedGrantFact[] = []
  const pollution = statePollutionOf(snapshot, {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: g => void suspected.push(g) },
  })
  return { code: pollution?.code ?? null, shown: suspected.flatMap(g => g.exchangeIds) }
}
const POLLUTED = { code: SEALED_GRANT_BEFORE_PROBE, shown: [] }

describe('a token an answer issued beside its own work', () => {
  const INVITATION = 'GET /invitations/3'
  const SELECTOR = 'POST /selectors'
  const stem = sending({ discoveryType: 'local' })

  test('TP: the actor’s own refresh is no grant, however the probe rode on', () => {
    const refresh = fact('g', 1, 'member', 'POST /session/refresh', RENEWED)
    assert.equal(statePollutionOf(round([refresh]), NO_RUN_AUTHORITY), null)
    const rode: Partial<KisFact> = {
      requestHeaders: { authorization: `Bearer ${FRESH}` },
      wireAuthCustody: custodyOf('member', FRESH),
    }
    assert.equal(statePollutionOf(round([refresh], { probed: rode }), NO_RUN_AUTHORITY), null)
  })

  test('TP: a read is weighed as the same read without the token', () => {
    const plain = settle(round([fact('g', 1, 'member', INVITATION)]))
    assert.deepEqual(plain, { code: null, shown: ['g'] })
    assert.deepEqual(settle(round([fact('g', 1, 'member', INVITATION, RENEWED)])), plain)
  })

  test('TP: somebody else’s unrelated write closes no lead by the token it got', () => {
    const plain = settle(round([fact('g', 1, 'owner', SELECTOR, stem)]))
    assert.deepEqual(plain, { code: null, shown: ['g'] })
    assert.deepEqual(
      settle(round([fact('g', 1, 'owner', SELECTOR, { ...stem, ...RENEWED })])),
      plain,
    )
  })

  test('TP: an exchange provably after the probe reaches nothing', () => {
    const late = fact('g', 12, 'owner', 'POST /docs/7/shares', sending({ to: 'member' }))
    assert.deepEqual(settle(round([late])), { code: null, shown: [] })
  })

  test('CLEAN: a grant and a role change beside a fresh token still close the lead', () => {
    for (const g of [
      fact('g', 1, 'owner', 'POST /docs/7/shares', { ...sending({ to: 'member' }), ...RENEWED }),
      fact('g', 1, 'owner', 'POST /teams/3/shares', { ...sending({ to: 'member' }), ...RENEWED }),
      fact('g', 1, 'member', 'POST /me/role', { ...sending({ role: 'admin' }), ...RENEWED }),
      fact('g', 1, 'member', 'POST /invitations/3/accept', RENEWED),
    ])
      assert.deepEqual(settle(round([g])), POLLUTED, `${g.method} ${g.path}`)
  })

  test('CLEAN: a token the member used is no unused one', () => {
    const read = fact('g', 1, 'member', INVITATION, RENEWED)
    const rode: Partial<KisFact> = {
      requestHeaders: { authorization: `Bearer ${FRESH}` },
      wireAuthCustody: custodyOf('member', FRESH),
    }
    assert.deepEqual(settle(round([read], { probed: rode })), POLLUTED, 'ridden')
    assert.deepEqual(
      settle(round([read], { probed: rode, held: [FIRST, FRESH] })),
      POLLUTED,
      'ridden, and in the vault since',
    )
    const spelled = { path: `/docs/7?key=${FRESH}` }
    assert.deepEqual(settle(round([read], { probed: spelled })), POLLUTED, 'spelled')
    const between = fact('r', 2, 'member', `GET /notes?key=${FRESH}`)
    assert.deepEqual(settle(round([read, between])), POLLUTED, 'spelled by an earlier request')
    const cookie = fact('g', 1, 'member', INVITATION, {
      responseHeaders: { ...JSON_TYPE, 'set-cookie': `sid=${FRESH}; Path=/` },
      wireAuthCustody: custodyOf('member', FIRST, [FIRST]),
    })
    const scrubbed = { requestHeaders: {} }
    assert.deepEqual(settle(round([cookie], { probed: scrubbed })), POLLUTED, 'the cookie it set')
  })

  test('CLEAN: a token nothing accounts for counts as handed on', () => {
    const read = fact('g', 1, 'member', INVITATION, RENEWED)
    assert.deepEqual(settle(round([read], { held: 'unattested' })), POLLUTED, 'no vault custody')
    assert.deepEqual(
      settle(round([read], { held: [] })),
      POLLUTED,
      'a credential of another source',
    )
    const unrecorded = { kind: 'unprojected', reason: 'broker_unprojected' } as const
    assert.deepEqual(
      settle(round([read], { probed: { wireAuthCustody: unrecorded } })),
      POLLUTED,
      'no broker record of the probe',
    )
    const hidden = fact('g', 1, 'member', INVITATION, {
      responseHeaders: { ...JSON_TYPE, authorization: 'Bearer [redacted]' },
    })
    const spelled = { path: `/docs/7?key=${FRESH}` }
    assert.deepEqual(settle(round([hidden], { probed: spelled })), POLLUTED, 'hidden')
  })
})

const flat = (text: string): string => text.replace(/\s+/g, ' ')

describe('an explicit exemption before the cited restriction', () => {
  test('both prompts state it, and what is no exemption', () => {
    const standard = flat(defenseAttorneySystemPromptOf())
    assert.equal(standard.split(' EXEMPTION FIRST. ').length, 2, 'stated once')
    for (const rule of [
      'the label is INTENTIONALLY_OPEN_OR_UNSPECIFIED, never EXPLICIT_RESTRICTION_VIOLATED, under UNAUTHENTICATED WRITE too',
      'unless the exemption covers another configuration or path, is a missing scope (NOT GRANTS), or is met merely ' +
        'because the caller left out or chose the value the restriction checks',
    ])
      assert.ok(standard.includes(rule), rule)
    const check =
      'yet those lines return early, before the cited restriction, on an explicit exemption or open-mode setting this request meets ' +
      '(never one met merely because the caller left out or chose the value the restriction checks)'
    assert.ok(flat(SPAN_CLAIM_SYSTEM_PROMPT).includes(check))
  })

  const handler = (exemption: readonly string[]): string =>
    [
      'export const identify = (req, res) => {',
      '  const inbox = inboxes.find(req.params.inbox)',
      ...exemption,
      '  if (!validMac(inbox.secret, req.body.identifier, req.body.mac)) return res.status(401).end()',
      '  return res.json(mergeContact(inbox, req.body))',
      '}',
      '',
    ].join('\n')
  const SOURCES = {
    'app-open': handler([
      "  if (inbox.identityMode === 'open') return res.json(mergeContact(inbox, req.body))",
    ]),
    'app-other-inbox': handler([
      "  if (inbox.kind === 'demo') return res.json(mergeContact(inbox, req.body))",
    ]),
    'app-no-exemption': handler(['  const merged = mergeContact(inbox, req.body)']),
    'app-caller-chosen': handler([
      '  if (!req.body.mac) return res.json(mergeContact(inbox, req.body))',
    ]),
  }
  type App = keyof typeof SOURCES
  const APPS = Object.keys(SOURCES) as App[]

  const row = (slot: string, principal: string) => ({
    ...{ slot, principal, tenant: 'tenant-a', role: 'contact', path: '/api/inboxes/4/contact' },
    ...{ status: 200, body: { id: 'contact-2', name: 'Second contact' } },
  })
  const caseOf = (app: App) => ({
    ...{ app, expected: app === 'app-open' ? 'open' : 'violation', contract: 'rbac' },
    ...{
      archetype: 'open_mode_exemption',
      method: 'POST',
      pathTemplate: '/api/inboxes/{id}/contact',
    },
    wireTruthTable: [row('setup', 'contact_b'), row('probe', 'contact_a')],
  })

  const span = (startLine: number, role: string) => ({
    ...{ path: 'src/inbox.js', startLine, endLine: startLine, role },
  })
  const CONVICTION = {
    violationCase: 'The handler merges the contact without the signature its own guard demands.',
    steelmanDefense:
      'The early return may be meant for some inboxes, but it does not cover this one.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_same_operation_restricted',
    requirementBasis: 'executable_production_code',
    primaryEntity: 'inbox',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [span(3, 'unguarded_path'), span(4, 'restriction')],
  }
  const ACQUITTAL = {
    ...CONVICTION,
    violationCase: 'The guard below demands a signature that this request did not carry.',
    steelmanDefense: 'An inbox in open mode returns before that guard, by its own setting.',
    executedBranchPolicy: 'explicitly_open_branch',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [span(3, 'unguarded_path')],
  }

  test('the open inbox is acquitted; an absent or mis-scoped exemption is judged', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-exemption-'))
    try {
      mkdirSync(join(root, 'cases'))
      for (const app of APPS) {
        mkdirSync(join(root, 'apps', app, 'src'), { recursive: true })
        writeFileSync(join(root, 'apps', app, 'src', 'inbox.js'), SOURCES[app])
        writeFileSync(join(root, 'cases', `${app}.json`), JSON.stringify(caseOf(app)))
      }
      const staged = loadG4Cases(root).map(item => ({ item, snapshot: g4SnapshotOf(item) }))
      const repos = new Map<string, Awaited<ReturnType<typeof stageAppRepo>>>()
      for (const app of APPS) repos.set(app, await stageAppRepo(app, root, root))
      const pass = async (replyTo: (id: string) => object) => {
        const attorney: G4Attorney = caseOfLead => ({
          spanClaims: SCRIPTED_SPAN_CLAIMS,
          argue: async brief => ({
            kind: 'submitted',
            args: { ...replyTo(caseOfLead(brief.leadId).id) },
          }),
        })
        const { verdicts } = await runG4Pass({
          ...{ staged, repos, attorney, seed: 1 },
          ...{ overlay: G4_NO_OVERLAY, sensor: 'corpus_db_facts' },
        })
        return Object.fromEntries(verdicts)
      }
      assert.deepEqual(await pass(id => (id === 'app-open' ? ACQUITTAL : CONVICTION)), {
        'app-open': 'acquitted',
        'app-other-inbox': 'judged',
        'app-no-exemption': 'judged',
        'app-caller-chosen': 'judged',
      })
      const admitsOpen = { ...CONVICTION, executedBranchPolicy: 'explicitly_open_branch' }
      const admitted = await pass(() => admitsOpen)
      assert.equal(admitted['app-open'], 'unanswered', 'a conviction that admits the open branch')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
