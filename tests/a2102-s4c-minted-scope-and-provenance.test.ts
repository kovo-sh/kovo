/**
 * Rung-1 (<5s, `$0`): two rules every Tier 2 text states alike.
 *
 *   MINT        a credential minted with scopes above the actor's own tier is a privilege elevation; its clean twin is a
 *               ceiling check, at the mint or at use;
 *   PROVENANCE  a token an unguarded read handed the actor is no grant; its clean twin is a deliberate disclosure.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { NON_AUTHZ_LABELS } from './helpers/non-authz-twins.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { offerOf } from './helpers/review-offer.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const between = (text: string, from: string, to: string): string => {
  const start = text.indexOf(from)
  const end = text.indexOf(to, start)
  assert.ok(start >= 0 && end > start, `${from} .. ${to}`)
  return text.slice(start, end)
}
const timesIn = (text: string, part: string): number => text.split(part).length - 1

const SYSTEM = flat(defenseAttorneySystemPromptOf())
const CHECK = flat(SPAN_CLAIM_SYSTEM_PROMPT)
const TOOL = submitVerdictTool(offerOf(NON_AUTHZ_LABELS))
const { means, convicts } = ADJUDICATION_FACT_SPECS.restrictionBasis.values.self_privilege_elevation

const RULE_D = between(SYSTEM, '(d) this handler', 'PRIMARY ENTITY.')
const RUNTIME_GRANT = between(SYSTEM, '- An active runtime grant:', '- A tenant-scoped role')
const CHECK_BASIS = between(
  CHECK,
  'restrictionBasis is self_privilege_elevation',
  '; when restrictionBasis is unescaped_stored_sink',
)
const CHECK_CONCESSION = between(CHECK, 'steelmanDefense is a required', 'Report contradicted too')

const MINTED = 'a key, token, invite or other credential'
const HONORED = `${MINTED} whose scopes or permissions production code honors above the actor's own tier is such a`
const CEILING = 'a ceiling check, at the mint or at use,'
const SOURCES = 'possible sources of values the probe presented'
const DISCLOSED = 'unless production code intentionally discloses it to this actor class.'

describe('a credential minted above the actor’s own tier', () => {
  test('TP: rule (d), the basis it is submitted as and the claim check all name the mint', () => {
    assert.ok(RULE_D.includes(`Minting ${HONORED} write`))
    assert.ok(CHECK_BASIS.includes(`minting ${HONORED} binding`))
    assert.ok(means.includes(`mints ${MINTED} with scopes or permissions, that production code`))
    assert.ok(SYSTEM.includes(means), 'the reviewer reads the definition itself')
    assert.equal(convicts, 'write_operation')
  })

  test('CLEAN: a ceiling at the mint or at use excuses it, and so does a scope no code honors', () => {
    for (const text of [RULE_D, means, CHECK_BASIS]) {
      assert.equal(timesIn(text, CEILING), 1)
      assert.match(text, /production code (honors|enforces)/)
      assert.ok(text.includes('own-account credential maintenance'))
    }
  })
})

describe('a token an unguarded read handed the actor', () => {
  test('TP: it is no grant for the reviewer, and conceding it contradicts nothing in the claim check', () => {
    assert.ok(RUNTIME_GRANT.includes(`"${SOURCES}" trace to an unguarded read by this actor`))
    assert.ok(RUNTIME_GRANT.includes('is no such grant'))
    assert.ok(
      CHECK_CONCESSION.includes(
        'Nor is a token or secret the probe presented, when the timeline shows that an unguarded read by the ' +
          "probe's own party returned it",
      ),
    )
  })

  test('CLEAN: a deliberate disclosure and a verified share token stay grants', () => {
    assert.ok(RUNTIME_GRANT.includes(DISCLOSED))
    assert.ok(RUNTIME_GRANT.includes('a verified capability/share token for this request'))
    assert.ok(
      CHECK_CONCESSION.includes(
        'unless cited lines intentionally disclose it to that actor class.',
      ),
    )
  })

  test('each text names the source as its own input shows it', () => {
    const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
    const lead = {
      ...{ origin: ORIGIN, method: 'POST', pathTemplate: ROTATE },
    } as StoredVerificationLead
    const doc = defenseCaseDocOf(
      {
        ...{ lead, snapshot, secrets: [], observedDenials: [] },
        draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
      },
      undefined,
      [],
      'none',
      'none',
      { authorityGain: 'none', presentedValueSources: ['before'] },
    )
    const [source] = doc.presentedValueSources
    assert.ok(source !== undefined)
    assert.ok(projectDefenseCaseFile(doc).includes(`${SOURCES} (host-recorded): ${source}`))
    // The claim check reads no such list, only the exchange itself: its rule names the timeline.
    const probe = spanClaimProbeOf(doc)
    assert.ok(probe !== null)
    assert.ok(probe.timeline.some(step => step.exchangeId === source))
    assert.ok(!('presentedValueSources' in probe))
  })
})

test('the verdict tool names the bases of the one table, and none of the new prose restated', () => {
  assert.deepEqual(Object.keys(ADJUDICATION_FACT_SPECS.restrictionBasis.values), [
    'same_entity_read_restricted',
    'same_entity_same_operation_restricted',
    'cross_principal_auth_material',
    'self_privilege_elevation',
    'unescaped_stored_sink',
    'shipped_source_credential',
    'explicit_read_grant_or_write_only',
    'narrower_dedicated_surface',
    'other_operation_kind_only',
    'different_entity_only',
    'none',
  ])
  const tool = flat(JSON.stringify(TOOL))
  assert.ok(tool.includes('"self_privilege_elevation"'))
  for (const prose of [MINTED, CEILING, SOURCES]) assert.ok(!tool.includes(prose), prose)
})

test('each rule is stated once per place that needs it', () => {
  // The mint: in rule (d) and in the definition of its basis. The provenance: in GRANTS alone.
  assert.equal(timesIn(SYSTEM, CEILING), 2)
  assert.equal(timesIn(CHECK, CEILING), 1)
  assert.equal(timesIn(SYSTEM, SOURCES), 1)
  assert.equal(timesIn(CHECK, 'a token or secret the probe presented'), 1)
})
