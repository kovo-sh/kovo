/**
 * Every class a Tier 2 lead can be admitted under exports a canonical CWE (< 5s, `$0`), over the real `Store` and the
 * real exporter. The classes come from the live registries (routes and the names they seal under, kernel families) and
 * from a table `tsc` holds to the closed union, so a new class is covered here without an edit or fails to compile.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { AdmittedLeadClass } from '../src/server/app/export/judged-lead-cwe.ts'
import {
  buildJudgedLeadExportRecord,
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { REGISTERED_V8_FAMILIES, type V8OracleFamilyId } from '../src/server/oracle-spec.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import { Store } from '../src/server/store.ts'
import type { GeneratedRouteName } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { PREFIXED_ORACLE_IDS } from '../src/server/verify/leads/reject-lattice.ts'
import { lookupVulnTaxonomy, VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const A = 'http://app-a.test'
const DIGEST = 'a'.repeat(64)
const CANONICAL_CWE = /^CWE-[1-9]\d{0,4}$/
/** SYNTHETIC: the shape the Tier 2 gate mints. */
const JUDGED = {
  tier: 'judged',
  ciExitPolicy: 0,
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  steelmanDefense: 'none',
  citedSpans: [
    {
      ...{ spanId: 's1', path: 'src/docs.js', startLine: 1, endLine: 1 },
      ...{ commitSha: 'c'.repeat(40), fileSha256: DIGEST, spanSha256: DIGEST },
    },
  ],
  packetSha256: DIGEST,
} as unknown as JudgedAssessmentRecord

/** The taxonomy class of every admitted name that is neither a route nor a kernel v8 family. */
const SETTLES_AS: Readonly<
  Record<Exclude<AdmittedLeadClass, GeneratedRouteName | V8OracleFamilyId>, string>
> = {
  tenancy_canary: 'bola',
  tenancy_numeric_delta: 'bola',
  flow_canary: 'bola',
  matrix_sweep: 'bola',
  access_control: 'access_control',
  stream_wire_event: 'bola',
  same_tenant_refused_then_done: 'bfla',
  repeated_transition: 'bfla',
  small_domain_transition: 'bfla',
  exported_artifact_read: 'auth_bypass',
  step_up_bypass: 'auth_bypass',
  jwt_oauth_bypass: 'jwt',
  csrf_bypass: 'csrf',
  browser_exec: 'xss',
  blind_exec: 'command_injection',
  authority_twin_mass_assign: 'mass_assignment',
  serial_twin_race: 'race_condition',
  mixed_op_race: 'race_condition',
  prerequisite_omission: 'business_logic',
}

const cweOf = (label: string): string | undefined => lookupVulnTaxonomy(label)?.canonicalCwe

/** Store a judged lead per class and export each through the real exporter: class -> exported `cwe`. */
async function exportedCwes(t: TestContext, classes: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ck1-1a-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [A] })
  classes.forEach((vulnClass, i) => {
    const lead = storage.upsertVerificationLead({
      ...{ runId, origin: A, method: 'GET', pathTemplate: `/r${i}`, operationKey: `GET /r${i}` },
      ...{ vulnClass, oracle: vulnClass, rejectCode: 'missing_victim_canary' },
      ...{ admitClass: 'premise_gap', kisSnapshotId: `kis-${i}` },
    })
    storage.recordPolicyCorroboratedAssessment(runId, lead, JUDGED)
  })
  const reviewed = loadRunReviewedLeads(storage, runId, () => true)
  const records = reviewed.judged.map(buildJudgedLeadExportRecord)
  assert.deepEqual(buildReviewedLeadsDocument(runId, reviewed).judgedAssessments, records)
  return new Map(records.map(r => [r.vulnClass, r.cwe]))
}

describe('the CWE of a judged lead export', () => {
  it('is canonical for every admitted class, and the one the taxonomy gives that class', async t => {
    const routes = describeOracles()
    const kernelClassOf = new Map(routes.map(r => [r.canonical, r.kernelVulnClass]))
    const classes = new Set<string>([
      ...routes.flatMap(({ canonical, spec: { sealedAs, singleHopSealedAs } }) => [
        ...[canonical, sealedAs],
        ...(singleHopSealedAs === undefined ? [] : [singleHopSealedAs]),
      ]),
      ...REGISTERED_V8_FAMILIES,
      ...PREFIXED_ORACLE_IDS,
      ...Object.keys(SETTLES_AS),
    ])
    const exported = await exportedCwes(t, [...classes])
    assert.equal(exported.size, classes.size)
    const settlesAs = new Map<string, string>(Object.entries(SETTLES_AS))
    for (const name of classes) {
      const cwe = exported.get(name)
      assert.match(cwe ?? '', CANONICAL_CWE, name)
      const settled = settlesAs.get(name) ?? kernelClassOf.get(name)
      assert.equal(cwe, cweOf(name) ?? (settled && cweOf(settled)), name)
      if (name !== 'sensitive_disclosure') assert.notEqual(cwe, 'CWE-200', name)
    }
  })

  it('is canonical for a class stored under a registered alias or a name no registry knows', async t => {
    const aliases = VULN_TAXONOMY.flatMap(({ aliases: [alias], canonicalCwe }) =>
      alias === undefined ? [] : [[alias, canonicalCwe] as const],
    )
    const named: readonly (readonly [string, string])[] = [
      ...aliases,
      ['idor', 'CWE-639'],
      ['mass-assignment', 'CWE-915'],
      ['unspecified_input_handling', 'CWE-20'],
      ['a_name_no_registry_knows', 'CWE-284'],
    ]
    const expected = new Map(named)
    assert.deepEqual(await exportedCwes(t, [...expected.keys()]), expected)
  })
})
