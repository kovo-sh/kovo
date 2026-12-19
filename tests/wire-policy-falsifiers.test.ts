import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '../scripts/wire-policy-falsifiers.mts')
const home = mkdtempSync(join(tmpdir(), 'wire-policy-falsifiers-'))
after(() => rmSync(home, { recursive: true, force: true }))

function run(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home },
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

interface Group {
  count: number
  byPremiseKind: Record<string, number>
  byRejectedBy: Record<string, number>
  ids: string[]
}

describe('wire-policy-falsifiers (real process)', () => {
  it('emits deterministic JSON with a non-zero corpus premise census and off-wire checks', () => {
    const a = run(['--json'])
    assert.equal(a.status, 0, a.stderr)
    const b = run(['--json'])
    assert.equal(a.stdout, b.stdout, 'output is byte-deterministic')
    const doc = JSON.parse(a.stdout)
    assert.equal(doc.schema, 'wire_policy_falsifiers_v1')
    const t: Group = doc.f01.byExpectedConfirmed.true
    const f: Group = doc.f01.byExpectedConfirmed.false
    assert.ok(doc.f01.premiseCases > 0 && f.count > 0 && t.count > 0)
    assert.equal(t.count + f.count, doc.f01.premiseCases)
    assert.equal(f.ids.length, f.count)
    assert.deepEqual(doc.f01.unresolvedPinIds, [], 'every pin premise resolves to a kind')
    assert.ok(
      doc.f01.defaultInjection.count > 0,
      'RBAC_PREMISE_KEY_ROTATION default injection is enumerated',
    )
    for (const row of doc.f01.cases) {
      assert.ok(row.premises.length > 0)
      if (!row.expectedConfirmed)
        assert.equal(typeof row.rejectedBy, 'string', `${row.id} has a pinned veto`)
    }
    assert.equal(
      Object.values(f.byRejectedBy).reduce((n, x) => n + x, 0),
      f.count,
      'every FP case is keyed by exactly one rejectedBy',
    )
    assert.equal(doc.f02.status, 'absent', 'no ~/runs/proof-gt-latest.json under the temp HOME')
    assert.equal(typeof doc.f03.policyCliDraftStampsUnreviewed.pass, 'boolean')
    assert.equal(typeof doc.f03.leadAdmissionWhiteboxGuardSynthesis.present, 'boolean')
    assert.equal(typeof doc.f03.fpP0Reproduced, 'boolean')
  })

  it('summarizes a proof-gt report: missing-premise counts and decoy denominator', () => {
    const report = join(home, 'proof-gt.json')
    const row = (
      caseId: string,
      isDecoy: boolean,
      vulnClass: string,
      confirmed: boolean,
      rejectReason: string | null,
    ) => ({
      caseId,
      app: 'app',
      findingId: caseId,
      isDecoy,
      vulnClass,
      oracleId: 'intra_tenant_rbac_bfla',
      verdictKind: confirmed
        ? 'confirmed'
        : rejectReason?.startsWith('unreplayable:')
          ? 'unreplayable'
          : 'rejected',
      confirmed,
      rejectReason,
    })
    writeFileSync(
      report,
      JSON.stringify({
        schema: 'proof_gt_replay_report_v2',
        cases: [
          row('f1', false, 'bfla', false, 'missing_role_restriction_premise'),
          row('f2', false, 'bfla', true, null),
          row('d1', true, 'bfla', false, 'missing_role_restriction_premise'),
          row('d2', true, 'missing_authentication', false, 'unreplayable:x'),
          row('d3', true, 'missing_authentication', true, null),
        ],
      }),
    )
    const r = run(['--json', '--proof-gt', report])
    assert.equal(r.status, 0, r.stderr)
    const f02 = JSON.parse(r.stdout).f02
    assert.equal(f02.status, 'ok')
    assert.deepEqual(f02.missingRolePremise, {
      code: 'missing_role_restriction_premise',
      findings: 1,
      decoys: 1,
      byVulnClass: { bfla: 2 },
    })
    assert.deepEqual(f02.decoys, {
      evaluated: 3,
      explicitlyRejected: 1,
      confirmed: 1,
      unreplayable: 1,
      confirmedIds: ['d3'],
    })
    assert.deepEqual(f02.gate, {
      decoysChecked: 3,
      fpP0: 1,
      explicitlyRejectedTwins: 1,
      passed: false,
    })
    assert.equal(f02.byVulnClass.bfla.findings, 2)
  })

  it('fails closed (exit 2) on a malformed or missing explicit report', () => {
    const bad = join(home, 'bad.json')
    writeFileSync(bad, JSON.stringify({ schema: 'other', cases: [] }))
    assert.equal(run(['--proof-gt', bad]).status, 2)
    writeFileSync(bad, JSON.stringify({ schema: 'proof_gt_replay_report_v1', cases: [] }))
    assert.equal(run(['--proof-gt', bad]).status, 2, 'a v1 report is refused')
    assert.equal(run(['--proof-gt', join(home, 'nope.json')]).status, 2)
    assert.equal(run(['--bogus']).status, 2)
  })
})
