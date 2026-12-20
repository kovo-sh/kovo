import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { generateAndReviewPatch } from '../src/server/remediation/patch-workflow.ts'

// ============================================================================
// M4-T6: Patch Gates 4/6 — skip semantics; caller compatibility only from a lab baseline replay
// ============================================================================

test('M4-T6: Gates 4 and 6 never pass offline; a route-disabling patch is never certified caller-compatible', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-m4-patch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = 'app'
  mkdirSync(join(root, repo), { recursive: true })
  const relFile = 'server.ts'
  writeFileSync(join(root, repo, relFile), [
    'const app = express()',
    'app.get("/orders", (req, res) => {',
    '  const id = req.query.id',
    '  res.json(db.query("SELECT * FROM orders WHERE id=" + id))',
    '})',
    '',
  ].join('\n'))
  const fixBefore = '  const id = req.query.id\n  res.json(db.query("SELECT * FROM orders WHERE id=" + id))'
  const fixAfter = '  const id = Number.parseInt(String(req.query.id ?? "1"), 10)\n  res.json(db.query("SELECT * FROM orders WHERE id = $1", [id]))'

  const result = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-m4',
    finding: {
      id: 'finding-m4', origin: 'http://127.0.0.1:3000', title: 'SQL injection', cwe: 'CWE-89',
      category: 'injection-input', severity: 'high', status: 'confirmed',
      reason: 'Request input reaches a raw SQL query.', remediation: 'Parameterize the query.',
      evidenceIds: [], scopeRevision: 1,
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
    },
    repo,
    reposDir: root,
    candidatePatch: {
      fixBefore, fixAfter, rationale: 'Parameterize the query.',
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
      coverageInventory: [],
    },
  })
  const gate6 = result.gates.find(g => g.gate === 6)
  assert.ok(gate6)
  assert.equal(gate6.passed, false, 'Gate 6 must never be passed when no dynamic retest ran')
  assert.match(gate6.detail, /unverified|skipped/i)
  assert.equal(result.dynamicRetestVerdict, 'skipped')
  assert.equal(result.status, 'approved', 'host static gates 1-3 should still approve the safe patch')
  assert.equal(result.gates[3]?.passed, false, 'Gate 4 stays unverified without a lab baseline replay')
  assert.equal(result.callerCompatibility, 'needs_operator_step')

  // A route-disabling patch: without a lab, Gate 4 is undecided (only the Gate-6 before/after baseline replay
  // can show breaks_callers), so it must never be certified attacker_only or pass Gates 4/6.
  const breaking = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-m4-b',
    finding: {
      id: 'finding-m4-b', origin: 'http://127.0.0.1:3000', title: 'Broken patch', cwe: 'CWE-89',
      category: 'injection-input', severity: 'high', status: 'confirmed',
      reason: 'Request input reaches a raw SQL query.', remediation: 'Parameterize the query.',
      evidenceIds: [], scopeRevision: 1,
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
    },
    repo,
    reposDir: root,
    candidatePatch: {
      fixBefore, fixAfter: '  return res.status(403).end()', rationale: 'disable route',
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
      coverageInventory: [],
    },
  })
  assert.notEqual(breaking.callerCompatibility, 'attacker_only')
  assert.equal(breaking.gates[3]?.passed, false)
  assert.equal(breaking.gates[5]?.passed, false)
  assert.equal(breaking.dynamicRetestVerdict, 'skipped')
})
