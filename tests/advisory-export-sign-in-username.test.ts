/**
 * Rung-1 (<5s, $0): a finding that names the account it was seen with by its sign-in name is still exported, with the
 * account's role in place of the name. The vault also stores that name as a canary marker, so the real vault, store and
 * exporter run here. A patch is never rewritten, so one that holds the name stays blocked.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { autoCertifyAdvisoriesForRun } from '../src/server/app/cli/advisory-cli.ts'
import { openAdvisoryRun } from '../src/server/app/export/advisory-cluster.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { Store } from '../src/server/store.ts'
import {
  advisoryRun,
  ORIGIN,
  READ_NOTE,
  REPO,
  type AdvisoryFixture,
  type FindingSeed,
} from './helpers/advisory-run.ts'

const ROLE = 'Billing clerk'

async function runWithLogin(t: TestContext, loginName: string, seed: Partial<FindingSeed>) {
  const f = await advisoryRun(t, [{ ...READ_NOTE, ...seed }])
  createProjectPersona(f.store, {
    ...{ requestId: randomUUID(), projectId: f.store.run(f.runId).projectId },
    ...{ handle: 'clerk_slot_3', roleLabel: ROLE, originAllowlist: [ORIGIN] },
    ...{ authKind: 'login', loginConfig: { adapter: 'json', email: loginName } },
    ...{ secret: 'pw-clerk-5512-cc', canaryMarkers: [] },
  })
  // The premise: the name reaches the gate both as a sign-in name and as a canary marker.
  const run = openAdvisoryRun(f.store, f.runId)
  assert.ok(run.loginNames.includes(loginName) && run.canaryMarkers.includes(loginName))
  return f
}

const engine = { autoCertifyHighSeverityPatch: () => assert.fail('no patch was asked for') }
const scan = async (f: AdvisoryFixture) => {
  const { storage, runId, outDir } = { storage: f.store, runId: f.runId, outDir: f.outDir }
  const { outcomes } = await autoCertifyAdvisoriesForRun({
    ...{ storage, runId, outDir, engine, fix: false },
  })
  assert.equal(outcomes.length, 1)
  return outcomes[0]!.result
}

for (const loginName of [
  'zk_login_7',
  'zkwiener',
  'zk.login@mail.example',
  'zk7@lab-7.app-a.example',
])
  test(`a finding that mentions the sign-in name ${loginName} is exported without it`, async t => {
    const f = await runWithLogin(t, loginName, {
      title: `Note read by ${loginName}`,
      reason: `Signed in as ${loginName}, the note of another account was returned.`,
      path: `/api/notes/7?as=${encodeURIComponent(loginName)}`,
      jsonBody: { [loginName]: [`for ${loginName}`] },
    })
    const result = await scan(f)
    assert.equal(result.status, 'exported', JSON.stringify(result))
    assert.ok(result.status === 'exported')
    for (const file of readdirSync(result.bundleDir)) {
      const text: string = readFileSync(join(result.bundleDir, file), 'utf8')
      // The start of the name too: a blinded host must not leave the local part of an email behind.
      assert.ok(!text.toLowerCase().includes(loginName.split('@')[0]!), file)
    }
    const advisory = readFileSync(join(result.bundleDir, 'advisory.md'), 'utf8')
    assert.match(advisory, /Note read by Billing clerk/)
    assert.match(advisory, /Signed in as Billing clerk, the note of another account/)
  })

test('a patch that holds the sign-in name still blocks the bundle', async t => {
  const f = await runWithLogin(t, 'zk_login_7', {})
  f.store.savePatchProposal({
    ...{ runId: f.runId, findingId: f.ids[0]!, repo: REPO, status: 'draft' },
    ...{ callerCompatibility: 'attacker_only', codeLocations: [], reviewNotes: '' },
    diff: "--- a/src/notes.js\n+++ b/src/notes.js\n@@ -3 +3 @@\n-  return 1\n+  return 'zk_login_7'\n",
    dynamicRetestVerdict: 'fixed',
  } as unknown as Parameters<Store['savePatchProposal']>[0])
  const result = await scan(f)
  assert.ok(result.status === 'blocked_leak_gate', JSON.stringify(result))
  assert.ok(
    result.violations.every(
      v => v.file === 'remediation.patch' && v.ruleKind === 'identity_marker',
    ),
  )
  assert.equal(existsSync(f.outDir), false)
})
