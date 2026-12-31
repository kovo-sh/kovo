/**
 * Rung-1 (<5s, $0): an advisory bundle for a confirmed finding whose recorded request carries a percent-encoded lab URL.
 *
 * `URLSearchParams` encodes a URL that is put into a query, as in an OAuth `redirect_uri`. The blinding has to find the lab
 * there as the leak gate does; otherwise the gate blocks a bundle that the exporter itself failed to blind.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { exportAdvisoriesFromStore } from '../src/server/app/cli/advisory-cli.ts'
import { advisoryRun, type FindingSeed, ORIGIN } from './helpers/advisory-run.ts'

const HOST = new URL(ORIGIN).host
const LAB_TEXTS = [HOST, encodeURIComponent(ORIGIN)]

const redirectFinding = (query: string): FindingSeed => ({
  title: 'Authorization code sent to an unregistered redirect address',
  ...{ path: `/oauth/authorize?client_id=web&${query}`, file: 'src/notes.js', line: 5 },
  ...{ score: 8.1, cwe: 'CWE-601' },
})
const ENCODED = redirectFinding(String(new URLSearchParams({ redirect_uri: `${ORIGIN}/u/7` })))
const PLAIN = redirectFinding(`redirect_uri=${ORIGIN}/u/7`)

/** The offline export of a run with one confirmed finding, with a saved patch that adds `patchLine` when one is given. */
async function exportOne(t: TestContext, seed: FindingSeed, patchLine?: string) {
  const { store, runId, outDir, ids } = await advisoryRun(t, [seed])
  if (patchLine !== undefined)
    store.savePatchProposal({
      ...{ runId, findingId: ids[0]!, repo: 'acme/app-a', status: 'draft' as const },
      ...{ callerCompatibility: 'attacker_only' as const, codeLocations: [], reviewNotes: '' },
      diff: `--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-1\n+${patchLine}\n`,
      dynamicRetestVerdict: 'inconclusive',
    } as Parameters<typeof store.savePatchProposal>[0])
  const { eligible, outcomes } = await exportAdvisoriesFromStore({ storage: store, runId, outDir })
  assert.equal(eligible, 1)
  return { result: outcomes[0]!.result, outDir }
}

async function assertBlindedBundle(t: TestContext, seed: FindingSeed): Promise<void> {
  const { result } = await exportOne(t, seed)
  assert.ok(result.status === 'exported', JSON.stringify(result))
  for (const file of ['advisory.md', 'ghsa-advisory.json', 'reproducer.mjs']) {
    const text: string = readFileSync(join(result.bundleDir, file), 'utf8')
    for (const lab of LAB_TEXTS) assert.ok(!text.includes(lab), `${file} names the lab`)
  }
}

test('control: the finding is exported and blinded when its request holds the lab URL unencoded', t =>
  assertBlindedBundle(t, PLAIN))

test('TP twin: the same finding is exported and blinded when the URL in its query is percent-encoded', t =>
  assertBlindedBundle(t, ENCODED))

test('clean twin: a lab origin that stays in the bundle still blocks it, plain or encoded', async t => {
  for (const seed of [PLAIN, ENCODED])
    for (const lab of [ORIGIN, encodeURIComponent(ORIGIN)]) {
      // Patch code is shipped as it is, never blinded, so this origin really is left in the bundle.
      const { result, outDir } = await exportOne(t, seed, `const app = '${lab}'`)
      assert.ok(result.status === 'blocked_leak_gate', JSON.stringify(result))
      assert.ok(
        result.violations.some(
          v => v.file === 'remediation.patch' && v.ruleKind === 'recorded_origin',
        ),
      )
      assert.ok(!existsSync(outDir))
    }
})
