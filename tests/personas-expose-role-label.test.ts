/**
 * Operator persona `roleLabel` reaches the agent as `label` on every run (Rung 1, hermetic, `$0`, well under 5s):
 *
 *   - round trip: a grant persona's `roleLabel` flows through the real `resolvePersonas` onto BOTH the run-shared
 *     plane's `personas.json` (`publishPlanePersonas`) and a real proof round's `kovo.personas`, identically;
 *   - redaction: a label holding a host canary marker, the persona's own (current / historical) credential value, or
 *     a bearer / key-value credential shape is scrubbed before either surface sees it (zero canary leakage), and a
 *     persona view whose serialized body still holds a marker refuses the plane publish before any write;
 *   - the worker system prompt stays byte-identical whatever the labels are (labels never enter a prompt).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import {
  personaLabelOf,
  PLANE_PERSONAS_FILE,
  publishPlanePersonas,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { countHostMarkers } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const MARKER = `kovo_tc_${'Q7'.repeat(12)}`
const SECRET = 'tok-member-live-6b1d'
const OLD_SECRET = 'tok-member-prior-0c4e'
const DISPOSABLE_LABEL = 'member — DISPOSABLE test account'

function grantPersona(handle: string, roleLabel: string, secret: string, secretHistory: string[]) {
  return { id: handle, handle, roleLabel, secret, secretHistory, canaryMarkers: [] }
}

function seamWith(personas: ReturnType<typeof grantPersona>[]): V9Option7ExecutionSeam {
  return {
    principals: [
      { id: 'admin_p', tenantId: 'tenant-a', role: 'admin', privilegeTier: 'high' },
      { id: 'member_p', tenantId: 'tenant-a', role: 'member', privilegeTier: 'low' },
    ],
    swarmRuntime: { personas: new Map(personas.map(p => [p.handle, p])) },
  } as unknown as V9Option7ExecutionSeam
}

function planeDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-plane-personas-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function sandboxPersonas(personas: readonly CodingProvePersonaInfo[]): Promise<unknown> {
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `personas-label-${randomUUID()}`,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(personas),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `console.log('views', JSON.stringify(kovo.personas))
      await kovo.user(kovo.personas[0].id).fetch('/')`,
  })
  const json = consoleNotesOf(out)['views']
  assert.ok(json, JSON.stringify(out))
  return JSON.parse(json)
}

describe('persona labels: operator roleLabel on kovo.personas + /kovo-shared/personas.json', () => {
  it('round-trips a persona-file roleLabel onto both surfaces, identically', async t => {
    const { prove } = resolvePersonas(
      seamWith([
        grantPersona('member_p', DISPOSABLE_LABEL, SECRET, []),
        grantPersona('admin_p', '  ', 'tok-admin-live-91aa', []),
      ]),
    )
    const dir = planeDir(t)
    const published = publishPlanePersonas(dir, prove, 'shared_recon_readonly')
    assert.equal(published.hostPath, join(dir, PLANE_PERSONAS_FILE))
    const plane = JSON.parse(readFileSync(published.hostPath, 'utf8')) as {
      personas: { id: string; label: string | null }[]
    }
    const labels = Object.fromEntries(plane.personas.map(p => [p.id, p.label]))
    assert.deepEqual(labels, { admin_p: null, member_p: DISPOSABLE_LABEL, anonymous: null })
    // `kovo.personas` (credential fingerprints are host-only and never part of the view).
    assert.deepEqual(await sandboxPersonas(prove), plane.personas)
  })

  it('redacts canary markers and credential material before either surface sees the label', async t => {
    const raw =
      `member ${MARKER} rotate ${SECRET} / ${OLD_SECRET} Bearer abcdefgh12345678 ` +
      `token=s3cr3t-value-x9 x${MARKER}`
    const { prove } = resolvePersonas(
      seamWith([grantPersona('member_p', raw, SECRET, [OLD_SECRET])]),
    )
    const label = prove.find(p => p.id === 'member_p')?.label ?? ''
    assert.match(label, /^member /)
    const dir = planeDir(t)
    publishPlanePersonas(dir, prove, 'shared_recon_readonly')
    const body = readFileSync(join(dir, PLANE_PERSONAS_FILE), 'utf8')
    const sandbox = JSON.stringify(await sandboxPersonas(prove))
    for (const surface of [label, body, sandbox]) {
      assert.equal(countHostMarkers(surface), 0, surface)
      for (const leaked of ['kovo_tc_', SECRET, OLD_SECRET, 'abcdefgh12345678', 's3cr3t-value-x9'])
        assert.ok(!surface.includes(leaked), `${leaked} leaked: ${surface}`)
    }
    // A marker-only label keeps only the placeholder; an empty / absent label is `null`.
    assert.equal(personaLabelOf(` ${MARKER} `, []), '[redacted]')
    assert.equal(personaLabelOf('   ', []), null)
    assert.equal(personaLabelOf(undefined, []), null)
  })

  it('refuses the plane publish before any write when a persona view still carries a marker', t => {
    const dir = planeDir(t)
    const tainted = [
      { id: 'member_p', tenant: MARKER, role: 'member', authenticated: true, routingHeaders: {} },
    ]
    assert.throws(
      () => publishPlanePersonas(dir, tainted, 'shared_recon_readonly'),
      /host canary marker/,
    )
    assert.equal(existsSync(join(dir, PLANE_PERSONAS_FILE)), false)
  })

  it('labels never enter the worker system prompt (static prefix byte-stable)', () => {
    const promptOf = (roleLabel: string) => {
      const { summaries } = resolvePersonas(
        seamWith([grantPersona('member_p', roleLabel, SECRET, [])]),
      )
      const rt: WorkerPromptRuntime = {
        repo: null,
        allowedOrigins: ['https://app.test'],
        personas: summaries,
        kernel: { listOracles: () => ['cross_tenant_read'] },
        telemetry: { recordCounter: () => undefined },
      }
      return buildWorkerSystemPrompt(rt, 'https://app.test', 'child_verify')
    }
    const plain = promptOf('member')
    assert.equal(promptOf(DISPOSABLE_LABEL), plain)
    assert.ok(!plain.includes('DISPOSABLE'))
  })
})
