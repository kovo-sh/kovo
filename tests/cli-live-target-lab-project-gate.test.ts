// Proof for P1 candidate: `--project <lab project>` must not let a public `--origin` (or a live asset already on the
// lab project) bypass the live-target permission gate in `gateScanTarget`.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI_SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const { gateScanTarget }: any = await import(pathToFileURL(join(CLI_SRC, 'live-target.mjs')).href)

const LAB_PROJECT = 'proj_lab0001'
const LAB_ORIGIN = 'http://app-a.lab.kovo.internal'
const LIVE_ORIGIN = 'https://shop.example.com'

function labHome(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'labs'), { recursive: true })
  writeFileSync(
    join(dir, 'labs', 'app-a-0123abcd.json'),
    JSON.stringify({ projectId: LAB_PROJECT, origin: LAB_ORIGIN, hostPorts: [3000] }),
  )
  return dir
}

test('clean twin: --project <lab project> with only the lab origin stays a local_lab target', t => {
  const dir = labHome(t)
  const gate = gateScanTarget(dir, {
    origins: [LAB_ORIGIN],
    projectAssets: [LAB_ORIGIN],
    projectId: LAB_PROJECT,
  })
  assert.deepEqual(gate, { kind: 'local_lab', projectId: LAB_PROJECT, origins: [LAB_ORIGIN] })
})

test('--project <lab project> --origin <public origin> still asks for live-target confirmation', t => {
  const dir = labHome(t)
  const gate = gateScanTarget(dir, {
    origins: [LIVE_ORIGIN],
    projectAssets: [LAB_ORIGIN],
    projectId: LAB_PROJECT,
  })
  assert.equal(gate.kind, 'needs_confirmation', `public origin gated as ${JSON.stringify(gate)}`)
})

test('--project <lab project> whose assets already list a public origin still asks for confirmation', t => {
  const dir = labHome(t)
  const gate = gateScanTarget(dir, {
    origins: [],
    projectAssets: [LAB_ORIGIN, LIVE_ORIGIN],
    projectId: LAB_PROJECT,
  })
  assert.equal(
    gate.kind,
    'needs_confirmation',
    `live project asset gated as ${JSON.stringify(gate)}`,
  )
})

test("clean twin: the lab project's other containers and loopback assets stay a local_lab target", t => {
  const dir = labHome(t)
  const api = 'http://app-a-0123abcd-api:3001'
  const others = [
    api,
    'http://app-a-0123abcd-gateway:8000',
    'http://gateway.app-a-0123abcd.localhost:8000',
    'http://127.0.0.1:4000',
  ]
  for (const origins of [[], [LAB_ORIGIN], [api]]) {
    const gate = gateScanTarget(dir, {
      origins,
      projectAssets: [LAB_ORIGIN, ...others],
      projectId: LAB_PROJECT,
    })
    assert.deepEqual(gate, { kind: 'local_lab', projectId: LAB_PROJECT, origins })
  }
})

test('--project <lab project> does not vouch for an --origin that is not registered on it', t => {
  const dir = labHome(t)
  const kindOf = (origin: string) =>
    gateScanTarget(dir, {
      origins: [origin],
      projectAssets: [LAB_ORIGIN],
      projectId: LAB_PROJECT,
    }).kind
  assert.equal(kindOf('https://staging.app-b.internal'), 'needs_confirmation')
  assert.equal(kindOf('http://127.0.0.1:5173'), 'unscannable_live')
})

test('a public http or IP asset on the lab project is never scanned as the lab', t => {
  const dir = labHome(t)
  for (const asset of ['http://shop.example.com', 'http://203.0.113.7']) {
    const gate = gateScanTarget(dir, {
      origins: [LAB_ORIGIN],
      projectAssets: [LAB_ORIGIN, asset],
      projectId: LAB_PROJECT,
    })
    assert.deepEqual(gate, { kind: 'unscannable_live', origin: asset })
  }
})
