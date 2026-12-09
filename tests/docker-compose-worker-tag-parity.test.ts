/**
 * Docker Compose worker image tag parity: the `kovo` service must bake AND run with the same
 * `KOVO_WORKER_IMAGE`, defaulting to the worker tag matching `KOVO_VERSION`, so a local
 * `docker compose up --build` can spawn `kovo-worker:local` instead of a stale GHCR worker.
 * The npm CLI ships a byte-identical copy (release.yml `cmp`-checks it). Hermetic: never touches Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const COMPOSE_PATHS = [
  join(ROOT, 'docker-compose.yml'),
  join(ROOT, 'packages', 'cli', 'assets', 'docker-compose.yml'),
]
const DOCKER_MD = join(ROOT, 'docs', 'DOCKER.md')
const WORKER_IMAGE_VALUE =
  '${KOVO_WORKER_IMAGE:-ghcr.io/kovo-sh/kovo-worker:${KOVO_VERSION:-latest}}'

type KovoService = {
  build?: { context?: string; args?: Record<string, unknown> }
  environment?: Record<string, unknown>
}

function loadYaml<T>(path: string): T {
  const py = spawnSync(
    'python3',
    ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'],
    {
      input: readFileSync(path, 'utf8'),
      encoding: 'utf8',
    },
  )
  assert.equal(py.status, 0, `${path} is not valid YAML: ${py.stderr}`)
  return JSON.parse(py.stdout) as T
}

test('docker-compose.yml and the CLI-shipped copy are byte-identical', () => {
  const [root, cli] = COMPOSE_PATHS.map(p => readFileSync(p))
  assert.ok(
    root!.equals(cli!),
    'packages/cli/assets/docker-compose.yml drifted from docker-compose.yml',
  )
})

for (const path of COMPOSE_PATHS) {
  test(`${path.slice(ROOT.length + 1)} passes one KOVO_WORKER_IMAGE to the kovo build and runtime`, () => {
    const kovo = loadYaml<{ services: Record<string, KovoService> }>(path).services.kovo
    assert.ok(kovo, 'services.kovo must exist')
    assert.equal(kovo.build?.context, '.', 'build context must stay the repo root')
    assert.equal(kovo.build?.args?.KOVO_WORKER_IMAGE, WORKER_IMAGE_VALUE)
    assert.equal(kovo.environment?.KOVO_WORKER_IMAGE, WORKER_IMAGE_VALUE)
  })
}

test('docs/DOCKER.md build-from-source block runs the local worker tag', () => {
  const doc = readFileSync(DOCKER_MD, 'utf8')
  const block = [...doc.matchAll(/```sh\n([\s\S]*?)```/g)]
    .map(m => m[1]!)
    .find(b => b.includes('docker compose up --build'))
  assert.ok(block, 'docs/DOCKER.md must document a `docker compose up --build` source build')
  const lines = block.trim().split('\n')
  const workerBuild = lines.indexOf('npm run worker:build')
  const up = lines.indexOf('KOVO_WORKER_IMAGE=kovo-worker:local docker compose up --build')
  assert.ok(
    workerBuild >= 0,
    'source build must run `npm run worker:build` (tags kovo-worker:local)',
  )
  assert.ok(
    up > workerBuild,
    'source build must pass KOVO_WORKER_IMAGE=kovo-worker:local after worker:build',
  )
})
