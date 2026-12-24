/**
 * Lab boot intake: the byte-bounded `.kovo/lab-boot.json` spec, the legacy start-command contract for persisted
 * `LabConfig` rows, and the compose sanitizer's explicit rejection of directives the lab never honours. Also the
 * addresses `kovo lab boot --plan` gives before the first boot.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { LAB_BOOT_SPEC_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { parseAndSanitizeComposeYaml } from '../src/server/lab-proxy.ts'
import {
  readLabBootSpec,
  resolveLabConfigBootSource,
} from '../src/server/runtime/lab/lab-boot-plan.ts'
import { LabBootError } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabBootErrorCode } from '../src/server/runtime/lab/lab-proxy-spec.ts'

function rejectsCode(fn: () => unknown, code: LabBootErrorCode): void {
  assert.throws(fn, (err: unknown) => err instanceof LabBootError && err.code === code, code)
}

describe('compose sanitizer', () => {
  test('the compose sanitizer rejects host publishes and env_file instead of dropping them', () => {
    assert.throws(
      () =>
        parseAndSanitizeComposeYaml(
          'services:\n  app:\n    image: node:24\n    ports: ["8080:80"]\n',
        ),
      /ports/,
    )
    assert.throws(
      () =>
        parseAndSanitizeComposeYaml(
          'services:\n  app:\n    image: node:24\n    working_dir: /a\n    env_file: .env\n',
        ),
      /env_file.*pass environment values explicitly/,
    )
  })
})

describe('spec intake, legacy rows', () => {
  test('oversize spec is rejected unparsed; valid spec parses to the closed spec only', () => {
    rejectsCode(
      () => readLabBootSpec('{'.repeat(LAB_BOOT_SPEC_MAX_BYTES + 1)),
      'LAB_BOOT_SPEC_TOO_LARGE',
    )
    rejectsCode(() => readLabBootSpec('{nope'), 'LAB_BOOT_SPEC_INVALID')
    const raw = JSON.stringify({
      schemaVersion: 'kovo.lab-boot/v1',
      mode: 'managed',
      build: { context: '.' },
      appPort: 3000,
      ready: { path: '/health' },
    })
    const spec = readLabBootSpec(raw)
    assert.equal(spec.mode, 'managed')
    // pmr-26b4937bdd98: no unconsumed side fields (a dropped `specSha256` digest) ride along with the spec.
    assert.deepEqual(Object.keys(spec).toSorted(), [
      'appPort',
      'build',
      'buildEgress',
      'mode',
      'ready',
      'schemaVersion',
    ])
  })

  test('legacy persisted rows without a boot source need an explicit start command', () => {
    rejectsCode(() => resolveLabConfigBootSource({ enabled: true }), 'LAB_START_COMMAND_REQUIRED')
    assert.deepEqual(resolveLabConfigBootSource({ startCommand: ' node server.js ' }), {
      kind: 'start_command',
      command: 'node server.js',
    })
    assert.deepEqual(resolveLabConfigBootSource({ dockerComposeFile: 'compose.yaml' }), {
      kind: 'compose',
      composeFile: 'compose.yaml',
    })
  })
})

test('kovo lab boot --plan gives the app and Supabase addresses from the repo folder alone', async () => {
  const src = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
  const cli = (file: string): Promise<any> => import(pathToFileURL(join(src, file)).href)
  const { planLab } = await cli('lab-plan.mjs')
  const { labAlias, labProjectName } = await cli('lab-boot.mjs')
  const repo = resolve('no-such-folder', 'app-a')
  const plan = planLab(repo, 'web', 3000)
  const at = (service: string) => labAlias(labProjectName(repo), service)
  assert.deepEqual(plan, {
    kind: 'plan',
    service: 'web',
    port: 3000,
    origin: `http://${at('web')}:3000`,
    supabase: { url: `http://${at('supabase')}:8000` },
  })
  assert.deepEqual(planLab(repo, 'web', 3000), plan)
  assert.notEqual(planLab(`${repo}-2`, 'web', 3000).supabase.url, plan.supabase.url)
})
