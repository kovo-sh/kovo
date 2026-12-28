/**
 * `kovo lab boot` of a one-service lab, up to its image build: the test plays the build (`during`) and reads the
 * progress lines the boot published. The engine is a stand-in, the clock and the heartbeat timer are the test's.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setImmediate as nextTurn } from 'node:timers/promises'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { BUILD_HEARTBEAT_MS } from '../../packages/cli/src/lab-build-progress.mjs'
import { withEgressFakes } from './lab-egress-engine.ts'

/**
 * @param {import('node:test').TestContext} t
 * @param {{ web?: object, dotenv?: string,
 *   during: (build: { print: (line: string) => void, gate: { buildLog: string },
 *     beatAt: (ms: number) => Promise<string> }) => Promise<void> }} lab `web`: more of the built service's lab file entry;
 *   `dotenv`: `.kovo/.env`; `beatAt`: the progress line of the heartbeat `ms` into the boot
 * @returns {Promise<string[]>} every progress label of the boot
 */
export async function bootWithBuild(t, { web = {}, dotenv = '', during }) {
  t.mock.timers.enable({ apis: ['setInterval'] })
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-build-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  if (dotenv !== '') writeFileSync(join(repo, '.kovo', '.env'), dotenv)
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: { build: { context: repo }, expose: ['3000'], networks: { default: null }, ...web },
    },
    networks: { default: { name: `${project}_default` } },
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const labels = []
  let now = 0
  const gate = { buildLog: '' }
  const beatAt = async ms => {
    now = ms
    t.mock.timers.tick(BUILD_HEARTBEAT_MS)
    for (let turn = 0; turn < 5; turn++) await nextTurn()
    return labels.at(-1)
  }
  const engine = {
    kovoProject: 'kovo',
    docker: async () => ok(),
    compose: async (args, options) => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      assert.ok(args.includes('build'), args.join(' '))
      await during({ print: options.onLine, gate, beatAt })
      return { code: 1, stdout: '', stderr: 'the test ends here' }
    },
  }
  const result = await labBoot(
    {
      cwd: repo,
      now: () => now,
      sleep: async () => {},
      platform: 'linux',
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
      composeFile: LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      home: join(root, 'home'),
      knownProjectId: null,
      learnBuildHosts: false,
      engine: withEgressFakes(engine, gate),
      rpc: async name => assert.fail(name),
      enableLocalLab: async () => assert.fail('not reached'),
      fetch: async () => assert.fail('no network'),
      onProgress: p => labels.push(p.label),
    },
  )
  assert.equal(result.kind === 'failed' && result.stage, 'build', JSON.stringify(result))
  return labels
}
