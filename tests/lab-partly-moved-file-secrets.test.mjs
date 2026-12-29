/**
 * A service gets every file it is handed as a secret or a config. One whose path another service can replace is mounted below the
 * volume of the app's folder; the others stay the secrets and configs they are. `lab-sees-only-the-app-docker.test.ts` starts such a
 * service for real.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { mountAppPaths } from '../packages/cli/src/lab-app-mounts.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const VOLUME = 'kovo-app-folder'
const ok = { code: 0, stdout: '', stderr: '' }

/** What Compose starts `db` with, when `web` may write to the folder `data` of the app. */
async function started(t, used) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-secrets-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app-a')
  for (const folder of ['data', 'keys', '.kovo']) mkdirSync(join(repo, folder), { recursive: true })
  for (const file of ['data/in.txt', 'data/$in.txt', 'keys/out.txt'])
    writeFileSync(join(repo, file), file)
  const files = {
    inside: { file: join(repo, 'data/in.txt') },
    dollar: { file: join(repo, 'data/$$in.txt') },
    outside: { file: join(repo, 'keys/out.txt') },
    made: { environment: 'MADE' },
  }
  const data = { type: 'bind', source: join(repo, 'data'), target: '/data', bind: {} }
  const model = {
    services: { web: { image: 'a', volumes: [data] }, db: { image: 'b', ...used } },
    ...{ secrets: files, configs: files },
  }
  let held = null
  const mounted = await mountAppPaths(
    withEgressFakes({ kovoProject: 'kovo', docker: async () => ok, compose: async () => ok }),
    { lab: async () => ok, hold: next => (held = next) },
    {
      ...{ home: join(top, 'home'), project: 'kovo-lab-app-a', model, override: '{"services":{}}' },
      ...{ composeFile: '.kovo/lab.compose.yml', onDownload: () => {} },
      place: { root: repo, hostRoot: repo, platform: 'linux' },
    },
  )
  assert.equal(mounted.kind, 'mounted', mounted.reason)
  assert.deepEqual(mounted.services, ['db'])
  assert.deepEqual([held.secrets, held.configs], [files, files])
  const { db } = held.services
  const moved = db.volumes.map(({ source, target, volume, read_only: readOnly }) => {
    assert.deepEqual([source, readOnly], [VOLUME, true])
    return [volume.subpath, target]
  })
  return { ...db, moved }
}

for (const [origin, folder] of [
  ['secrets', '/run/secrets/'],
  ['configs', '/'],
])
  test(`only those ${origin} that another service can replace go through the volume`, async t => {
    const outside = { source: 'outside', target: 'renamed', mode: '0440' }
    const db = await started(t, {
      [origin]: ['inside', { source: 'dollar', target: 'a$$b' }, outside, { source: 'made' }],
    })
    assert.deepEqual(db.moved, [
      ['data/in.txt', `${folder}inside`],
      ['data/$$in.txt', `${folder}a$$b`],
    ])
    assert.deepEqual(db[origin], [outside, { source: 'made' }])
  })

test('secrets that move leave the configs as they are, and the other way round', async t => {
  const [inside, outside] = [{ source: 'inside' }, { source: 'outside' }]
  const first = await started(t, { secrets: [inside], configs: [outside] })
  assert.deepEqual([first.secrets, first.configs], [[], [outside]])
  assert.deepEqual(first.moved, [['data/in.txt', '/run/secrets/inside']])
  const second = await started(t, { secrets: [outside], configs: [inside] })
  assert.deepEqual([second.secrets, second.configs], [[outside], []])
  assert.deepEqual(second.moved, [['data/in.txt', '/inside']])
})
