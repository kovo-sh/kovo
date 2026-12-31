/**
 * The built app in a process of its own (`scripts/serve.ts`): every page of a project with a persona opens for the local
 * session, none shows the persona's secret, and a signed-out reader gets no run.
 *
 * Needs `build/server/server.js` (`npm run build`); without it the case skips with a note, as the other build contracts do.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { Store } from '../src/server/store.ts'
import { fromTest } from './helpers/disposable.ts'
import { spawnKovoServer } from './helpers/kovo-server.ts'
import { makeTempDir, repoRoot, setupApprovedRun } from './v4-tier-helpers.ts'

const skip = existsSync(join(repoRoot, 'build/server/server.js'))
  ? false
  : 'build/server/server.js not built (run `npm run build`)'

test('no page and no event stream of the built app holds a persona secret', { skip }, async t => {
  const dataDir = makeTempDir(t, 'kovo-built-app-')
  const secret = 'PAGE_SECRET_TOKEN_DO_NOT_LEAK_999'
  const seed = new Store(dataDir)
  const { runId, projectId } = await setupApprovedRun(seed, {
    personas: [{ handle: 'page_user', roleLabel: 'User', authKind: 'bearer', secret }],
  })
  const seen = seed.event(runId, 'phase.update', 'Phase 0 started', { endpoints: 1 })
  seed.event(runId, 'phase.update', 'Phase 0 completed', { endpoints: 12 })
  seed.close()

  const { origin } = await spawnKovoServer({
    dataDir,
    env: { KOVO_OFFLINE: '1', KOVO_PUBLIC_ORIGIN: '', KOVO_ALLOW_LOCAL_LAB: '1' },
    teardown: fromTest(t),
  })
  const Cookie = `kovo_local=${readFileSync(join(dataDir, 'local-session'), 'utf8').trim()}`
  for (const path of ['/health', '/', '/settings', `/projects/${projectId}`, `/runs/${runId}`]) {
    const page = await fetch(`${origin}${path}`, { headers: { Cookie } })
    assert.equal(page.status, 200, path)
    assert.ok(!(await page.text()).includes(secret), path)
  }

  const events = `${origin}/api/runs/${runId}/events`
  const signedOut = await fetch(events, { redirect: 'manual' })
  assert.notEqual(signedOut.status, 200)
  await signedOut.body?.cancel()
  const stream = await fetch(events, { headers: { Cookie, 'Last-Event-ID': String(seen.id) } })
  assert.equal(stream.status, 200)
  let text = ''
  for await (const chunk of stream.body!.pipeThrough(new TextDecoderStream())) {
    text += chunk
    if (text.includes('Phase 0 completed')) break
  }
  assert.ok(!text.includes('Phase 0 started') && !text.includes(secret))
})
