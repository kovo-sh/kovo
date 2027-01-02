/**
 * The built app in a process of its own (`scripts/serve.ts`): every page of a project with a persona opens for the local
 * session, none shows the persona's secret, and a signed-out reader gets no run.
 *
 * It also starts a scan: the store belongs to the native copy of the code, and the built one makes the events that move its work.
 *
 * Needs `build/server/server.js` (`npm run build`); without it the case skips with a note, as the other build contracts do.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
// @ts-expect-error untyped zero-dependency CLI module
import { encodePayload, serverFnId } from '../packages/cli/src/wire.mjs'
import { Store } from '../src/server/store.ts'
import { fromTest } from './helpers/disposable.ts'
import { spawnKovoServer } from './helpers/kovo-server.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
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

test('a scan approved over the RPC of the built app starts its first work', { skip }, async t => {
  const dataDir = makeTempDir(t, 'kovo-built-scan-')
  const seed = new Store(dataDir)
  await seedEnabledModelProfile(seed)
  const { projectId, runId: earlier } = await setupApprovedRun(seed)
  // It only made the project and its source; the scan of this test takes the way of a user from the first click.
  seed.command({ requestId: randomUUID(), runId: earlier, action: 'stop' })
  seed.close()

  const server = await spawnKovoServer({
    dataDir,
    env: {
      KOVO_OFFLINE: '1',
      KOVO_PUBLIC_ORIGIN: '',
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_ALLOW_LOCAL_MODEL: '1',
    },
    teardown: fromTest(t),
  })
  const Cookie = `kovo_local=${readFileSync(join(dataDir, 'local-session'), 'utf8').trim()}`
  const call = async (name: string, data: object): Promise<void> => {
    const answer = await fetch(`${server.origin}/_serverFn/${serverFnId(name)}`, {
      method: 'POST',
      headers: {
        Cookie,
        Origin: server.origin,
        'Sec-Fetch-Site': 'same-origin',
        'Content-Type': 'application/json',
        'x-tsr-serverFn': 'true',
      },
      body: JSON.stringify(encodePayload({ data })),
    })
    const text = await answer.text()
    assert.equal(answer.status, 200, `${name}: ${text}\n${server.output()}`)
  }
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  t.after(() => db.close())

  await call('createRun', { requestId: randomUUID(), projectId, goal: 'Check the built app' })
  const run = db.prepare('SELECT id, candidates FROM runs WHERE id <> ?').get(earlier)
  const runId = String(run?.['id'])
  const candidates = JSON.parse(String(run?.['candidates'])) as { id: string }[]
  const assetIds = candidates.map(({ id }) => id)
  const approval = { action: 'scope', consent: true, expectedScopeRevision: 0, assetIds }
  await call('commandRun', { requestId: randomUUID(), runId, ...approval })

  const events = () =>
    db
      .prepare('SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id')
      .all(runId)
      .map(row => Object.values(row).join(' | '))
  const mapping = () =>
    db
      .prepare("SELECT status FROM assignments WHERE run_id = ? AND phase = 'threat_model'")
      .all(runId)
  const isOver = () => events().some(text => text.startsWith('threat_model.failed'))
  // Kovo completes only work that it has started.
  const isStarted = () =>
    mapping().some(({ status }) => status === 'running' || status === 'complete')
  const end = AbortSignal.timeout(30_000)
  while (!isStarted() && !isOver() && !end.aborted) await delay(50)
  const said = [...events(), server.output()].join('\n')
  assert.doesNotMatch(said, /Not an event of this machine|returned no state of this machine/)
  assert.ok(isStarted(), said)
  await call('commandRun', { requestId: randomUUID(), runId, action: 'stop' })
})
