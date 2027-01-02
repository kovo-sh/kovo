/**
 * `kovo scan` (`scripts/cli.ts`) that gets SIGTERM while a shell command runs ends as a stopped scan: no other command, no
 * other question to the model, and a partial report. The real command in a process of its own; only the model, the
 * container engine and the browser program are stood in for.
 *
 * It did not, in two ways. Without a browser the process died at once: no report, and its run stayed `running`. With one it
 * went on without its containers, and asked the model again.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { AGENT_EXIT_CODES } from '../src/shared/agent-contract/index.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { bashReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { HARDENED_NODE_FLAGS } from './helpers/kovo-server.ts'
import { startProcessContainerEngine } from './helpers/process-container-engine.ts'
import { admitTestRepos, makeTestRepo } from './helpers/repo-admission.ts'
import { browserPreload, standInBrowserEnv } from './helpers/scan-stop-signal-child.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
/** Runs until its container is removed. */
const LONG_COMMAND = 'echo long-command; sleep 60'

async function stoppedDuringCommand(t: TestContext, nodeArgs: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stop-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const out = join(dir, 'out')
  const browsers = join(dir, 'browsers')
  for (const path of [join(out, 'data'), browsers])
    mkdirSync(path, { recursive: true, mode: 0o700 })

  let signalled = false
  const askedAgain = Promise.withResolvers<'asked the model again'>()
  const model = await createSynthLlmServer({
    policy: {
      id: 'scripted',
      plan: view => {
        // The Root alone: a review of what a stopped scan has found may still ask.
        if (signalled && view.toolNames.includes('spawn_worker'))
          askedAgain.resolve('asked the model again')
        return bashReply('work', view.results.length === 0 ? LONG_COMMAND : 'echo next-command')
      },
    },
    seed: 'stop-signal',
  })
  t.after(() => model.close())
  const store = new Store(join(out, 'data'))
  await saveModelProfile(
    {
      ...{ name: 'loopback', endpoint: model.baseUrlFor('default'), model: 'kovo-synth' },
      ...{ key: 'sk-synth-0123456789', protocol: 'responses', thinkingLevel: 'medium' },
      ...{ roleAffinity: 'any', priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096 },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  store.close()

  const app = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const engine = await startProcessContainerEngine(t, dir)
  const env = hermeticHostEnv(join(dir, 'host'), {
    ...engine.env,
    ...standInBrowserEnv(browsers),
    KOVO_DATA_DIR: join(dir, 'operator'),
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
  })
  admitTestRepos(env)
  const { child, output } = startForTest(
    t,
    process.execPath,
    [
      ...[...HARDENED_NODE_FLAGS, ...nodeArgs, 'scripts/cli.ts', 'scan'],
      ...['--origin', `http://127.0.0.1:${app.port}`, '--repo', makeTestRepo(t)],
      ...['--output-dir', out, '--timeout-sec', '60'],
    ],
    { cwd: ROOT, env },
  )
  const closed = once(child, 'close').then(() => 'ended' as const)
  const commands = () => engine.sessionCommands.map(({ command }) => command)
  while (!commands().some(command => command.includes('long-command'))) {
    assert.equal(child.exitCode, null, output())
    await new Promise(done => setTimeout(done, 10))
  }
  const before = commands().length
  signalled = true
  child.kill('SIGTERM')
  const then = await Promise.race([closed, askedAgain.promise])
  if (then === 'ended')
    assert.deepEqual([child.exitCode, child.signalCode], [AGENT_EXIT_CODES.interrupted, null])

  const db = new DatabaseSync(join(out, 'data', 'kovo.sqlite'), { readOnly: true })
  t.after(() => db.close())
  return {
    then,
    commandsAfterStop: commands().slice(before),
    status: db.prepare('SELECT status FROM runs').get()?.['status'],
    // The stop writes a report, and the end of the scan may write it again.
    newestReport: db.prepare('SELECT partial FROM reports ORDER BY version DESC').get()?.[
      'partial'
    ],
    files: readdirSync(out)
      .map(name => /(summary\.json|\.sarif\.json|\.md)$/.exec(name)?.[1])
      .filter(name => name !== undefined)
      .sort(),
  }
}

const STOPPED = {
  then: 'ended',
  commandsAfterStop: [],
  status: 'stopped',
  newestReport: 1,
  files: ['.md', '.sarif.json', 'summary.json'],
}

// Two processes at once: nearly all of a case is the start of a scan.
describe(
  'SIGTERM during a shell command: the scan ends as stopped, with a report',
  { concurrency: true },
  () => {
    test('no browser', async t => {
      assert.deepEqual(await stoppedDuringCommand(t, []), STOPPED)
    })
    test('open browser', async t => {
      assert.deepEqual(await stoppedDuringCommand(t, browserPreload()), STOPPED)
    })
  },
)
