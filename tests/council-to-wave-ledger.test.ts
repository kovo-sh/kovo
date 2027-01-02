/**
 * Real-process tests for the post-land barrier of `scripts/council-to-wave-ledger.mts`: the real CLI over a temp state
 * dir, its triggers file decoded by the orchestrator's own parser and, end to end, fired by the real orchestrator.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseTriggersFile } from '../scripts/post-land-orchestrator.mts'
import { loadLedger } from '../scripts/wave-ledger.mts'

const script = (name: string) => fileURLToPath(new URL(`../scripts/${name}`, import.meta.url))
const COUNCIL = script('council-to-wave-ledger.mts')
const ORCHESTRATOR = script('post-land-orchestrator.mts')
const CMD = ['--post-land-trigger-cmd', 'node --test tests/alpha.test.ts']
const RELAY = ['--post-land-relay-room', 'recall', '--post-land-relay-message', 'landed $SHA']
const OTHER = {
  id: 'other',
  registeredAt: '2026-01-01T00:00:00.000Z',
  kind: 'single_stream',
  stream: 'elsewhere',
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-council-barrier-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const inherited = Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(inherited),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_VERIFY_QUEUE_PATH: join(dir, 'verify-queue.json'),
  }
  const dag = join(dir, 'dag.json')
  /** `beta` depends on `alpha`, so the two streams compile into two waves. */
  const writeDag = (streams: readonly string[]) => {
    const jobs = streams.map((stream, i) => {
      writeFileSync(join(dir, `${stream}.md`), '# Stream\n\nAdd a pure helper and a unit test.\n')
      const dependsOn = i === 0 ? [] : [streams[i - 1]]
      return { stream, brief: `${stream}.md`, lease: [`scripts/${stream}.mts`], dependsOn }
    })
    writeFileSync(dag, JSON.stringify(jobs))
  }
  writeDag(['alpha', 'beta'])
  const ledger = join(state, 'wave-ledger.json')
  const triggers = join(state, 'post-land-triggers.json')
  const args = [COUNCIL, '--dag', dag, '--wave-id', 'c1', '--decision', 'DECISION: C1: a', '--json']
  const run = (...extra: string[]) =>
    spawnSync(process.execPath, [...args, ...extra], { env, encoding: 'utf8' })
  const stored = () => {
    const parsed = parseTriggersFile(JSON.parse(readFileSync(triggers, 'utf8')))
    assert.ok(parsed.kind === 'ok', JSON.stringify(parsed))
    return parsed.value
  }
  const seed = (...list: unknown[]) =>
    writeFileSync(
      triggers,
      JSON.stringify({ schema: 'kovo.post-land-triggers/v2', triggers: list }),
    )
  return { dir, state, env, ledger, triggers, writeDag, run, stored, seed }
}

test('one barrier over every compiled stream is registered with the waves; a re-run changes nothing', t => {
  const f = fixture(t)
  f.seed(OTHER)
  const first = f.run(...CMD, ...RELAY)
  assert.equal(first.status, 0, first.stderr)
  const report = JSON.parse(first.stdout)
  assert.deepEqual(report.postLandTrigger, {
    id: 'council-wave:c1',
    action: 'created',
    file: f.triggers,
  })
  const waves = loadLedger(f.ledger).waves
  const [other, barrier, ...rest] = f.stored()
  assert.equal(other.id, 'other')
  assert.deepEqual(rest, [])
  assert.deepEqual(barrier, {
    id: 'council-wave:c1',
    registeredAt: waves['c1-w1'].registeredAt,
    kind: 'wave_barrier',
    streams: ['alpha', 'beta'],
    backlogIds: [],
    remoteVerifyCmd: CMD[1],
    onPassRelay: { room: 'recall', message: 'landed $SHA' },
    onFailRoom: 'coordinator',
  })
  assert.equal(waves['c1-w2'].registeredAt, barrier.registeredAt)

  const before = [readFileSync(f.triggers, 'utf8'), readFileSync(f.ledger, 'utf8')]
  const again = f.run(...CMD, ...RELAY)
  assert.equal(again.status, 0, again.stderr)
  assert.equal(JSON.parse(again.stdout).postLandTrigger.action, 'unchanged')
  assert.deepEqual(JSON.parse(again.stdout).waves[0].action, 'unchanged')
  assert.deepEqual([readFileSync(f.triggers, 'utf8'), readFileSync(f.ledger, 'utf8')], before)
})

test('a barrier added to an existing wave keeps the time that wave was registered', t => {
  const f = fixture(t)
  assert.equal(f.run().status, 0)
  assert.equal(existsSync(f.triggers), false, 'no flag, no triggers file')
  const r = f.run(...CMD)
  assert.equal(r.status, 0, r.stderr)
  const [barrier] = f.stored()
  assert.equal(barrier.registeredAt, loadLedger(f.ledger).waves['c1-w1'].registeredAt)
  assert.equal(barrier.onPassRelay, null)
})

test('a refused barrier writes neither file', t => {
  const f = fixture(t)
  writeFileSync(f.triggers, '{"schema":"something-else","triggers":[]}')
  const before = readFileSync(f.triggers, 'utf8')
  const r = f.run(...RELAY)
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /post-land triggers file is invalid/)
  assert.equal(readFileSync(f.triggers, 'utf8'), before)
  assert.equal(existsSync(f.ledger), false)
  assert.equal(existsSync(join(f.state, 'drainer-wake.stamp')), false)
})

for (const seeded of [true, false])
  test(`a failed ledger write restores the ${seeded ? 'previous' : 'absent'} triggers file`, t => {
    const f = fixture(t)
    if (seeded) f.seed(OTHER)
    const before = seeded ? readFileSync(f.triggers, 'utf8') : null
    // Fault injection at the process edge: the one rename onto the ledger fails, after the barrier was published.
    const preload = join(f.dir, 'fail-ledger-rename.cjs')
    writeFileSync(
      preload,
      `const fs = require('node:fs')
const rename = fs.renameSync
fs.renameSync = (from, to) => {
  if (!String(to).endsWith('wave-ledger.json')) return rename(from, to)
  const seen = fs.readFileSync(${JSON.stringify(f.triggers)}, 'utf8').includes('council-wave:c1')
  throw new Error('injected ledger failure, barrier published=' + seen)
}
require('node:module').syncBuiltinESMExports()
`,
    )
    f.env.NODE_OPTIONS = `--require=${preload}`
    const r = f.run(...CMD)
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, /injected ledger failure, barrier published=true/)
    assert.equal(existsSync(f.triggers) ? readFileSync(f.triggers, 'utf8') : null, before)
    assert.equal(existsSync(f.ledger), false)
  })

test('a barrier left by a run killed before its ledger write is re-anchored by the next run', t => {
  const f = fixture(t)
  assert.equal(f.run(...CMD).status, 0)
  rmSync(f.ledger)
  const r = f.run(...CMD)
  assert.equal(r.status, 0, r.stderr)
  const list = f.stored()
  assert.equal(list.length, 1)
  assert.equal(list[0].registeredAt, loadLedger(f.ledger).waves['c1-w1'].registeredAt)
})

test('a different barrier needs --replace, and --replace never leaves a stale one behind', t => {
  const f = fixture(t)
  assert.equal(f.run(...CMD).status, 0)
  const before = readFileSync(f.triggers, 'utf8')
  const refused = f.run(...RELAY)
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /already registered with a different barrier; pass --replace/)
  assert.equal(readFileSync(f.triggers, 'utf8'), before)

  const replaced = f.run(...RELAY, '--replace')
  assert.equal(replaced.status, 0, replaced.stderr)
  assert.equal(f.stored()[0].remoteVerifyCmd, null)

  // The plan now has other streams: without the flags the old barrier would fire on the old ones.
  f.writeDag(['alpha', 'delta'])
  const ledger = readFileSync(f.ledger, 'utf8')
  const stale = f.run('--replace')
  assert.equal(stale.status, 1)
  assert.match(stale.stderr, /still guards the replaced plan/)
  // With them, `delta` was registered later than `alpha`: one time cannot serve both.
  const mixed = f.run(...RELAY, '--replace')
  assert.equal(mixed.status, 1)
  assert.match(mixed.stderr, /registered at different times/)
  assert.equal(readFileSync(f.ledger, 'utf8'), ledger)
})

test('--dry-run reports the barrier and writes nothing; half a relay or a blank flag is a usage error', t => {
  const f = fixture(t)
  const dry = f.run(...CMD, '--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  assert.equal(JSON.parse(dry.stdout).postLandTrigger.action, 'created')
  for (const bad of [RELAY.slice(0, 2), RELAY.slice(2), ['--post-land-trigger-cmd', ' ']]) {
    const r = f.run(...bad)
    assert.equal(r.status, 2, r.stderr)
  }
  assert.equal(existsSync(f.triggers), false)
  assert.equal(existsSync(f.ledger), false)
})

test('the real orchestrator relays once, and only after every stream of the council landed', async t => {
  const f = fixture(t)
  const posts: { url: string | undefined; text: string }[] = []
  const pino = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      posts.push({ url: req.url, text: JSON.parse(body).text })
      res.end('{}')
    })
  })
  pino.listen(0, '127.0.0.1')
  await once(pino, 'listening')
  t.after(() => pino.close())
  const r = f.run(...RELAY)
  assert.equal(r.status, 0, r.stderr)

  const repo = join(f.dir, 'repo')
  mkdirSync(repo)
  // Git keeps whole seconds: commit one second after the registration so the landing counts as fresh.
  const date = new Date(Date.parse(f.stored()[0].registeredAt) + 1_000).toISOString()
  const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
  const git = (...args: string[]) =>
    execFileSync('git', [...who, ...args], {
      cwd: repo,
      env: { ...f.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const land = (stream: string) => {
    git('checkout', '-q', '-b', `agents/${stream}`)
    writeFileSync(join(repo, stream), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', stream)
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${stream}`, `agents/${stream}`)
  }
  const pinoUrl = `http://127.0.0.1:${(pino.address() as AddressInfo).port}`
  const orchestrate = async (): Promise<string> => {
    const args = ['--json', '--state-dir', f.state, '--repo-dir', repo, '--pino-url', pinoUrl]
    const child = spawn(process.execPath, [ORCHESTRATOR, ...args], { env: f.env })
    let out = ''
    let err = ''
    child.stdout.on('data', chunk => (out += chunk))
    child.stderr.on('data', chunk => (err += chunk))
    const [code] = await once(child, 'close')
    assert.equal(code, 0, out + err)
    return JSON.parse(out).outcomes[0].outcome
  }
  land('alpha')
  assert.equal(await orchestrate(), 'waiting')
  land('beta')
  assert.equal(await orchestrate(), 'passed')
  assert.equal(await orchestrate(), 'already_dispatched')
  const text = `landed ${git('rev-parse', 'HEAD')}`
  assert.deepEqual(posts, [{ url: '/api/rooms/recall/chat', text }])
})
