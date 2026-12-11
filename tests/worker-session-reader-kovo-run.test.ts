/**
 * C40-W0-D: Workflow Inspector rendering of coding swarm `kovo-run` calls through the real `readWorkerSession()`:
 * `kovo-run --prove` + exit 0 + confirmed kernel verdict -> 'finding'; rejected / explore runs -> 'ok' / 'error';
 * scripts summarized as `(N-line script)`; historical `kovo-prove` rows in existing session DBs stay readable.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, it } from 'node:test'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { Store } from '../src/server/store.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const CONFIRMED = `exit=0\n${JSON.stringify({ ok: true, confirmed: true, status: 'confirmed' })}`
const REJECTED = `exit=1\n${JSON.stringify({ ok: true, confirmed: false, status: 'rejected' })}`
const SCRIPT = "// tenant B's read\nconst a = 1\nconst b = 2\n"

it('readWorkerSession badges kovo-run --prove confirmations as findings and summarizes scripts', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-c40-reader-'))
  dirs.push(dataDir)
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, {
        environment: 'local-lab',
        seeds: ['http://127.0.0.1:49995'],
        tier: 2,
      })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(
        run,
        'investigation',
        run.candidates[0],
        'Swarm',
        'kovo-run render',
      )
      const writer = createV9DurableTranscriptWriter({
        directory: storage.directory,
        sessionId: assignment.sessionId,
      })
      writer.recordTurn({
        assetId: 'a',
        branchId: 'b',
        turn: 1,
        turnsExecuted: 1,
        text: 'prove and explore',
        entries: [
          {
            callId: 'r1',
            tool: 'bash',
            arguments: { command: 'kovo-run --prove tenancy_canary --op op_1', stdin: SCRIPT },
            result: CONFIRMED,
          },
          {
            callId: 'r2',
            tool: 'bash',
            arguments: { command: `kovo-run --prove tenancy_canary <<'EOF'\n${SCRIPT}EOF` },
            result: REJECTED,
          },
          {
            callId: 'r3',
            tool: 'bash',
            arguments: { command: 'kovo-run --prove=tenancy_canary', stdin: SCRIPT },
            result: `exit=0\n${JSON.stringify({ ok: true, confirmed: false })}`,
          },
          {
            callId: 'r4',
            tool: 'bash',
            arguments: { command: 'kovo-run', stdin: SCRIPT },
            result: CONFIRMED,
          },
          {
            callId: 'r5',
            tool: 'bash',
            arguments: { command: 'kovo-run --hypothesis x' },
            result: 'exit=2\nusage',
          },
          {
            callId: 'h1',
            tool: 'bash',
            arguments: { command: 'kovo-prove tenancy_canary --ref ex_1' },
            result: CONFIRMED,
          },
          {
            callId: 'h2',
            tool: 'bash',
            arguments: { command: 'kovo-prove tenancy_canary --ref ex_2' },
            result: REJECTED,
          },
          {
            callId: 's1',
            tool: 'bash',
            arguments: { command: 'rg -n foo src\nhead -3' },
            result: CONFIRMED,
          },
        ],
      })
      await writer.close()
      const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
      const by = (id: string) => tools.find(t => t.id === id)!

      assert.equal(
        by('r1').status,
        'finding',
        'kovo-run --prove + exit 0 + confirmed verdict is a finding',
      )
      assert.equal(
        by('r1').argsPreview,
        '$ kovo-run --prove tenancy_canary --op op_1 (3-line script) → exit 0',
      )
      assert.equal(
        by('r2').status,
        'error',
        'a kernel-rejected prove (exit 1) never renders as a finding',
      )
      assert.equal(
        by('r2').argsPreview,
        "$ kovo-run --prove tenancy_canary <<'EOF' (3-line script) → exit 1",
      )
      assert.equal(by('r3').status, 'ok', 'exit 0 without a confirmed verdict stays ok')
      assert.equal(by('r4').status, 'ok', 'explore runs (no --prove) never render as findings')
      assert.equal(by('r4').argsPreview, '$ kovo-run (3-line script) → exit 0')
      assert.equal(by('r5').status, 'error')
      assert.equal(by('r5').argsPreview, '$ kovo-run --hypothesis x → exit 2')

      assert.equal(
        by('h1').status,
        'finding',
        'historical kovo-prove rows stay readable and classified',
      )
      assert.equal(by('h1').argsPreview, '$ kovo-prove tenancy_canary --ref ex_1 → exit 0')
      assert.equal(by('h2').status, 'error')
      assert.equal(by('s1').status, 'ok', 'plain shell commands never render as findings')
      assert.equal(by('s1').argsPreview, '$ rg -n foo src (+1 lines) → exit 0')
    } finally {
      storage.close()
    }
  })
})

it('readWorkerSession badges a kernel-confirmed prove inside a builtin && chain as a finding', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-chain-reader-'))
  dirs.push(dataDir)
  // `runBuiltinChain` joins every executed step's output in order: the pretty verdict is not at the body start.
  const verdict = JSON.stringify(
    { confirmed: true, receiptId: 'rc_1', oracle: 'tenancy_canary' },
    null,
    2,
  )
  const rejection = JSON.stringify(
    { confirmed: false, oracle: 'tenancy_canary', round: 1 },
    null,
    2,
  )
  const note = 'posted note #3'
  const chain = (tail: string) => `kovo-board note "probing op_1" && ${tail}`
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, {
        environment: 'local-lab',
        seeds: ['http://127.0.0.1:49995'],
        tier: 2,
      })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(
        run,
        'investigation',
        run.candidates[0],
        'Swarm',
        'chain',
      )
      const writer = createV9DurableTranscriptWriter({
        directory: storage.directory,
        sessionId: assignment.sessionId,
      })
      const entry = (callId: string, command: string, result: string) => ({
        callId,
        tool: 'bash',
        arguments: { command },
        result,
      })
      writer.recordTurn({
        assetId: 'a',
        branchId: 'b',
        turn: 1,
        turnsExecuted: 1,
        text: 'chained proves',
        entries: [
          entry(
            'c1',
            chain('kovo-run --prove tenancy_canary --from r1'),
            `exit=0\n${note}\n${verdict}`,
          ),
          entry(
            'c2',
            `kovo-run --prove=tenancy_canary --from r1 && kovo-board note "done"`,
            `exit=0\n${verdict}\n${note}`,
          ),
          entry(
            'c3',
            chain('kovo-run --prove tenancy_canary --from r1'),
            `exit=1\n${note}\n${rejection}`,
          ),
          entry(
            'c4',
            chain('kovo-run --prove tenancy_canary --dry-run --from r1'),
            `exit=0\n${note}\n${rejection}`,
          ),
          entry('c5', chain('kovo-run --from r1'), `exit=0\n${note}\n${verdict}`),
        ],
      })
      await writer.close()
      const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
      const by = (id: string) => tools.find(t => t.id === id)!
      assert.equal(
        by('c1').status,
        'finding',
        'a confirmed prove after an earlier chain step is a finding',
      )
      assert.equal(
        by('c2').status,
        'finding',
        'a confirmed prove followed by a later chain step is a finding',
      )
      assert.equal(by('c3').status, 'error', 'a kernel-rejected chained prove is an error')
      assert.equal(by('c4').status, 'ok', 'exit 0 without a confirmed verdict document stays ok')
      assert.equal(by('c5').status, 'ok', 'a chain without a prove step never renders as a finding')
    } finally {
      storage.close()
    }
  })
})
