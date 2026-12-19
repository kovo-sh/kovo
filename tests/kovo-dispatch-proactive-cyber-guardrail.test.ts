/**
 * Proactive Tier-1.5 opt-in guardrail (scripts/lib/dispatch-proactive-cyber.mts) — zero live LLM calls.
 *
 * Real-process: `node scripts/kovo-dispatch.mjs --dag` in a temp repo against a PATH-shim `claude` that records every
 * invocation: an un-opted multi-job `opus-cyber` / `fable-cyber` batch is refused pre-spawn
 * (PROACTIVE_CYBER_OPT_IN_REQUIRED, ledgered, shim never runs); the CLI flag or per-job key admits it; plain opus
 * batches and lone cyber jobs never need it. In-process: the reactive exit-42 walker still hops opus -> opus-cyber for
 * a DAG node with no opt-in anywhere.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as esc from '../scripts/lib/kovo-dispatch-escalation.mts'
import {
  ALLOW_PROACTIVE_CYBER_FLAG,
  PROACTIVE_CYBER_OPT_IN_REQUIRED,
  proactiveCyberRefusal,
} from '../scripts/lib/dispatch-proactive-cyber.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

type DagJob = { stream: string; model: string; allowProactiveCyber?: boolean }

function makeFixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-proactive-cyber-')))
  roots.push(root)
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(bin)
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Tidy the README wording.\n')
  const shimLog = join(root, 'claude.log')
  writeFileSync(join(bin, 'claude'), `#!/bin/sh\necho "$@" >> '${shimLog}'\nexit 0\n`)
  chmodSync(join(bin, 'claude'), 0o755)
  const state = join(root, 'state')
  const env: Record<string, string | undefined> = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    CI: '',
  }
  const dag = (jobs: DagJob[]) => {
    const path = join(root, `dag-${jobs.map(j => j.stream).join('-')}.json`)
    writeFileSync(path, JSON.stringify(jobs.map(j => ({ ...j, promptFile: brief }))))
    return path
  }
  const cli = (args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env,
      timeout: 20_000,
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const shimCalls = () => (existsSync(shimLog) ? readFileSync(shimLog, 'utf8') : '')
  const ledger = () => {
    const file = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { reason: string; stream: string })
  }
  return { brief, dag, cli, shimCalls, ledger }
}

describe('kovo-dispatch proactive cyber guardrail', () => {
  it('pure helper: only un-opted multi-job cyber batches are refused', () => {
    const j = (stream: string, model: string, extra = {}) => ({ stream, model, ...extra })
    assert.equal(proactiveCyberRefusal([j('a', 'opus-cyber')], false), null, 'single job')
    assert.equal(proactiveCyberRefusal([j('a', 'opus'), j('b', 'opus')], false), null)
    assert.equal(proactiveCyberRefusal([j('a', 'opus-cyber'), j('b', 'opus')], true), null)
    const keyed = [j('a', 'opus-cyber', { allowProactiveCyber: true }), j('b', 'fable')]
    assert.equal(proactiveCyberRefusal(keyed, false), null)
    const mixed = [
      j('a', 'opus-cyber', { allowProactiveCyber: true }),
      j('b', 'fable-cyber'),
      j('c', 'opus'),
    ]
    const msg = proactiveCyberRefusal(mixed, false)
    assert.ok(msg?.startsWith(`${PROACTIVE_CYBER_OPT_IN_REQUIRED}: 1 of 3 batch jobs`), msg ?? '')
    assert.match(msg ?? '', /\(b=fable-cyber\)/)
    assert.match(msg ?? '', /regular --model opus/)
    assert.match(msg ?? '', /council-plan, trajectory-audit, and live FP forensics/)
  })

  it('real process: an un-opted opus-cyber DAG is refused pre-spawn and ledgered (no --dry-run)', () => {
    const fx = makeFixture()
    const path = fx.dag([
      { stream: 'audit-a', model: 'opus-cyber' },
      { stream: 'audit-b', model: 'opus-cyber' },
    ])
    const r = fx.cli(['--dag', path, '--pool', 'local'])
    assert.equal(r.code, 2, r.stderr)
    assert.match(r.stderr, /PROACTIVE_CYBER_OPT_IN_REQUIRED: 2 of 2 batch jobs/)
    assert.match(
      r.stderr,
      /DISPATCH_REJECTED stream=audit-a,audit-b reason=PROACTIVE_CYBER_OPT_IN_REQUIRED/,
    )
    assert.deepEqual(
      fx.ledger().map(x => [x.reason, x.stream]),
      [[PROACTIVE_CYBER_OPT_IN_REQUIRED, 'audit-a,audit-b']],
    )
    assert.equal(fx.shimCalls(), '', 'no worker spawned')
  })

  it('real process: a fable-cyber DAG without opt-in fails its dry run; partial per-job opt-in names the rest', () => {
    const fx = makeFixture()
    const fable = fx.dag([
      { stream: 'fa', model: 'fable-cyber' },
      { stream: 'fb', model: 'opus' },
    ])
    const r = fx.cli(['--dag', fable, '--dry-run'])
    assert.equal(r.code, 2, r.stderr)
    assert.match(
      r.stderr,
      /PROACTIVE_CYBER_OPT_IN_REQUIRED: 1 of 2 batch jobs .*\(fa=fable-cyber\)/,
    )
    const partial = fx.dag([
      { stream: 'pa', model: 'opus-cyber', allowProactiveCyber: true },
      { stream: 'pb', model: 'opus-cyber' },
    ])
    const p = fx.cli(['--dag', partial, '--dry-run'])
    assert.equal(p.code, 2, p.stderr)
    assert.match(p.stderr, /\(pb=opus-cyber\)/)
    assert.doesNotMatch(p.stderr, /pa=opus-cyber/)
    assert.deepEqual(fx.ledger(), [], 'a dry run reports through its exit code only')
  })

  it('real process: CLI flag or per-job key admits the cyber DAG; opus DAGs and lone cyber jobs need neither', () => {
    const fx = makeFixture()
    const cyber = fx.dag([
      { stream: 'ca', model: 'opus-cyber' },
      { stream: 'cb', model: 'fable-cyber' },
    ])
    const flag = fx.cli(['--dag', cyber, ALLOW_PROACTIVE_CYBER_FLAG, '--dry-run', '--json'])
    assert.equal(flag.code, 0, flag.stderr)
    const models = JSON.parse(flag.stdout).jobs.map((j: { model: string }) => j.model)
    assert.deepEqual(models, ['opus-cyber', 'fable-cyber'])

    const keyed = fx.dag([
      { stream: 'ka', model: 'opus-cyber', allowProactiveCyber: true },
      { stream: 'kb', model: 'fable-cyber', allowProactiveCyber: true },
    ])
    assert.equal(fx.cli(['--dag', keyed, '--dry-run']).code, 0)

    const opus = fx.dag([
      { stream: 'oa', model: 'opus' },
      { stream: 'ob', model: 'opus' },
    ])
    const plain = fx.cli(['--dag', opus, '--dry-run'])
    assert.equal(plain.code, 0, plain.stderr)
    assert.doesNotMatch(plain.stderr, /PROACTIVE_CYBER/)

    const lone = fx.cli([
      '--stream',
      'solo',
      '--prompt-file',
      fx.brief,
      '--model',
      'opus-cyber',
      '--dry-run',
    ])
    assert.equal(lone.code, 0, lone.stderr)

    const badKey = fx.dag([
      { stream: 'xa', model: 'opus-cyber', allowProactiveCyber: 'yes' as unknown as boolean },
      { stream: 'xb', model: 'opus' },
    ])
    const bad = fx.cli(['--dag', badKey, '--dry-run'])
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /allowProactiveCyber must be a boolean/)
    assert.equal(fx.shimCalls(), '', 'dry runs never spawn')
  })

  it('reactive exit-42 escalation hops opus -> opus-cyber for an un-opted DAG node automatically', async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-proactive-cyber-esc-')))
    roots.push(root)
    const handoff = join(root, 'handoff.json')
    const record = {
      schemaVersion: 2,
      stopKind: 'safety_stop',
      safetyStops: 1,
      modelMismatch: 0,
      createdAt: new Date().toISOString(),
    }
    writeFileSync(handoff, JSON.stringify(record))
    const seen: string[] = []
    const lines: string[] = []
    const run = esc.createAutoEscalation({
      execute: async (_plan, opts) => {
        const job = opts.jobs[0]
        seen.push(job.model)
        const exit = job.model === 'opus' ? 42 : 0
        return {
          exitCode: exit,
          rows: [{ stream: job.stream, model: job.model, node: 'local', exit }],
        }
      },
      planFor: opts => ({
        jobs: opts.jobs.map(j => ({ stream: j.stream, placement: { pinnedLocal: null } })),
      }),
      registry: () => [{ name: 'local', local: true }],
      handoffPath: () => handoff,
      cyberReady: () => true,
      say: l => lines.push(l),
    })
    const node = { stream: 'dag-a', model: 'opus', mode: 'implement', promptFile: '/dev/null' }
    const batch = [node, { ...node, stream: 'dag-b' }]
    assert.equal(proactiveCyberRefusal(batch, false), null, 'the admitted batch is plain opus')
    const plan = { jobs: [{ stream: node.stream, placement: { pinnedLocal: null } }] }
    const res = await run(plan, { jobs: [node], pool: 'auto' }, {})
    assert.equal(res.exitCode, 0)
    assert.deepEqual(seen, ['opus', 'opus-cyber'], lines.join('\n'))
    assert.equal(res.rows[0].model, 'opus-cyber')
    assert.ok(
      lines.includes(
        '[kovo-dispatch] AUTO_ESCALATE job=dag-a from=opus to=opus-cyber reason=genuine-safety-stop',
      ),
      lines.join('\n'),
    )
    assert.ok(!lines.some(l => l.includes(PROACTIVE_CYBER_OPT_IN_REQUIRED)))
  })
})
