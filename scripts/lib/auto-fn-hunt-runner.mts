/**
 * `AUTO_FN_HUNT` pipeline (dual-model-recall-audit skill, automated), read-only end to end. The drainer's singleton
 * backfill (`drainer-readonly-backfill.mts`) starts it detached and hands it the backfill pid claim:
 *
 *   1. one `--dag` of `opus-cyber` research hunts, one per `src/server/<subdir>` shard, beside a `$0` 100-seed
 *      Synth-LLM soak on a remote pool node;
 *   2. one fresh Neon High falsifier that sees only the hunt reports and `main`;
 *   3. one graded action pack with a ready 1-tap card; the shard audits close (`verify-audit`), the pack becomes a due
 *      sign-off (undisposed packs hold the next hunt) and the next-council ledger advances.
 *
 * It never starts coding work. A failed step stops the pipeline before anything is closed or recorded; a soak without a
 * report is written into the pack as missing, never as green.
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from './atomic-write.mts'
import { FN_HUNT_PREFIX, type FnHuntShard } from './auto-fn-hunt-gate.mts'
import { writeGeneratedBrief } from './log-redact.mts'

const { activeLeases } = (await import(new URL('../bug-hunt-gate.mjs', import.meta.url).href)) as {
  activeLeases(repo: string): { activeLeaseFiles: string[]; activeLeaseFilesTruncated: boolean }
}

/** What the backfill hands the runner (one JSON file). */
export interface FnHuntTask {
  slug: string
  trigger: string
  sha: string
  shards: FnHuntShard[]
  /** Briefs, reports and the pack live here (outside the repo). */
  dir: string
  repoDir: string
  councilLedger: string
}

/** Seeds per soak policy; the two policies make the 100-seed milestone soak (bug-hunt-factory Step 3). */
const SOAK_SEEDS = 50
const SOAK_POLICIES = ['chaos-fuzzer', 'adversarial-liar'] as const

const huntBrief = (task: FnHuntTask, shard: FnHuntShard, leased: readonly string[]) =>
  [
    `# Read-only recall audit: ${shard.path}`,
    '',
    `Commit ${task.sha}. Authorized defensive QA of this repository. Report only: never edit, commit or start coding.`,
    '',
    `Scope: ${shard.path} (${shard.nonTestRecallLoc} non-test lines changed since the last audit). Read callers elsewhere`,
    'as needed, but every reported row must start in this scope.',
    '',
    'Find whole classes of realistic Critical/High true positives that discovery, the hunters, verification or the',
    'kernel silently drops, narrows, vetoes or never attempts. Report classes, not single misses, and keep the strict',
    '0.0% clean-twin false-positive contract: skip any row whose fix would confirm a clean twin.',
    '',
    'For each row give: `file:line`, the enclosing function, what is dropped and why, a TP twin, a clean twin, the',
    'smallest whole-class fix (deletions first), and whether the fix touches kernel paths.',
    '',
    '## Hard exclusions (files under active edit in other worktrees)',
    '',
    'Do not report rows in these files:',
    ...(leased.length ? leased.map(f => `- ${f}`) : ['- none']),
    '',
  ].join('\n')

const soakBrief = (task: FnHuntTask) =>
  [
    `# Synth-LLM soak at ${task.sha.slice(0, 12)}`,
    '',
    'Loopback only, no LLM spend, no repository edits. From the repository root run both commands to completion:',
    '',
    '```bash',
    ...SOAK_POLICIES.map(
      p =>
        `node scripts/synth-llm.ts soak --seeds ${SOAK_SEEDS} --policy ${p} --out "$TMPDIR/soak-${p}.json"`,
    ),
    '```',
    '',
    'Exit 1 is a finding, not a reason to retry. For each policy report the exit code and only the `ok`,',
    '`invariantViolations` and `top_rejected_attempts` fields of its JSON; never raw bodies or logs.',
    '',
  ].join('\n')

const gradeMark = (shard: FnHuntShard) => `SHARD ${shard.subdir}:`

const falsifierBrief = (task: FnHuntTask) =>
  [
    '# Independent check of a recall audit',
    '',
    'Read-only. Your only inputs are the attached reports and the code in this checkout of `main`. The reports are',
    'unverified claims by another model: for every row read the full enclosing function before you grade it.',
    '',
    'Grade each row TAKE, AMEND (say what changes) or DROP (say what disproves it). DROP any row whose fix would',
    'confirm a clean twin. Add classes you find yourself as NEON-ADDITION with the same evidence.',
    '',
    'Answer with one consolidated action pack in Markdown:',
    '',
    '1. `## Non-kernel` then `## Kernel (R3-05 lane)`; within each, deletions first.',
    '2. Per row: grade, `file:line`, enclosing function, whole-class fix, TP-twin and clean-twin guard.',
    '3. `## Dropped`: every DROP with its disproof.',
    '4. Last, exactly one line per attached report, even when it has no rows:',
    ...task.shards.map(s => `   ${gradeMark(s)} TAKE=<n> AMEND=<n> DROP=<n> NEON-ADDITION=<n>`),
    '',
  ].join('\n')

export interface FnHuntDispatches {
  hunts: { subdir: string; stream: string; out: string }[]
  huntArgs: string[]
  soakOut: string
  soakArgs: string[]
  falsifierOut: string
  falsifierArgs: string[]
}

/** Write every brief and the hunt DAG; returns the `kovo-dispatch.mjs` argv of each step. */
export function prepareFnHunt(task: FnHuntTask, leased: readonly string[]): FnHuntDispatches {
  const { slug, dir, sha } = task
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const brief = (name: string, text: string) => {
    const file = join(dir, `${name}.brief.md`)
    writeGeneratedBrief(file, text)
    return file
  }
  const hunts = task.shards.map(shard => {
    const stream = `${FN_HUNT_PREFIX}${slug}-${shard.subdir}`
    return { shard, subdir: shard.subdir, stream, out: join(dir, `${stream}.report.md`) }
  })
  const jobs = hunts.map(({ shard, stream, out }) => ({
    ...{ stream, out, promptFile: brief(stream, huntBrief(task, shard, leased)) },
    ...{ model: 'opus-cyber', mode: 'research', jobKind: 'code-audit', allowProactiveCyber: true },
    ...{
      title: `Recall audit ${shard.subdir}`,
      why: 'Read-only recall audit after landed changes',
    },
  }))
  const dag = join(dir, 'hunt.dag.json')
  writeFileAtomic(dag, `${JSON.stringify({ title: `Recall audit ${slug}`, jobs }, null, 2)}\n`)
  const soak = `fn-soak-${slug}`
  const soakOut = join(dir, `${soak}.report.md`)
  const falsifier = `fn-falsify-${slug}-${sha.slice(0, 12)}` // a new stream each hunt: never a resumed session
  const falsifierOut = join(dir, `${falsifier}.report.md`)
  return {
    hunts: hunts.map(({ subdir, stream, out }) => ({ subdir, stream, out })),
    huntArgs: ['--dag', dag, '--append-window-sec', '0'], // no append window: the falsifier starts at once
    soakOut,
    soakArgs: [
      ...['--stream', soak, '--prompt-file', brief(soak, soakBrief(task)), '--out', soakOut],
      ...['--pool', 'remote', '--mode', 'ops', '--title', 'Synth-LLM 100-seed soak'],
    ],
    falsifierOut,
    falsifierArgs: [
      ...['--stream', falsifier, '--prompt-file', brief(falsifier, falsifierBrief(task))],
      ...['--out', falsifierOut, '--model', 'neon', '--mode', 'research'],
      ...['--allow-gemini-research', '--title', 'Recall audit falsifier'],
      ...hunts.flatMap(h => ['--attach', h.out]),
    ],
  }
}

export const fnHuntPackPath = (dir: string): string => join(dir, 'action-pack.md')

const report = (path: string): string => (existsSync(path) ? readFileSync(path, 'utf8').trim() : '')

function actionPack(task: FnHuntTask, d: FnHuntDispatches, graded: string, soak: string): string {
  const tag = `FN-HUNT-${task.slug}`
  return [
    `# Recall audit action pack: ${task.slug}`,
    '',
    `Commit ${task.sha}, trigger ${task.trigger}. Graded by a fresh Neon High check; no coding work was started.`,
    '',
    graded,
    '',
    `## 100-seed soak (${SOAK_POLICIES.join(' + ')}, ${SOAK_SEEDS} seeds each)`,
    '',
    soak,
    '',
    '## Hunt reports',
    '',
    ...d.hunts.map(h => `- ${h.subdir}: ${h.out}`),
    '',
    '## Card',
    '',
    '```xml',
    `<pino-action tag="${tag}" context="Recall audit of ${task.slug} is graded" question="Launch the coding DAG?">`,
    `  <evidence>${d.falsifierOut}</evidence>`,
    '  <option key="a" title="Launch TAKE + AMEND rows" recommended>Non-kernel rows as one DAG, deletions first;',
    '    kernel rows through the R3-05 lane.</option>',
    '  <option key="b" title="Drop this pack">Close it without coding work.</option>',
    '</pino-action>',
    '```',
    '',
    'Once decided, release the next hunt:',
    `\`node scripts/pending-signoffs.mts accept --room coordinator --milestone ${FN_HUNT_PREFIX}${task.slug}\``,
    '',
  ].join('\n')
}

/** Run the whole pipeline; throws on the first failed step. `track` sees every child (for signal teardown). */
async function runFnHunt(task: FnHuntTask, track: (child: ChildProcess) => void): Promise<string> {
  const script = (name: string, args: readonly string[]) =>
    new Promise<number>((resolve, reject) => {
      const argv = [join(task.repoDir, 'scripts', name), ...args]
      const child = spawn(process.execPath, argv, { cwd: task.repoDir, stdio: 'inherit' })
      track(child)
      child.once('error', reject)
      child.once('close', (code, signal) => resolve(code ?? (signal ? 1 : 0)))
    })
  const must = async (what: string, name: string, args: readonly string[]) => {
    const code = await script(name, args)
    if (code !== 0) throw new Error(`${what} failed (exit ${code})`)
  }
  // Leases moved since the gate ran: read them again right before the briefs are written.
  const leases = activeLeases(task.repoDir)
  if (leases.activeLeaseFilesTruncated) throw new Error('active lease list is truncated')
  const d = prepareFnHunt(task, leases.activeLeaseFiles)
  const pack = fnHuntPackPath(task.dir)
  for (const f of [...d.hunts.map(h => h.out), d.soakOut, d.falsifierOut, pack])
    rmSync(f, { force: true })

  const soaking = script('kovo-dispatch.mjs', d.soakArgs)
  const audited = (async () => {
    await must('hunt DAG', 'kovo-dispatch.mjs', d.huntArgs)
    const missing = d.hunts.filter(h => report(h.out) === '').map(h => h.stream)
    if (missing.length) throw new Error(`no hunt report from ${missing.join(', ')}`)
    await must('falsifier', 'kovo-dispatch.mjs', d.falsifierArgs)
    const text = report(d.falsifierOut)
    const marks = text.split('\n').map(l => l.replace(/^[\s`*-]+/, ''))
    const ungraded = task.shards.filter(s => !marks.some(l => l.startsWith(gradeMark(s))))
    if (ungraded.length)
      throw new Error(`falsifier did not grade ${ungraded.map(s => s.subdir).join(', ')}`)
    return text
  })()
  const [soakExit, graded] = await Promise.allSettled([soaking, audited])
  if (graded.status === 'rejected') throw graded.reason
  if (soakExit.status === 'rejected') throw soakExit.reason
  const soak =
    soakExit.value === 0 && report(d.soakOut)
      ? report(d.soakOut)
      : `NO RESULT: the soak dispatch exited ${soakExit.value} without a usable report. Not green; rerun it.`
  writeFileAtomic(pack, actionPack(task, d, graded.value, soak))

  await Promise.all(
    d.hunts.map(h =>
      must(`verify-audit ${h.stream}`, 'pending-signoffs.mts', [
        ...['verify-audit', '--stream', h.stream, '--report', h.out],
        ...['--verifier', `neon ${d.falsifierOut}`, '--note', pack],
      ]),
    ),
  )
  // The hunted sha makes a repeat hunt's already accepted pack record due again.
  await must('pack sign-off', 'pending-signoffs.mts', [
    ...['mark-due', '--room', 'coordinator', '--milestone', `${FN_HUNT_PREFIX}${task.slug}`],
    ...['--sha', task.sha],
  ])
  await must('ledger advance', 'next-council-gate.mjs', [
    ...['--record-fn-hunt', task.slug, '--sha', task.sha, '--ledger', task.councilLedger],
    ...['--subdirs', task.shards.map(s => s.subdir).join(',')],
  ])
  return pack
}

if (import.meta.main) {
  const { values } = parseArgs({ options: { task: { type: 'string' } }, strict: true })
  if (values.task === undefined)
    throw new Error('usage: auto-fn-hunt-runner.mts --task <task.json>')
  const live = new Set<ChildProcess>()
  let stopped = false
  const stop = () => {
    stopped = true
    for (const child of live) child.kill('SIGTERM') // kovo-dispatch tears its own workers down
  }
  process.on('SIGTERM', stop)
  process.on('SIGINT', stop)
  try {
    const task = JSON.parse(readFileSync(values.task, 'utf8')) as FnHuntTask
    const pack = await runFnHunt(task, child => {
      live.add(child)
      child.once('close', () => live.delete(child))
      if (stopped) child.kill('SIGTERM')
    })
    process.stdout.write(`[auto-fn-hunt] PACK_READY slug=${task.slug} pack=${pack}\n`)
  } catch (err) {
    process.stderr.write(
      `[auto-fn-hunt] FAILED ${err instanceof Error ? err.message : String(err)}\n`,
    )
    process.exitCode = stopped ? 143 : 1
  }
}
