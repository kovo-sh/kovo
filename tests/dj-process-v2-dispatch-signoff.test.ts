/**
 * DJ-PROCESS-V2 S2: a brief citing a `DESIGN-JAM-<ID>: <opt>` heading must declare its jam sign-off origin
 * (`--origin-room` + `--milestone-id`, or DAG `originRoom` + `milestoneId`), else kovo-dispatch fails closed
 * pre-spawn with SIGNOFF_ORIGIN_MISSING (exit 2). Ad-hoc briefs without the heading never need the pair.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const dir = mkdtempSync(join(tmpdir(), 'dj-signoff-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_POOL_OFF: '1',
  KOVO_PENDING_SIGNOFFS_PATH: join(dir, 'pending-signoffs.jsonl'),
}

const BODY = '\n\n## Goal\nAdd a small helper and one focused test.\n'
const jam = join(dir, 'jam.md')
const adhoc = join(dir, 'adhoc.md')
// A complete /design-jam packet (the separate DJ brief lint passes), so only the sign-off origin decides.
const PACKET = [
  '## Gate 0',
  'Evidence: run 7b0c3c1e-8f7a-4a51-9d3e-1f2a3b4c5d6e at e190435b65.',
  '',
  'Hub files (>700 lines): None',
  '',
  '## Interface\n\n```ts\nexport function mintWidget(): number\n```',
  '',
  '## Caller Fan-Out Table\n\n| caller | file | stream |\n| --- | --- | --- |\n| run | `src/app/run.ts` | s1 |',
  '',
  '## Deliverable Check\n\n```json',
  JSON.stringify({ must_exist: [{ kind: 'file', path: 'src/widget-new.ts' }] }),
  '```',
].join('\n')
writeFileSync(jam, `# Stream: feat-widget (\`DESIGN-JAM-WIDGET: a\`)${BODY}\n${PACKET}\n`)
writeFileSync(
  adhoc,
  `# Stream: feat-widget\n\nmentions \`DESIGN-JAM-WIDGET: a\` in prose only${BODY}`,
)

const single = (prompt: string, ...extra: string[]) => [
  '--validate',
  '--stream',
  'dj-signoff-single',
  '--prompt-file',
  prompt,
  ...extra,
]
const dag = (name: string, top: Record<string, unknown>, job: Record<string, unknown> = {}) => {
  const path = join(dir, name)
  const jobs = [{ id: 'a', stream: 'dj-signoff-a', promptFile: 'jam.md', ...job }]
  writeFileSync(path, JSON.stringify({ ...top, jobs }))
  return path
}
const ORIGIN = ['--origin-room', 'jam-room', '--milestone-id', 'm1']

describe('SIGNOFF_ORIGIN_MISSING (DESIGN-JAM briefs)', () => {
  it('rejects a single DESIGN-JAM job missing either field, pre-spawn (real process)', () => {
    const r = spawnSync(process.execPath, [DISPATCH, ...single(jam)], {
      cwd: REPO,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /PREFLIGHT_FAIL code=SIGNOFF_ORIGIN_MISSING field=argv /)
    assert.match(r.stderr, /dj-signoff-single \(`DESIGN-JAM-WIDGET: a`\)/)
    assert.match(
      r.stderr,
      /fixHint: .*--origin-room <room> --milestone-id <milestone>.*"originRoom" \+ "milestoneId"/,
    )
  })

  it('rejects a DAG DESIGN-JAM job declaring no originRoom/milestoneId', async () => {
    const r = await runKovoDispatchCli(['--validate', '--dag', dag('none.json', {})], {
      cwd: REPO,
      env,
    })
    assert.equal(r.code, 2)
    assert.match(r.stderr, /PREFLIGHT_FAIL code=SIGNOFF_ORIGIN_MISSING field=--dag .*dj-signoff-a/)
  })

  it('accepts a DESIGN-JAM brief once both fields are declared (flags, manifest object, job)', async () => {
    const flags = await runKovoDispatchCli(single(jam, ...ORIGIN), { cwd: REPO, env })
    assert.equal(flags.code, 0, flags.stderr)
    const pair = { originRoom: 'jam-room', milestoneId: 'm1' }
    for (const path of [dag('top.json', pair), dag('job.json', {}, pair)]) {
      const r = await runKovoDispatchCli(['--validate', '--dag', path], { cwd: REPO, env })
      assert.equal(r.code, 0, r.stderr)
    }
  })

  it('does not reject an ad-hoc brief (no DESIGN-JAM heading) without the fields', async () => {
    const r = await runKovoDispatchCli(single(adhoc), { cwd: REPO, env })
    assert.equal(r.code, 0, r.stderr)
    assert.doesNotMatch(r.stderr, /SIGNOFF_ORIGIN_MISSING/)
  })
})
