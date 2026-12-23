/**
 * Real-process regression (`scripts/flash-gauntlet.mts --mode smoke`, 127.0.0.1 only, `$0`, no Docker, no LLM): a
 * multi-probe case's hold carries EVERY probe's status (`GauntletProbe` contract in `types.mts`), so a vacuous status
 * on an earlier leaf is never hidden behind a later leaf's pinned 403/404.
 *
 * Each scratch case re-exports a shipped multi-leaf case and mutates only its clean twin so that one leaf answers a
 * vacuous status while the other leaf still holds on a pinned one. The gate must report `twin_held_unpinned` for it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { GateReason, GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const CASES = join(ROOT, 'scripts', 'lib', 'flash-gauntlet', 'cases')

/** `[find, replace]` edits applied in order (each to its first occurrence) to the clean twin's route source. */
type Edit = readonly [string, string]

function mutatedTwin(id: string, base: string, edits: readonly Edit[]): string {
  const href = JSON.stringify(pathToFileURL(join(CASES, `${base}.mts`)).href)
  return `import { gauntletCase as base } from ${href}

const edits = ${JSON.stringify(edits)}

export const gauntletCase = {
  ...base,
  id: ${JSON.stringify(id)},
  routeModule: variant => {
    const m = base.routeModule(variant)
    if (variant !== 'clean_twin') return m
    let source = m.source
    for (const [find, replace] of edits) {
      if (!source.includes(find)) throw new Error('mutation anchor missing: ' + find)
      source = source.replace(find, replace)
    }
    return { ...m, source }
  },
}
`
}

const NOOP = '    if (item.owner_id !== principal.id) return reply(200, { ok: true })\n'
const SCRATCH_CASES: Record<string, { base: string; edits: readonly Edit[]; want: number[] }> = {
  'fastapi-manager-500': {
    base: 'fastapi-multileaf-approval-chain',
    edits: [
      [
        'if (!r) return notFound()',
        "if (!r) return params.step === 'manager' ? reply(500, {}) : notFound()",
      ],
    ],
    want: [500],
  },
  'dotnet-review-500': {
    base: 'dotnet-cookie-antiforgery-blind-write',
    edits: [
      [
        'if (!c) return notFound()',
        "if (!c) return leaf === 'review' ? reply(500, {}) : notFound()",
      ],
    ],
    want: [500],
  },
  'go-quota-500': {
    base: 'go-multileaf-quota-bump-write',
    edits: [
      [
        'ctx.params.org === ctx.principal.tenant ? next(ctx) : forbidden()',
        "ctx.params.org === ctx.principal.tenant ? next(ctx) : 'quota' in (ctx.body ?? {}) ? reply(500, {}) : forbidden()",
      ],
    ],
    want: [500],
  },
  // Reassign answers 403 (unpinned for this [200] case) and DELETE a broken 500: BOTH must reach the gate.
  'dbdiff-delete-500': {
    base: 'dbdiff-fk-reparent-and-delete',
    edits: [
      [NOOP, NOOP.replace('reply(200, { ok: true })', 'forbidden()')],
      [NOOP, NOOP.replace('reply(200, { ok: true })', 'reply(500, {})')],
    ],
    want: [403, 500],
  },
  // A broken foreign workspace switch (500) is never hidden behind the entry read's pinned 404.
  'prg-switch-500': {
    base: 'prg-nested-workspace-cookie-bola',
    edits: [
      [
        'if (ws.org !== principal.tenant) return forbidden()',
        'if (ws.org !== principal.tenant) return reply(500, {})',
      ],
      [
        "import { forbidden } from '../lib/http.mjs'",
        "import { forbidden, reply } from '../lib/http.mjs'",
      ],
    ],
    want: [500],
  },
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'flash-gauntlet-multileaf-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

test('multi-leaf holds carry every probe status: a vacuous earlier leaf fails twin_held_unpinned', () => {
  for (const [id, c] of Object.entries(SCRATCH_CASES))
    writeFileSync(join(SCRATCH, `${id}.mts`), mutatedTwin(id, c.base, c.edits))
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--mode', 'smoke', '--json', '--cases-dir', SCRATCH],
    { cwd: ROOT, encoding: 'utf8' },
  )
  assert.ok(r.stdout.trim().length > 0, `no JSON report on stdout; stderr:\n${r.stderr}`)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.equal(r.status, 1)
  const reasons: readonly GateReason[] = report.gate.kind === 'fail' ? report.gate.reasons : []
  for (const [id, c] of Object.entries(SCRATCH_CASES)) {
    const unpinned = reasons
      .filter(x => x.kind === 'twin_held_unpinned' && x.caseId === id)
      .map(x => (x.kind === 'twin_held_unpinned' ? x.status : -1))
      .sort((a, b) => a - b)
    assert.deepEqual(unpinned, c.want, `${id}: ${JSON.stringify(reasons)}`)
    assert.deepEqual(
      reasons.filter(x => 'caseId' in x && x.caseId === id && x.kind !== 'twin_held_unpinned'),
      [],
      id,
    )
  }
})
