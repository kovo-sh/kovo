/**
 * DJ-PROCESS-V7 S1 pins: `DJ_FOLLOWUP_VETO_TRACE_MISSING` and `DJ_SERIALIZATION_ROUNDTRIP_MISSING`
 * (scripts/lib/brief-followup-and-roundtrip-gates.mts, via `lintWorkerBrief` and the real CLI).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, describe, it } from 'node:test'

const { lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintWorkerBrief(
    text: string,
    o?: { stream?: string },
  ): { ok: boolean; findings: Array<{ id: string; line: number; replacement: string }> }
}

const VETO = 'DJ_FOLLOWUP_VETO_TRACE_MISSING'
const ROUNDTRIP = 'DJ_SERIALIZATION_ROUNDTRIP_MISSING'
const JAM = '# Stream 2 `DESIGN-JAM-EXAMPLE-V1: b`'
const SCRIPT = fileURLToPath(new URL('../scripts/check-worker-brief.mjs', import.meta.url))
const GATES = fileURLToPath(new URL('../scripts/lib/design-jam-brief-gates.mts', import.meta.url))

const ids = (text: string, id: string, stream = 'dj-example-s2') =>
  lintWorkerBrief(text, { stream }).findings.filter(f => f.id === id)
const doc = (...parts: string[]): string => [...parts, ''].join('\n')

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

describe(VETO, () => {
  const followUp = doc(JAM, '', '## Follow-up: close the loopback TP gap', '', 'Green the loopback TP.')

  it('fails a follow-up heading brief citing a loopback TP without a veto chain', () => {
    const [f, ...rest] = ids(followUp, VETO)
    assert.equal(rest.length, 0)
    assert.equal(f!.line, 3)
    assert.match(f!.replacement, /terminal veto/i)
    assert.match(f!.replacement, /--partial-followup/)
  })

  it('fails an f<N> stream slug with no follow-up heading', () => {
    const text = doc(JAM, '', '## Lease', '- `tests/dj-example-loopback.test.ts`')
    assert.equal(ids(text, VETO, 'dj-example-f2-close').length, 1)
    assert.deepEqual(ids(text, VETO, 'dj-example-s2'), [])
  })

  it('passes a terminal veto chain section citing a src/server file:line', () => {
    const chain = doc(followUp, '## Terminal veto chain', '', '1. `src/server/verify/example.ts:42` rejects')
    assert.deepEqual(ids(chain, VETO), [])
    const line = doc(followUp, 'Terminal veto chain: src/server/verify/example.ts:42')
    assert.deepEqual(ids(line, VETO), [])
  })

  it('still fails a veto chain citing no file:line or only a fenced one', () => {
    assert.equal(ids(doc(followUp, '## Terminal veto chain', '', 'the kernel vetoes it'), VETO).length, 1)
    const fenced = doc(followUp, '```', 'Terminal veto chain: src/server/verify/example.ts:42', '```')
    assert.equal(ids(fenced, VETO).length, 1)
  })

  it('passes an explicit partial follow-up opt-out', () => {
    assert.deepEqual(ids(doc(followUp, '--partial-followup hop-3 only'), VETO), [])
    assert.deepEqual(ids(doc(followUp, 'Partial follow-up: seal hop lands next'), VETO), [])
  })

  it('bypasses non-jam briefs and follow-ups without a loopback mention', () => {
    assert.deepEqual(ids(followUp.replace(JAM, '# Stream 2'), VETO), [])
    assert.deepEqual(ids(doc(JAM, '', '## Remediation', '', 'unit fix'), VETO), [])
  })
})

describe(ROUNDTRIP, () => {
  const leased = doc(JAM, '', '## Lease', '- `src/server/runtime/run-session-store.ts`', '')

  it('fails a lease touching a persisted session module without a round-trip test', () => {
    const [f, ...rest] = ids(leased, ROUNDTRIP)
    assert.equal(rest.length, 0)
    assert.match(f!.replacement, /round-trip test/)
    assert.match(f!.replacement, /--skip-roundtrip/)
  })

  it('passes a round-trip test heading or line naming a tests/ path', () => {
    const section = doc(leased, '## Write→read round-trip test', '', '- `tests/run-session-store.test.ts`')
    assert.deepEqual(ids(section, ROUNDTRIP), [])
    assert.deepEqual(ids(doc(leased, 'Round-trip test: tests/run-session-store.test.ts'), ROUNDTRIP), [])
  })

  it('still fails a round-trip label naming no tests/ path', () => {
    assert.equal(ids(doc(leased, 'Round-trip test: covered later'), ROUNDTRIP).length, 1)
  })

  it('passes a --skip-roundtrip opt-out', () => {
    assert.deepEqual(ids(doc(leased, '--skip-roundtrip readonly view'), ROUNDTRIP), [])
  })

  it('ignores tests/** and the kernel manifest, and bypasses non-jam briefs', () => {
    const other = doc(JAM, '', '## Lease', '- `tests/session-sidecar.test.ts`', '- `scripts/kernel-manifest.json`')
    assert.deepEqual(ids(other, ROUNDTRIP), [])
    assert.deepEqual(ids(leased.replace(JAM, '# Stream 2'), ROUNDTRIP), [])
  })
})

describe('design-jam-brief-gates.mts headroom', () => {
  it('stays within the 800-line read_file limit', () => {
    assert.ok(readFileSync(GATES, 'utf8').split('\n').length <= 800)
  })
})

describe('check-worker-brief CLI (real process)', () => {
  it('reports both new codes on a jam brief and exits 1', () => {
    const dir = mkdtempSync(join(tmpdir(), 'dj-v7-'))
    dirs.push(dir)
    const file = join(dir, 'brief.md')
    writeFileSync(
      file,
      doc(JAM, '', '## Follow-up', '', 'loopback TP', '', '## Lease', '- `scripts/lib/example-sidecar.mts`'),
    )
    const r = spawnSync(process.execPath, [SCRIPT, file, '--json'], { encoding: 'utf8' })
    assert.equal(r.status, 1, r.stderr)
    const found = new Set((JSON.parse(r.stdout) as { findings: Array<{ id: string }> }).findings.map(f => f.id))
    assert.ok(found.has(VETO) && found.has(ROUNDTRIP), r.stdout)
  })
})
