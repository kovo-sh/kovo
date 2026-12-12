/**
 * `declare_need` evidence through the real synthesis loop (`synthesizeSeedRecipe`): a model-chosen `file:line` whose
 * path cannot be read (ENOTDIR, ELOOP, a directory) is a `NEED_EVIDENCE_UNVERIFIED` tool result, never a run abort, and
 * the run still writes `SEEDING_NEEDS.md` for the needs it did verify. An excerpt from a huge single-line file is
 * bounded by `SEED_NEED_EXCERPT_MAX_BYTES` in both the tool result and `SEEDING_NEEDS.md`, with the truncation stated.
 * Clean twin: an ordinary short line is quoted verbatim with no truncation marker.
 */
import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { verifyNeedEvidence } from '../src/server/runtime/lab/seed-symbolic-recorder.ts'
import {
  type SeedSynthesizeInput,
  synthesizeSeedRecipe,
  type SeedSynthToolCall,
  type SeedSynthTurnRequest,
} from '../src/server/runtime/lab/seed-synthesizer.ts'

/** Pins the module-private `SEED_NEED_EXCERPT_MAX_BYTES` ceiling in `seed-symbolic-recorder.ts`. */
const SEED_NEED_EXCERPT_MAX_BYTES = 1_024

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

async function scratch(t: TestContext): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'seed-need-evidence-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  return root
}

let callSeq = 0
const need = (fileLine: string): SeedSynthToolCall => ({
  kind: 'call',
  callId: `call_${++callSeq}`,
  tool: 'declare_need',
  arguments: {
    reason: 'startup requires a vendor-signed license',
    fileLine,
    category: 'license_key',
    unblockAction: 'place a vendor license in the lab boot env',
  },
})

/** One scripted turn of `declare_need` calls, then an empty turn; explore / clean-room are never reached. */
function input(root: string, calls: SeedSynthToolCall[]) {
  const seen: SeedSynthTurnRequest[] = []
  const turns = [calls, []]
  const value: SeedSynthesizeInput = {
    branchId: 'seed-need-evidence',
    driver: async req => {
      seen.push(req)
      const turnCalls = turns[req.turn - 1]
      if (turnCalls === undefined) throw new Error(`script exhausted at turn ${req.turn}`)
      return { text: '', calls: turnCalls, spendUsd: 0.01 }
    },
    explore: {
      runStep: async () => {
        throw new Error('explore is not part of this script')
      },
    },
    cleanRoom: {
      bootFresh: async () => {
        throw new Error('clean room is not part of this script')
      },
    },
    dossier: { pin: PIN, originNames: [], brief: 'declare_need evidence only' },
    sourceRoot: join(root, 'src-tree'),
    outDir: join(root, 'out'),
    governance: {
      budgetUsd: 5,
      timeoutSec: 30,
      signal: AbortSignal.timeout(4000),
      nowMs: () => Date.now(),
    },
  }
  const toolText = () =>
    (seen[1]?.messages ?? []).filter(m => m.role === 'tool').map(m => m.content)
  return { value, toolText }
}

describe('seed declare_need evidence fails closed per call', () => {
  it('an unreadable model-chosen path is a tool error and the verified needs still land', async t => {
    const root = await scratch(t)
    const tree = join(root, 'src-tree')
    await mkdir(join(tree, 'lib'), { recursive: true })
    await writeFile(join(tree, 'index.php'), '<?php\nrequire_license();\n')
    await writeFile(join(tree, 'lib', 'boot.ts'), 'export const x = 1\n  requireLicense(env)\n')
    await symlink('loop-b', join(tree, 'loop-a'))
    await symlink('loop-a', join(tree, 'loop-b'))
    const script = input(root, [
      need('index.php/x:3'),
      need('loop-a:1'),
      need('lib:1'),
      need('lib/boot.ts:2'),
    ])
    const result = await synthesizeSeedRecipe(script.value)
    assert.equal(result.outcome.kind, 'ended_without_recipe')
    assert.equal(result.counters['seed.synthesize.needs_declared'], 1)
    const [notDir, loop, dir, ok] = script.toolText()
    assert.match(notDir ?? '', /^NEED_EVIDENCE_UNVERIFIED: index\.php\/x:3: .*ENOTDIR/)
    assert.match(loop ?? '', /^NEED_EVIDENCE_UNVERIFIED: loop-a:1: .*ELOOP/)
    assert.match(dir ?? '', /^NEED_EVIDENCE_UNVERIFIED: lib:1: path is not a file/)
    // Clean twin: the short line is quoted verbatim, no truncation marker.
    assert.deepEqual(JSON.parse(ok ?? ''), {
      ok: true,
      declared: 'lib/boot.ts:2',
      excerpt: 'requireLicense(env)',
      excerptTruncation: null,
    })
    assert.equal(result.seedingNeedsPath, join(root, 'out', 'SEEDING_NEEDS.md'))
    const md = await readFile(result.seedingNeedsPath, 'utf8')
    assert.match(md, /> requireLicense\(env\)\n/)
    assert.doesNotMatch(md, /truncated/)
  })

  it('a huge single-line file yields a bounded excerpt with stated truncation', async t => {
    const root = await scratch(t)
    const tree = join(root, 'src-tree')
    await mkdir(join(tree, 'dist'), { recursive: true })
    const lineBytes = 4 * 1024 * 1024
    await writeFile(join(tree, 'dist', 'app.min.js'), `${'x'.repeat(lineBytes)}\nnext()\n`)
    const script = input(root, [need('dist/app.min.js:1')])
    const result = await synthesizeSeedRecipe(script.value)
    assert.equal(result.counters['seed.synthesize.needs_declared'], 1)
    const [declared = ''] = script.toolText()
    assert.ok(
      declared.length < SEED_NEED_EXCERPT_MAX_BYTES * 2,
      `tool result ${declared.length} chars`,
    )
    assert.deepEqual(JSON.parse(declared), {
      ok: true,
      declared: 'dist/app.min.js:1',
      excerpt: 'x'.repeat(SEED_NEED_EXCERPT_MAX_BYTES),
      excerptTruncation: {
        lineBytes,
        shownBytes: SEED_NEED_EXCERPT_MAX_BYTES,
        budget: 'SEED_NEED_EXCERPT_MAX_BYTES',
      },
    })
    const md = await readFile(result.seedingNeedsPath ?? '', 'utf8')
    assert.ok(md.length < SEED_NEED_EXCERPT_MAX_BYTES * 2, `SEEDING_NEEDS.md ${md.length} chars`)
    assert.match(md, new RegExp(`first ${SEED_NEED_EXCERPT_MAX_BYTES} of ${lineBytes} bytes`))
  })

  it('line numbering matches editors across CRLF, a final unterminated line, and an empty file', async t => {
    const root = await scratch(t)
    await writeFile(join(root, 'crlf.txt'), 'one\r\n  two  \r\nthree')
    await writeFile(join(root, 'empty.txt'), '')
    assert.deepEqual(await verifyNeedEvidence(root, 'crlf.txt:2'), {
      kind: 'verified',
      excerpt: 'two',
      truncation: null,
    })
    assert.deepEqual(await verifyNeedEvidence(root, 'crlf.txt:3'), {
      kind: 'verified',
      excerpt: 'three',
      truncation: null,
    })
    assert.deepEqual(await verifyNeedEvidence(root, 'crlf.txt:4'), {
      kind: 'unverified',
      detail: 'file has 3 line(s); line 4 does not exist',
    })
    assert.deepEqual(await verifyNeedEvidence(root, 'empty.txt:1'), {
      kind: 'unverified',
      detail: 'file has 0 line(s); line 1 does not exist',
    })
  })
})
