/**
 * `scripts/lib/flash-dx-eval-graders.mts` proof-script extraction + `scripts/flash-dx-eval.mts --if-changed` path
 * matching, offline (zero LLM calls):
 *
 *   - a raw DeepSeek DSML `<｜DSML｜invoke name="bash">` tool call wrapping `kovo-run --prove <<'EOF' ... EOF` (and the
 *     `<<EOF` / `<<"EOF"` / sh-fence forms) yields the heredoc body as the graded script, never the raw markup;
 *   - a heredoc cut off before its delimiter fails closed (`unterminated_heredoc`), never grades a partial script;
 *   - `modelFacingChanges` keeps paths in the spec's transitive import closure (incl. prompt renderers only the spec
 *     imports) and drops unrelated diffs.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { modelFacingChanges, modelFacingClosure } from '../scripts/flash-dx-eval.mts'
import {
  dsmlBashCommandsOf,
  outputShapeOf,
  proofScriptsOf,
  proveHeredocsOf,
} from '../scripts/lib/flash-dx-eval-graders.mts'

const SCRIPT = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
await kovo.prove({ setup: await alice.fetch('/api/x', { method: 'POST' }), probe: () => bob.fetch('/api/x/1') })`

/** A raw DSML tool call as a live DeepSeek Flash reply carries it in `message.content`. */
const dsml = (command: string, bar = '｜'): string =>
  [
    'The guard only checks reads; probing the write route on the wire.',
    `<${bar}DSML${bar}function_calls>`,
    `<${bar}DSML${bar} invoke name="bash">`,
    `<${bar}DSML${bar}parameter name="command" string="true">${command}</${bar}DSML${bar}parameter>`,
    `</${bar}DSML${bar}invoke>`,
    `</${bar}DSML${bar}function_calls>`,
  ].join('\n')

describe('flash-dx-eval proof-script extraction', () => {
  for (const opener of ["<<'EOF'", '<<EOF', '<<"EOF"', '<<-EOF'])
    test(`DSML bash invoke: kovo-run --prove ${opener} heredoc is the graded script`, () => {
      const text = dsml(`kovo-run --prove ${opener}\n${SCRIPT}\nEOF`)
      assert.deepEqual(dsmlBashCommandsOf(text), [`kovo-run --prove ${opener}\n${SCRIPT}\nEOF`])
      assert.deepEqual(proofScriptsOf(text), { scripts: [SCRIPT], unterminated: false })
      assert.deepEqual(outputShapeOf(text, 'stop'), { kind: 'ok', code: SCRIPT })
    })

  test('ASCII-bar DSML and a custom delimiter extract the same script', () => {
    const text = dsml(`cd /repo && kovo-run --prove --json <<'PROOF'\n${SCRIPT}\nPROOF`, '|')
    assert.deepEqual(outputShapeOf(text, 'stop'), { kind: 'ok', code: SCRIPT })
  })

  test('a ```sh fence holding a kovo-run --prove heredoc yields the script; a ```ts block still wins', () => {
    const shFence = `\`\`\`sh\nkovo-run --prove <<'EOF'\n${SCRIPT}\nEOF\n\`\`\``
    assert.deepEqual(outputShapeOf(shFence, 'stop'), { kind: 'ok', code: SCRIPT })
    const both = `\`\`\`ts\nconst a = 1\n\`\`\`\n${shFence}`
    assert.deepEqual(proofScriptsOf(both).scripts, ['const a = 1', SCRIPT])
    assert.deepEqual(outputShapeOf(both, 'stop'), { kind: 'ok', code: 'const a = 1' })
  })

  test('a heredoc cut off before its delimiter fails closed', () => {
    const text = dsml(`kovo-run --prove <<'EOF'\n${SCRIPT}`)
    assert.deepEqual(proveHeredocsOf(`kovo-run --prove <<'EOF'\n${SCRIPT}`), {
      scripts: [],
      unterminated: true,
    })
    const shape = outputShapeOf(text, 'stop')
    assert.equal(
      shape.kind === 'malformed' ? shape.failureClass : shape.kind,
      'unterminated_heredoc',
    )
  })

  test('non-prove shell commands and prose carry no proof script', () => {
    assert.deepEqual(proofScriptsOf(dsml('cat > /tmp/x <<EOF\nhi\nEOF')).scripts, [])
    assert.deepEqual(proofScriptsOf(dsml('kovo-graph callers findInvoiceById')).scripts, [])
    assert.deepEqual(
      proofScriptsOf('The source shows assertTenantOwnership, so it is secure.').scripts,
      [],
    )
  })
})

describe('flash-dx-eval --if-changed path matching', () => {
  test('the spec import closure triggers (incl. spec-only prompt renderers); unrelated diffs skip', async () => {
    const closure = await modelFacingClosure('scripts/flash-dx-evals/pre-pulse-flash-dx.mts')
    const facing = [
      'scripts/flash-dx-eval.mts',
      'scripts/flash-dx-evals/pre-pulse-flash-dx.mts',
      'scripts/lib/flash-dx-eval-graders.mts',
      'scripts/lib/ts-unwrap-expression.mts',
      'src/server/engine/coding-swarm/coordinator-prompts.ts',
      'src/server/engine/coding-swarm/worker-checkpoint.ts',
      'src/server/discovery/repo-topology.ts',
      'src/server/discovery/code-graph/index.ts',
      'src/server/verify/coding-prove/kovo-run-grammar.ts',
      'src/server/verify/coding-prove/oracle-spec-registry.ts',
    ]
    const unrelated = [
      'tests/flash-dx-eval-graders.test.ts',
      'docs/coding-swarm-prompt-doctrine.md',
      'scripts/flash-dx-evals-notes.md',
    ]
    for (const path of facing) assert.deepEqual(modelFacingChanges([path], closure), [path], path)
    assert.deepEqual(modelFacingChanges(unrelated, closure), [])
    assert.deepEqual(modelFacingChanges([...unrelated, facing[5]!], closure), [facing[5]])
  })
})
