/**
 * Heredoc bodies are `RUN` payload text, never Dockerfile instructions: a `FROM x AS <name>` line inside a
 * `RUN <<EOF` body must not declare a stage alias. Otherwise a later `FROM <name>` naming a private-IP registry or
 * an ONBUILD-carrying base is treated as an earlier stage and skips the registry boundary and the ONBUILD veto,
 * while BuildKit (heredocs supported without a `# syntax` directive) pulls it daemon-side on the host network.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  planLabImageBuild,
  validateLabDockerfileForAirgappedBuild,
} from '../src/server/runtime/lab/lab-build-executor.ts'
import { stageSanitizedRepo } from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'

const publicDns = async (_host: string): Promise<string[]> => ['93.184.216.34']

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Engine fake: `onbuildRef` declares one inherited trigger; every other base is local with none. */
function engineWithOnBuild(onbuildRef: string, inspected: string[]) {
  return async (argv: string[]): Promise<string> => {
    if (!argv.includes('inspect')) return ''
    const ref = argv.at(-1) ?? ''
    inspected.push(ref)
    return ref === onbuildRef ? '["ADD http://10.0.0.7/payload /p"]\n' : 'null\n'
  }
}

async function plan(t: TestContext, dockerfile: string, onbuildRef: string, inspected: string[]) {
  const repo = scratch(t, 'kovo-heredoc-alias-repo-')
  writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  const contextDir = stageSanitizedRepo(
    repo,
    'kovo-heredoc-alias-ctx-',
    () => {},
    scratch(t, 'kovo-heredoc-alias-scratch-'),
  ).dir
  return planLabImageBuild({
    build: {
      dockerfile: join(contextDir, 'Dockerfile'),
      imageName: 'kovo-lab-img-heredoc:local',
      contextDir,
      runId: 'run-heredoc-alias',
    },
    resolveHost: publicDns,
    docker: engineWithOnBuild(onbuildRef, inspected),
    signal: AbortSignal.timeout(3_000),
  })
}

test('a heredoc body FROM line cannot declare an alias that exempts a private-IP registry base', () => {
  const smuggled = [
    'FROM alpine',
    'RUN <<EOF',
    'FROM alpine AS 10.0.0.5:5000/img',
    'EOF',
    'FROM 10.0.0.5:5000/img',
    '',
  ].join('\n')
  const rules = validateLabDockerfileForAirgappedBuild(smuggled).map(v => `${v.line}:${v.rule}`)
  assert.ok(
    rules.includes('5:non_public_registry'),
    `private-IP base after a heredoc alias must be refused; got [${rules.join(', ')}]`,
  )
})

test('clean twins: a heredoc without stage text is admitted, and a real stage alias still exempts', () => {
  const heredocOnly = ['FROM alpine', 'RUN <<EOF', 'echo hello', 'EOF', 'FROM alpine', ''].join(
    '\n',
  )
  assert.deepEqual(validateLabDockerfileForAirgappedBuild(heredocOnly), [])
  const realStage = ['FROM alpine AS builder', 'RUN true', 'FROM builder', ''].join('\n')
  assert.deepEqual(validateLabDockerfileForAirgappedBuild(realStage), [])
})

test('a heredoc body FROM line cannot hide an ONBUILD-carrying base from the inspect veto', async t => {
  const inspectedSmuggled: string[] = []
  const smuggled = [
    'FROM alpine',
    'RUN <<EOF',
    'FROM alpine AS node:24-slim',
    'EOF',
    'FROM node:24-slim',
    '',
  ].join('\n')
  await assert.rejects(
    plan(t, smuggled, 'node:24-slim', inspectedSmuggled),
    /ONBUILD trigger/,
    'the base named after a heredoc alias must still be inspected and vetoed',
  )
})

test('clean twin: the same ONBUILD base without heredoc text is vetoed, and a trigger-free plan is admitted', async t => {
  const inspected: string[] = []
  await assert.rejects(
    plan(t, 'FROM alpine\nRUN true\nFROM node:24-slim\n', 'node:24-slim', inspected),
    /ONBUILD trigger/,
  )
  assert.ok(inspected.includes('node:24-slim'))
  const clean: string[] = []
  const argv = await plan(t, 'FROM alpine\nRUN <<EOF\necho ok\nEOF\n', 'node:24-slim', clean)
  assert.ok(argv.includes('build'))
  assert.deepEqual(clean, ['alpine'])
})

const rulesOf = (lines: readonly string[]) =>
  validateLabDockerfileForAirgappedBuild(`${lines.join('\n')}\n`).map(v => `${v.line}:${v.rule}`)

test('heredoc variants (<<-, quoted names, fd prefix, several per line, COPY, ONBUILD) never declare aliases', () => {
  const tail = ['FROM 10.0.0.5:5000/img']
  const cases: ReadonlyArray<readonly string[]> = [
    ['FROM alpine', 'RUN <<-EOF', '\tFROM alpine AS 10.0.0.5:5000/img', '\tEOF'],
    ['FROM alpine', "RUN <<'EOF' sh", 'FROM alpine AS 10.0.0.5:5000/img', 'EOF'],
    ['FROM alpine', 'RUN 3<<"END" cat', 'FROM alpine AS 10.0.0.5:5000/img', 'END'],
    ['FROM alpine', 'RUN <<A cat - <<B', 'x', 'A', 'FROM alpine AS 10.0.0.5:5000/img', 'B'],
    ['FROM alpine', 'COPY <<EOF /etc/x', 'FROM alpine AS 10.0.0.5:5000/img', 'EOF'],
    ['FROM alpine', 'ONBUILD RUN <<EOF', 'FROM alpine AS 10.0.0.5:5000/img', 'EOF'],
    ['FROM alpine', 'RUN --network=none \\', '  <<EOF', 'FROM alpine AS 10.0.0.5:5000/img', 'EOF'],
  ]
  for (const head of cases) {
    const rules = rulesOf([...head, ...tail])
    assert.deepEqual(rules, [`${head.length + 1}:non_public_registry`], head.join(' | '))
  }
})

test('a heredoc lexer mismatch can only over-reject: body lines are still scanned as instructions', () => {
  const body = ['FROM alpine', 'RUN <<EOF', 'ADD http://10.0.0.7/x /x', 'EOF']
  assert.deepEqual(rulesOf(body), ['3:remote_add_source'])
  // `${X:-a <<EOF }` is one expansion word to BuildKit (no heredoc), so the "body" is real instructions.
  const mismatch = ['FROM alpine', 'RUN echo ${X:-a <<EOF }', 'ADD http://10.0.0.7/x /x', 'EOF']
  assert.deepEqual(rulesOf(mismatch), ['3:remote_add_source'])
  assert.deepEqual(rulesOf(['FROM alpine', 'RUN ["sh", "-c", "cat <<EOF"]']), [])
})

test('heredoc text the scanner cannot delimit exactly fails closed as unparseable_heredoc', () => {
  const cases: ReadonlyArray<readonly string[]> = [
    ['FROM alpine', 'RUN <<EOF', 'FROM alpine AS builder'],
    ['FROM alpine', 'RUN echo "a <<EOF b"', 'FROM alpine AS builder', 'EOF'],
    ['FROM alpine', 'RUN $X<<EOF', 'FROM alpine AS builder', 'EOF'],
    ['FROM alpine', 'RUN cat <<EOF;', 'EOF;'],
    ['FROM alpine', 'RUN cat <<"E O F"', 'E O F'],
    ['FROM alpine', 'RUN cat <<< hi'],
    ['FROM alpine', 'RUN <<EOF', 'EOF ', 'EOF'],
    ['FROM alpine', 'RUN <<EOF', '\tEOF', 'EOF'],
    ['FROM alpine', "RUN echo 'unterminated <<EOF"],
  ]
  for (const lines of cases) {
    assert.deepEqual(rulesOf(lines), ['2:unparseable_heredoc'], lines.join(' | '))
  }
})
