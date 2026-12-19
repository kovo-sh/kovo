/**
 * pmr-8008dc9bb5d4 (R5 dual path): the worker attach session (`container start --attach --interactive <name>`) has
 * exactly one admitted spawner — the `WorkerBackendCore` default. The public `LinuxWorkerBackend` facade must not
 * inject its own copy, which would leave the core default unreachable beside a second implementation.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'

const SANDBOX_DIR = join(import.meta.dirname, '..', 'src', 'server', 'runtime', 'sandbox')
const ATTACH_PREFIX = ['container', 'start', '--attach']

function parse(file: string): ts.SourceFile {
  const path = join(SANDBOX_DIR, file)
  return ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
}

// Process spawners that hand back a live attach `ChildProcess` (the buffered one-shot `run()` goes through
// `DockerRunner` instead and is a different mechanism).
const SESSION_SPAWNERS = new Set(['spawnEngineArgv', 'spawn'])

function isAttachArgv(node: ts.Node): boolean {
  if (!ts.isArrayLiteralExpression(node)) return false
  const head = node.elements.slice(0, ATTACH_PREFIX.length)
  return (
    head.length === ATTACH_PREFIX.length &&
    head.every((el, i) => ts.isStringLiteralLike(el) && el.text === ATTACH_PREFIX[i])
  )
}

function attachArgvSites(source: ts.SourceFile): number {
  let count = 0
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      SESSION_SPAWNERS.has(node.expression.text) &&
      node.arguments.some(isAttachArgv)
    ) {
      count += 1
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return count
}

describe('worker attach-session spawner single path (pmr-8008dc9bb5d4)', () => {
  it('spawns the attach session in exactly one place: the WorkerBackendCore default', () => {
    const sites = readdirSync(SANDBOX_DIR)
      .filter(file => file.endsWith('.ts'))
      .map(file => ({ file, count: attachArgvSites(parse(file)) }))
      .filter(site => site.count > 0)
    assert.deepEqual(sites, [{ file: 'worker-backend-exec.ts', count: 1 }])
  })

  it('LinuxWorkerBackend forwards its input to the core without shadowing sessionSpawner', () => {
    const source = parse('worker-backend.ts')
    const offenders: string[] = []
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
        if (node.name.getText(source) === 'sessionSpawner') offenders.push(node.getText(source))
      }
      ts.forEachChild(node, visit)
    }
    visit(source)
    assert.deepEqual(offenders, [])
  })
})
