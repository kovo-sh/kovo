/**
 * `missing_authentication` over polyglot controllers shares the TS identity verdict (no framework guard-label
 * vocabulary): an unguarded Go mutation whose sibling mutations carry identity guards binds; the clean twin with every
 * mutation guarded binds nothing. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const FILE = 'internal/api/notes.go'
const SRC = [
  'package api',
  'func CreateNote(c *gin.Context) {',
  '\tdb.Exec("INSERT INTO notes(body) VALUES (?)", c.PostForm("body"))',
  '}',
  'func UpdateNote(c *gin.Context) {',
  '\tdb.Exec("UPDATE notes SET body = ? WHERE id = ?", c.PostForm("body"), c.Param("id"))',
  '}',
  'func DeleteNote(c *gin.Context) {',
  '\tdb.Exec("DELETE FROM notes WHERE id = ?", c.Param("id"))',
  '}',
]
const rec = (
  method: string,
  pathTemplate: string,
  line: number,
  guardChain: readonly string[],
): RouteGuardIRRecord => ({
  opKey: `http:${method} ${pathTemplate}`,
  protocol: 'http',
  framework: 'gin',
  method,
  pathTemplate,
  sourceFile: FILE,
  line,
  mountChain: [],
  guardChain,
  paramSlots: [],
  handler: { file: FILE, line },
  provenance: 'proven',
  confidence: 1,
})
function missingAuth(createGuards: readonly string[]): string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-auth-'))
  roots.push(root)
  mkdirSync(dirname(join(root, FILE)), { recursive: true })
  writeFileSync(join(root, FILE), `${SRC.join('\n')}\n`)
  const routeIr = [
    rec('POST', '/api/notes', 2, createGuards),
    rec('PUT', '/api/notes/{id}', 5, ['RequireAuth']),
    rec('DELETE', '/api/notes/{id}', 8, ['RequireAuth']),
  ]
  return compileSinkHypotheses({ repoDir: root, routeIr })
    .hypotheses.filter(h => h.kind === 'missing_authentication')
    .map(h => `${h.entrypointKind} ${h.file}:${h.line}`)
}

describe('missing_authentication: polyglot identity verdict', () => {
  it('binds an unguarded Go mutation beside identity-guarded siblings', () => {
    assert.deepEqual(missingAuth([]), [`polyglot_controller ${FILE}:2`])
  })
  it('clean twin: every sibling mutation guarded binds nothing', () => {
    assert.deepEqual(missingAuth(['RequireAuth']), [])
  })
})
