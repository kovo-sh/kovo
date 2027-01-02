/**
 * `scripts/check-kis-flips.mts --db-link-census` real-process contract: a DB bracket of small serial keys the kernel's
 * `actorLinked` guard links only by coincidence is counted under exactly the typing rules that unlink it, a genuine
 * actor membership stays linked under every rule, and a capture without signed `fkEdges` never credits a schema rule.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  ACTOR,
  bracketScenario,
  CANARY,
  owned,
  OWNER,
  PEER,
  reasonOf,
  row,
  settle,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const cli = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal })

/** The owner's record 3 in office 1; the peer's record 5 in office 9 (no cell of it collides). */
const recordOf = (id: string, office: string, more: Cells = {}): Cells => ({
  id: ['signed_int', id],
  office_id: ['signed_int', office],
  ...more,
})
const FK_EDGES = [
  { table: 'records', column: 'office_id', refTable: 'offices' },
  { table: 'members', column: 'office_id', refTable: 'offices' },
]
/** A serial-keyed read bracket whose record (key 3) and frontier are the case's own. */
const scenario = (more: Cells, o: BracketScenario): BracketScenario => {
  const target = recordOf('3', '1', { secret: ['text', CANARY], ...more })
  return {
    pk: '3',
    peerPk: '5',
    fkEdges: FK_EDGES,
    target: { sPre: target, sPost: target },
    peerCells: recordOf('5', '9'),
    ...o,
  }
}
/** Two actor-held rows of a table: distinct ids pin the inferred key column. */
const actorRow = (table: string, pk: string, cells: Cells) => row(table, pk, owned(ACTOR), cells)

const CASES: Readonly<Record<string, BracketScenario>> = {
  // A decimal `7.50` splits into the runs `7` and `50`, so it "names" the actor's row 7.
  decimal: scenario(
    { price: ['other', '7.50'] },
    { frontier: [actorRow('users', '7', { id: ['signed_int', '7'] })] },
  ),
  // `office_id = 1` references an office, never the actor's user row 1.
  foreign_key: scenario({}, { frontier: [actorRow('users', '1', { id: ['signed_int', '1'] })] }),
  // Record 3 and user 3 share a serial number: each row's own key "names" the other.
  serial_key: scenario({}, { frontier: [actorRow('users', '3', { id: ['signed_int', '3'] })] }),
  serial_key_unattested: scenario(
    {},
    { frontier: [actorRow('users', '3', { id: ['signed_int', '3'] })], fkEdges: undefined },
  ),
  // The actor really is a member of the record's office.
  real_membership: scenario(
    { reviewer: ['text', ACTOR.persona] },
    {
      frontier: [
        row('offices', '1', owned(OWNER), { id: ['signed_int', '1'] }),
        actorRow('members', '40', { id: ['signed_int', '40'], office_id: ['signed_int', '1'] }),
      ],
    },
  ),
  unlinked: scenario(
    {},
    { frontier: [row('users', '88', owned(PEER), { id: ['signed_int', '88'] })] },
  ),
}

interface Bracket {
  readonly source: string
  readonly state: string
  readonly kernelReject: string | null
  readonly unattestedTables?: readonly string[]
  readonly flipsUnder?: readonly string[]
  readonly remaining?: readonly { via: string; at: string; names: string }[]
}
interface Census {
  readonly totals: Record<string, unknown>
  readonly rules: readonly { rule: string; flips: number; stillLinked: number }[]
  readonly brackets: readonly Bracket[]
}

function capsuleDir(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'db-link-census-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const path = join(root, 'nested', 'cases.json')
  mkdirSync(dirname(path))
  const causalSealerPins = Object.entries(CASES).map(([id, o]) => ({
    id,
    request: bracketScenario(o).req,
  }))
  writeFileSync(path, JSON.stringify({ causalSealerPins }))
  writeFileSync(join(root, 'unrelated.json'), '{"kind":"other"}')
  return root
}

test('each rule is credited with exactly the coincidental links it removes', async t => {
  for (const id of ['decimal', 'foreign_key', 'serial_key', 'real_membership'])
    assert.equal(reasonOf(settle(CASES[id])), 'db_row_diff_actor_linked', id)
  const root = capsuleDir(t)
  const [json, glob, text, corpus] = await Promise.all([
    cli(t, ['--db-link-census', '--capsules', root, '--json']),
    cli(t, ['--db-link-census', '--capsules', join(root, '*', '*.json'), '--json']),
    cli(t, ['--db-link-census', '--capsules', root]),
    cli(t, ['--db-link-census', '--json']),
  ])
  for (const r of [json, glob, text, corpus]) assert.equal(r.status, 0, r.stderr)
  const census = JSON.parse(json.stdout) as Census
  const of = (id: string): Bracket => census.brackets.find(b => b.source.endsWith(`#${id}`))!
  assert.deepEqual(of('decimal').flipsUnder, [
    'scalar_exclusion',
    'all_three',
    'all_three_self_pk_everywhere',
  ])
  assert.deepEqual(of('foreign_key').flipsUnder, [
    'fk_key_domain',
    'all_three',
    'all_three_self_pk_everywhere',
  ])
  // The inbound-only rule leaves record 3's own key matching user 3 as an outbound edge, an actor key and a join.
  assert.deepEqual(of('serial_key').flipsUnder, [
    'self_pk_everywhere',
    'all_three_self_pk_everywhere',
  ])
  const serial = of('serial_key').remaining!.filter(r => r.at === 'records.id = 3')
  assert.deepEqual(
    serial.map(r => [r.via, r.names]),
    [
      ['actor_join', 'users.id = 3'],
      ['actor_key', 'users[3]'],
      ['outbound', 'users[3]'],
    ],
  )
  assert.deepEqual(of('serial_key').unattestedTables, [])
  assert.deepEqual(of('serial_key_unattested').unattestedTables, ['records', 'users'])
  assert.deepEqual(of('serial_key_unattested').flipsUnder, [])
  assert.deepEqual(of('real_membership').flipsUnder, [])
  assert.ok(of('real_membership').remaining!.some(r => r.at === 'members.office_id = 1'))
  // The record names the actor in a text cell: reported by digest, never by its captured value.
  const named = of('real_membership').remaining!.find(r => r.via === 'actor_identity')
  assert.ok(named?.at.startsWith('records.reviewer = sha256:'), JSON.stringify(named))
  for (const r of [json, text])
    for (const captured of [CANARY, `= ${ACTOR.persona}`]) assert.ok(!r.stdout.includes(captured))
  assert.equal(of('unlinked').state, 'not_linked')
  // Every census also counts the parity corpus's own brackets: the rest are the cases above.
  const pinned = JSON.parse(corpus.stdout) as Census
  const beyond = (k: string): number => Number(census.totals[k]) - Number(pinned.totals[k])
  assert.equal(beyond('linked'), 5)
  assert.equal(beyond('linkedSchemaIncomplete'), 1)
  for (const r of census.rules) assert.equal(r.flips + r.stillLinked, census.totals.linked, r.rule)

  assert.deepEqual((JSON.parse(glob.stdout) as Census).brackets, census.brackets)
  assert.ok(text.stdout.includes('  outbound records.id = 3 -> users[3]'), text.stdout)
  assert.ok(pinned.brackets.length > 0, 'the parity corpus records DB brackets')
})

test('misuse exits 2: a gate flag, a path matching nothing, --capsules alone', async t => {
  const runs = await Promise.all([
    cli(t, ['--db-link-census', '--fail-on-regression']),
    cli(t, ['--db-link-census', '--capsules', join(tmpdir(), 'no-such-capsule-*.json')]),
    cli(t, ['--capsules', tmpdir()]),
  ])
  assert.deepEqual(
    runs.map(r => r.status),
    [2, 2, 2],
  )
})
