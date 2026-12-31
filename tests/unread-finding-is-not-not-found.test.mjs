/**
 * A list of findings that Kovo could not read is never told to the agent as a finding that does not exist: the MCP tools say which
 * list, why, and what to do. "Not found" is said only when both lists were read.
 * The real MCP server and command run against a stand-in for the server's answers: no network, no Docker.
 */
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { createMcpServer } from '../packages/cli/src/mcp.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import * as wire from '../packages/cli/src/wire.mjs'

const KOVO = 'http://127.0.0.1:8000'
const TOKEN = 'a'.repeat(64)
const [RUN, OTHER_RUN] = ['1', '2'].map(n => `${n.repeat(8)}-1111-4111-8111-111111111111`)
const FINDING = 'judged-1'
const LIVE = 'Tier 2 — Live Verified'
const row = {
  ...{
    assessmentId: FINDING,
    method: 'GET',
    origin: 'http://127.0.0.1:4310',
    pathTemplate: '/notes/:id',
  },
  ...{
    vulnClass: 'bola',
    operationKey: 'GET /notes/:id',
    steelmanDefense: 'By design.',
    citedSpans: [],
  },
}
const listOf = (...judgedAssessments) => ({
  judgedAssessments,
  tierCounts: { tier3SourceEvidenced: 0 },
})
const answer = (status, text) => ({ status, text, headers: { 'content-type': 'application/json' } })

/** Each way the list of the second level fails, and the words of it that must reach the agent. */
const FAILURES = {
  'a time-out': {
    // What `httpRequest` rejects with.
    list: () => {
      throw new CliError(`Request to ${KOVO} timed out after 60s.`)
    },
    why: /timed out after 60s/,
  },
  'a server error': {
    list: () => ({ error: new Error('The database is locked.') }),
    why: /The database is locked\./,
  },
  'an older server': { list: undefined, why: /HTTP 404[\s\S]*match the CLI to the image tag/ },
  'an answer without a list': { list: () => ({ result: {} }), why: /The server gave no list\./ },
}

/** `list(runId)` answers for the second level; `runData` is what a run says of itself. */
function kovo({
  list,
  runData = { findings: [], reviewedLeads: { judged: 1 } },
  runs = [RUN],
  link = 'made',
}) {
  const handlers = {
    workspaceData: () => ({ result: { projects: [], recentRuns: runs.map(id => ({ id })) } }),
    runData: ({ runId }) => ({
      result: { run: { id: runId, status: 'complete', phase: 'report' }, ...runData },
    }),
    findingReproductionsAction: () => ({ result: [] }),
    listVerificationLeadsAction: list && (({ runId }) => list(runId)),
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const request = async (url, { body } = {}) => {
    const { pathname, searchParams } = new URL(url)
    if (pathname === '/_kovo/auth/pairing-link' && link === 'none')
      throw new CliError(`Request to ${KOVO} timed out after 10s.`)
    if (pathname === '/_kovo/auth/pairing-link')
      return answer(200, JSON.stringify({ url: `${KOVO}/?bootstrap=${TOKEN}`, expiresAt: null }))
    const handler = handlers[names.get(pathname.split('/').at(-1))]
    if (handler === undefined) return answer(404, 'Not Found')
    const { data } = wire.decodePayload(JSON.parse(searchParams.get('payload') ?? body))
    const said = handler(data)
    if (said.error)
      return answer(
        500,
        JSON.stringify(wire.encodePayload({ error: { message: said.error.message } }).t),
      )
    return answer(200, JSON.stringify(wire.encodePayload(said).t))
  }
  const homedir = join(tmpdir(), 'kovo-no-such-home')
  const given = { env: { KOVO_TOKEN: TOKEN }, homedir, cwd: homedir, request }
  const tool = async (name, args) => {
    const conn = { url: KOVO, origin: KOVO, token: TOKEN }
    const params = { name, arguments: args }
    const message = { jsonrpc: '2.0', id: 1, method: 'tools/call', params }
    const { result } = await createMcpServer({ ctx: createContext(given), conn }).handle(message)
    return { isError: result.isError === true, text: result.content[0].text }
  }
  const cli = async (...args) => {
    let said = ''
    const print = text => (said += text)
    await runCli([...args, '--url', KOVO], { ...given, stdout: print, stderr: print })
    return said
  }
  return { tool, cli }
}

/** The one address in it: a link that signs in, to the run, or to the start page for several. */
function hasOneLink(text, runs) {
  const page = runs.length === 1 ? `runs/${runs[0]}` : ''
  const links = text.match(new RegExp(`${KOVO}/[^\\s"]*`, 'g'))
  assert.deepEqual(links, [`${KOVO}/${page}?bootstrap=${TOKEN}`], text)
}

function saysUnread({ isError, text }, why, runs) {
  assert.equal(isError, true, text)
  assert.doesNotMatch(text, /not found in/, text)
  assert.ok(text.includes(LIVE) && text.includes('could not read'), text)
  assert.match(text, why)
  assert.match(text, /Try again/)
  for (const run of runs) assert.ok(text.includes(run), text)
  hasOneLink(text, runs)
}

for (const [name, { list, why }] of Object.entries(FAILURES)) {
  test(`${name}: the tools say that the list could not be read, why, and what to do`, async () => {
    const { tool, cli } = kovo({ list, runs: [RUN, OTHER_RUN] })
    saysUnread(await tool('kovo_get_finding', { findingId: FINDING, runId: RUN }), why, [RUN])
    saysUnread(await tool('kovo_get_finding', { findingId: FINDING }), why, [RUN, OTHER_RUN])
    saysUnread(await tool('kovo_verify_fix', { findingId: FINDING, runId: RUN }), why, [RUN])
    saysUnread(await tool('kovo_triage_finding', { findingId: FINDING, status: 'fixed' }), why, [
      RUN,
      OTHER_RUN,
    ])

    const listed = await tool('kovo_list_findings', { runId: RUN })
    assert.equal(listed.isError, false, 'the proved findings were read')
    assert.match(listed.text, why)
    hasOneLink(listed.text, [RUN])
    assert.match(await cli('runs', 'inspect', RUN), /Kovo could not read the list: /)
  })
}

test('when no link can be made, the advice names the command that makes one, and no bare address', async () => {
  const { tool } = kovo({ list: undefined, link: 'none' })
  const { text } = await tool('kovo_get_finding', { findingId: FINDING, runId: RUN })
  assert.ok(text.includes(`run \`kovo login --run ${RUN}\` for a link`), text)
  assert.match(text, /Request to Kovo timed out/)
  assert.ok(!text.includes(KOVO), text)
})

test('both lists were read: a finding in neither is not found', async () => {
  const { tool } = kovo({ list: () => ({ result: listOf(row) }) })
  const named = await tool('kovo_get_finding', { findingId: 'no-such', runId: RUN })
  assert.deepEqual(named, { isError: true, text: `Finding no-such was not found in run ${RUN}.` })
  const recent = await tool('kovo_get_finding', { findingId: 'no-such' })
  assert.equal(recent.text, 'Finding no-such was not found in the 15 most recent runs; pass runId.')
})

test('a run that counts none of the second level needs no list to say "not found"', async () => {
  const { tool } = kovo({
    list: undefined,
    runData: { findings: [], reviewedLeads: { judged: 0 } },
  })
  const { text } = await tool('kovo_get_finding', { findingId: FINDING, runId: RUN })
  assert.equal(text, `Finding ${FINDING} was not found in run ${RUN}.`)
})

test('one recent run cannot be read: a finding in the next one is still given, and a missing one names only that run', async () => {
  const list = run => (run === RUN ? { error: new Error('Busy.') } : { result: listOf(row) })
  const { tool } = kovo({ list, runs: [RUN, OTHER_RUN] })
  const found = await tool('kovo_get_finding', { findingId: FINDING })
  assert.equal(found.isError, false, found.text)
  assert.ok(found.text.includes(LIVE), found.text)
  const missing = await tool('kovo_get_finding', { findingId: 'no-such' })
  saysUnread(missing, /In 1 run\(s\).*Busy\./, [RUN])
  assert.ok(!missing.text.includes(OTHER_RUN), missing.text)
})

test('a run without its own list of findings reads as unread, not as a run with none', async () => {
  const { tool } = kovo({
    list: () => ({ result: listOf() }),
    runData: { reviewedLeads: { judged: 0 } },
  })
  for (const [name, args] of [
    ['kovo_get_finding', { findingId: 'proved-1', runId: RUN }],
    ['kovo_list_findings', { runId: RUN }],
  ]) {
    const { isError, text } = await tool(name, args)
    assert.equal(isError, true, text)
    assert.match(
      text,
      /could not read the list of Tier 1 — Proved findings: The server gave no list\./,
    )
    assert.doesNotMatch(text, /not found in|0 confirmed/)
  }
})
