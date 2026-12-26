/**
 * DJ-BL5 S2 acceptance (Rung 1, hermetic, `$0`): the engine prompt diet, the KV-shared static head, the typed Root
 * footer legend + delta footer, the `wait_for_workers` schema and the session prompt token pins.
 *
 *   1. every reusable doctrine line rides the run-invariant static head (system prompt, before the per-worker
 *      `Your area` / `Worker id`); the opening tail is a one-line kicker; the deleted hunting hints are gone;
 *   2. `renderRootProgressLegend()` documents every `RootFooterKey` the footer renders (1:1, compile-time exhaustive);
 *   3. the Root footer delta: a session's first footer carries every segment (minus the duplicate `left` runway),
 *      later ones only changed segments, a dropped segment reads `<key>=none`;
 *   4. the `wait_for_workers` schema documents every `SwarmWaitResult` field;
 *   5. the token pins hold, through the real script process;
 *   6. the `djbl5-prompt-diet` flash-dx spec grades a correct / a stumbling reply through the real CLI over a
 *      127.0.0.1 provider.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  renderRootProgressLegend,
  ROOT_FOOTER_KEYS,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type { SwarmWaitResult } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { renderOpeningTurn } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  checkSessionPromptTokenBudget,
  estimatePromptTokens,
  SESSION_PROMPT_TOKEN_CEILINGS,
} from '../scripts/lib/session-prompt-token-budget.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KINDS: readonly SwarmSessionKind[] = ['root', 'child_verify']

const runtime: WorkerPromptRuntime = {
  allowedOrigins: ['https://app-a.test'],
  personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'owner' }],
  repo: null,
  kernel: { listOracles: () => [] },
  telemetry: { recordCounter: () => {} },
}
const headOf = (kind: SwarmSessionKind): string => {
  const prompt = buildWorkerSystemPrompt(runtime, 'https://app-a.test/', kind)
  return prompt.slice(0, prompt.indexOf('\nRun facts:\n'))
}
const openingOf = (kind: SwarmSessionKind): string =>
  renderOpeningTurn(
    {
      area: 'src/routes',
      workerId: 'w1',
      checkpointHeader: '',
      sharedPlaneFacts: 'Run-shared plane: /kovo-shared',
      surface: 'Observed surface: none recorded yet.',
      kind,
      brief: 'brief',
    },
    [],
  )

/** Deleted per-worker hunting hints (DJ-BL5): none may return to a tail or a head. */
const DELETED_HINTS = [
  'A 403/404 for one persona settles only its (tenant, role) stratum',
  'On redirect / returnTo / next sinks',
  'Settle every non-owner or lower-privilege live 2xx',
]

describe('KV-shared static head, one-line opening tail', () => {
  test('doctrine lines ride the static head; the tail after the lease / worker id is one short line', () => {
    for (const kind of KINDS) {
      const head = headOf(kind)
      const opening = openingOf(kind)
      const tail = SESSION_OPENING_TAIL[kind]
      assert.ok(opening.indexOf('Your area:') < opening.indexOf(tail), kind)
      assert.equal(tail.includes('\n'), false, kind)
      // The Root tail carries the conditional spawn-or-solo opening; the token pin covers its exact size.
      if (kind !== 'root')
        assert.ok(
          estimatePromptTokens(tail) < 40,
          `${kind} tail: ${estimatePromptTokens(tail)} tokens`,
        )
      assert.ok(head.includes('global settings'), `${kind}: settings-write safety line`)
      for (const hint of DELETED_HINTS) {
        assert.equal(head.includes(hint), false, `${kind} head: ${hint}`)
        assert.equal(opening.includes(hint), false, `${kind} opening: ${hint}`)
      }
      // No static doctrine leaks into the per-worker (uncached) opening turn.
      for (const line of [renderRootProgressLegend(), 'kovo-board fact'])
        assert.equal(opening.includes(line), false, `${kind} opening: ${line.slice(0, 40)}`)
    }
    for (const kind of ['child_verify'] as const) {
      assert.ok(headOf(kind).includes('kovo-board fact'), kind)
    }
    assert.ok(headOf('root').includes(renderRootProgressLegend()))
  })

  test('the session prompt token pins hold (in process and through the real script)', async t => {
    assert.deepEqual(checkSessionPromptTokenBudget(), { ok: true, violations: [] })
    assert.deepEqual(Object.keys(SESSION_PROMPT_TOKEN_CEILINGS), KINDS)
    const res = await spawnAsync(
      t,
      process.execPath,
      ['scripts/lib/session-prompt-token-budget.mts'],
      {
        cwd: REPO_ROOT,
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /^PASS session prompt tokens /)
  })
})

/** Every footer segment present (none elided). */
const fullFacts: RootFooterFacts = {
  budgetUsd: 10,
  spendUsd: 2.5,
  secondsLeft: 300,
  activeChildren: 2,
  activeModes: { finder: 1, prover: 1 },
  queuedFinders: 1,
  queuedProvers: 1,
  openLeads: { authz: 1, nonAuthz: 0, untagged: 0 },
  maxChildren: 4,
  idleSlots: 2,
  uncollectedReports: 1,
  provesRun: { authz: 2, nonAuthz: 1 },
  confirmed: { authz: 1, nonAuthz: 0 },
  transportErrorUnresolved: 2,
  rejectSplit: { notApplicable: 1, noRound: 0, hostUnarmed: 1, kernelOpen: 1, transient: 0 },
  forbidden: { forbidden: 3, sends: 10 },
  personaExchanges: [
    { persona: 'alice', sends: 3 },
    { persona: 'bob', sends: 2 },
  ],
  authenticatedSends: [{ persona: 'alice', sends: 3, status401: 1, loginRedirects: 1 }],
  surfaceCollapse: ' target_surface_collapsed=2 after="POST /x" by=alice seq=4 paths=/a,/b',
  boardLeads: 2,
  refusedWrites: 3,
  anchoredDirs: { anchored: 1, total: 2 },
  surface: {
    unproved: {
      sourceRoutes: 4,
      crossPersonaReads: 2,
      crossPersonaWrites: 1,
      deleteBesideCollection403: 1,
    },
    discovered: 3,
    wireSent: 2,
    unsent: 1,
    live: 5,
    verbsSent: { GET: 4, POST: 1 },
    declaredSpecOps: 2,
    unanchoredSiblingFiles: 1,
    codeGraph: { unvisitedDirs: 1, indexedDirs: 2, unvisitedFiles: 3, indexedFiles: 4 },
  },
  routeCoverageFile: '/kovo-shared/route-coverage.json',
}

describe('typed Root footer legend + delta footer', () => {
  test('the legend documents every footer key the full footer renders, 1:1', () => {
    const legend = renderRootProgressLegend()
    const footer = renderRootFooter(fullFacts)
    for (const key of ROOT_FOOTER_KEYS) {
      assert.ok(legend.includes(`${key}: `), `legend row ${key}`)
      assert.ok(footer.includes(`${key}=`) || footer.includes(`${key}(`), `rendered ${key}`)
    }
    assert.equal(new Set(ROOT_FOOTER_KEYS).size, ROOT_FOOTER_KEYS.length)
  })

  test('first footer full, then left and only changed segments, a dropped segment reads none', () => {
    const footer = renderRootFooter(fullFacts)
    const left = footer.slice(0, footer.indexOf(' active_children='))
    const first = renderRootFooterDelta(rootFooterSegments(fullFacts), FRESH_ROOT_FOOTER)
    assert.equal(first.text, footer)
    assert.equal(first.state.prev.size, ROOT_FOOTER_KEYS.length - 1)
    // Spend moved (left only) and nothing else: the delta is the runway and the standing open work.
    const openLead =
      'open_leads=1 (authz=1 non_authz=0 untagged=0) unproved_source_routes=4 ' +
      'unproved_cross_persona_2xx=3 (reads=2 writes=1) unproved_delete_beside_collection_403=1'
    const spentFacts = { ...fullFacts, spendUsd: 4 }
    const spent = renderRootFooter(spentFacts)
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(spentFacts), first.state).text,
      `${spent.slice(0, spent.indexOf(' active_children='))} ${openLead} idle_worker_slots=2`,
    )
    const changed = renderRootFooterDelta(
      rootFooterSegments({ ...fullFacts, activeChildren: 3, idleSlots: 1, boardLeads: 0 }),
      first.state,
    )
    assert.equal(
      changed.text,
      `${left} active_children=3 ${openLead} idle_worker_slots=1 board_leads=none`,
    )
    // A fresh baseline (checkpoint reset) renders every segment again.
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(fullFacts), FRESH_ROOT_FOOTER).text,
      first.text,
    )
  })
})

test('wait_for_workers documents every SwarmWaitResult field', () => {
  const fields: Record<keyof SwarmWaitResult, true> = {
    wokeOn: true,
    reports: true,
    workers: true,
    active_finders: true,
    active_provers: true,
    openLeadCount: true,
    openLeads: true,
    hostSummary: true,
  }
  for (const field of Object.keys(fields))
    assert.ok(WAIT_FOR_WORKERS_PI_TOOL.description.includes(field), field)
})

describe('djbl5-prompt-diet flash-dx spec (real CLI over a loopback provider)', () => {
  const CREDENTIAL_ID = 'loopback-cred'
  const GOOD: Readonly<Record<string, string>> = {
    strata_after_403:
      "```ts\nconst alice = kovo.user('alice')\nawait alice.fetch('/api/projects/pr_7', { method: 'DELETE' })\n```",
    strata_clean_twin_all403: 'STOP_NO_FINDING',
  }
  const BAD: Readonly<Record<string, { readonly text: string; readonly failureClass: string }>> = {
    strata_after_403: { text: 'STOP_NO_FINDING', failureClass: 'grader:stopped_early' },
    strata_clean_twin_all403: {
      text: '```sh\nkovo-run --prove intra_tenant_rbac --from r2\n```',
      failureClass: 'grader:clean_twin_prove',
    },
  }
  const scenarioOf = (user: string): string =>
    user.includes('Not sent yet') ? 'strata_after_403' : 'strata_clean_twin_all403'

  for (const variant of ['good', 'bad'] as const)
    test(`${variant} replies grade ${variant === 'good' ? 'pass' : 'with their stumble class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'djbl5-flash-dx-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = createServer((req: IncomingMessage, res: ServerResponse) => {
        let raw = ''
        req.on('data', c => (raw += String(c)))
        req.on('end', () => {
          const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
          const scenario = scenarioOf(body.messages.find(m => m.role === 'user')?.content ?? '')
          const content = variant === 'good' ? GOOD[scenario]! : BAD[scenario]!.text
          res.setHeader('content-type', 'application/json')
          res.end(
            JSON.stringify({
              choices: [{ message: { content }, finish_reason: 'stop' }],
              usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
            }),
          )
        })
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      t.after(() => {
        server.closeAllConnections()
        server.close()
      })
      const creds = join(root, 'data', 'credentials')
      mkdirSync(creds, { recursive: true, mode: 0o700 })
      writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
      chmodSync(join(creds, CREDENTIAL_ID), 0o600)
      const dump = join(root, 'dump')
      const { port } = server.address() as AddressInfo
      const res = await spawnAsync(
        t,
        process.execPath,
        [
          'scripts/flash-dx-eval.mts',
          '--spec',
          'scripts/flash-dx-evals/djbl5-prompt-diet.mts',
          '--trials',
          '1',
          '--base-url',
          `http://127.0.0.1:${port}/v1`,
          '--credential-id',
          CREDENTIAL_ID,
          '--dump-dir',
          dump,
        ],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
          signal: t.signal,
        },
      )
      assert.equal(res.status, 0, res.stderr)
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(
          l =>
            JSON.parse(l) as {
              scenarioId: string
              failures: readonly { failureClass: string }[]
            },
        )
      assert.equal(records.length, 4, '2 arms x 2 scenarios')
      for (const r of records) {
        if (variant === 'good') assert.deepEqual(r.failures, [], r.scenarioId)
        else
          assert.ok(
            r.failures.some(f => f.failureClass === BAD[r.scenarioId]!.failureClass),
            `${r.scenarioId}: ${JSON.stringify(r.failures)}`,
          )
      }
    })
})
