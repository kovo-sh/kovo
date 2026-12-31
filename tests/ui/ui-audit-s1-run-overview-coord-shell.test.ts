/**
 * The run page says what current Kovo does: agent names on the board, Mapping / Testing / Review phases, requests the
 * policy allowed and denied apart, no rounds, no planner, and no error box for a long but healthy event history.
 * Pure helpers and the real board store first, then the rendered pages (harness: tests/helpers/run-workbench-harness.ts).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { Page } from '@playwright/test'
import { defaultScanGoal } from '../../scripts/lib/cli-scan-goal.ts'
import { parseBoardMarkdown } from '../../src/components/run/board-markdown.ts'
import {
  boardAgents,
  matchesBoardFilter,
  readBoardPost,
} from '../../src/components/run/board-post.ts'
import { historyBackfillNotice } from '../../src/components/run/history-backfill.ts'
import { PHASE_LABEL } from '../../src/components/run/meta.ts'
import type { QueueItem } from '../../src/components/run/model.ts'
import { policyDecisionOf } from '../../src/components/run/policy-decision.ts'
import { phaseNames, RUN_PHASES, runPhaseOf } from '../../src/components/run-state.ts'
import { kovoInstallKind } from '../../src/server/app/update-check.ts'
import type { RuntimeSourceLead } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { bindSwarmLeadPersistence } from '../../src/server/engine/live-adapters.ts'
import { Store } from '../../src/server/store.ts'
import { runTitleOf } from '../../tools/run-viewer/ui/run-title.ts'
import {
  CI_MULT,
  COMBOS,
  comboName,
  geometryOffenders,
  useRunWorkbenchHarness,
} from '../helpers/run-workbench-harness.ts'

const ORIGIN = 'https://app-a.example.test'

function storedPosts(t: TestContext, leads: readonly RuntimeSourceLead[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-board-post-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Read board posts.', sourceMode: 'public' },
    ...{ capabilityTier: 2, budgetUsd: 5, budgetRequests: 200, maxRpsPerOrigin: 30 },
    ...{ workerConcurrency: 2, workerMaxTurns: 20 },
  })
  const persist = bindSwarmLeadPersistence(store, store.run(runId), [])
  for (const lead of leads) persist(lead)
  return store.listBoardMessages(runId, {})
}

const facts = {
  ...{ targetArea: null, origin: null, route: null, routePath: null, oracle: null },
}
const LEADS: readonly RuntimeSourceLead[] = [
  {
    ...{ ...facts, source: 'board_lead', boardSeq: 1, attachedFrom: null },
    ...{ workerId: 'coordinator', mode: 'root', area: 'src/api', targetArea: 'src/<orders>' },
    text: 'The literal `&lt;b>` & "quotes" survive',
  },
  {
    ...{ ...facts, source: 'final_reply', workerId: 'w10', mode: 'child', area: 'src/[id]' },
    text: '## Result\n- **no** issue',
  },
  { ...facts, source: 'wire_fact', workerId: 'w2', mode: 'child', area: 'src/api', text: 'a' },
  { ...facts, source: 'refused_write', workerId: 'w2', mode: 'child', area: 'src/api', text: 'b' },
]

describe('board posts', () => {
  it('read the agent, its area and the decoded text out of every kind of stored post', t => {
    const posts = storedPosts(t, LEADS)
    assert.deepEqual(posts.map(readBoardPost), [
      {
        ...{ kind: 'agent', name: 'Root', label: 'Lead', area: 'src/api -> src/<orders>' },
        text: LEADS[0]!.text,
      },
      {
        ...{ kind: 'agent', name: 'w10', label: 'Final reply', area: 'src/[id]' },
        text: LEADS[1]!.text,
      },
      { kind: 'agent', name: 'w2', label: 'Wire fact', area: 'src/api', text: 'a' },
      { kind: 'agent', name: 'w2', label: 'Refused write', area: 'src/api', text: 'b' },
    ])
    assert.deepEqual(boardAgents(posts), [
      { name: 'Root', posts: 1 },
      { name: 'w2', posts: 2 },
      { name: 'w10', posts: 1 },
    ])
    const count = (f: Parameters<typeof matchesBoardFilter>[1]) =>
      posts.filter(m => matchesBoardFilter(m, f)).length
    assert.deepEqual([count('all'), count('leads'), count('blockers'), count('@w2')], [4, 1, 0, 2])
  })

  it('take a tag only from the system, and leave other posts as written', () => {
    const body = '[final_reply w1 (child) @ src/api]\n&lt;b&gt;'
    const post = { authorHandle: 'operator', authorRole: 'operator', kind: 'note', mentions: [] }
    assert.deepEqual(readBoardPost({ ...post, body }), {
      ...{ kind: 'member', name: 'operator', text: body },
    })
    const system = { ...post, authorHandle: 'system', authorRole: 'system', kind: 'lead' }
    assert.equal(readBoardPost({ ...system, body: 'plain' }).name, 'Kovo')
    const old = { ...post, authorHandle: 'bola', authorRole: 'specialist', kind: 'lead', body: 'x' }
    assert.deepEqual(boardAgents([old]), [{ name: 'bola', posts: 1 }])
  })

  it('format the Markdown agents write, and keep the text of an unclosed fence', () => {
    const text = (s: string) => ({ kind: 'text', text: s })
    assert.deepEqual(parseBoardMarkdown('# Head\none\ntwo `c`\n\n- **b** x\n2. y\n```\n- raw'), [
      { kind: 'heading', inline: [text('Head')] },
      { kind: 'paragraph', inline: [text('one\ntwo '), { kind: 'code', text: 'c' }] },
      {
        ...{ kind: 'item', marker: '•', depth: 0 },
        inline: [{ kind: 'strong', text: 'b' }, text(' x')],
      },
      { kind: 'item', marker: '2.', depth: 0, inline: [text('y')] },
      { kind: 'code', text: '- raw' },
    ])
    assert.deepEqual(parseBoardMarkdown('snake_case 2 * 3 * 4'), [
      { kind: 'paragraph', inline: [text('snake_case 2 * 3 * 4')] },
    ])
  })
})

describe('run vocabulary', () => {
  it('names the phases Scope, Mapping, Testing, Review, Report', () => {
    assert.deepEqual(
      RUN_PHASES.map(p => p.label),
      ['Scope', 'Mapping', 'Testing', 'Review', 'Report'],
    )
    for (const phase of ['threat_model', 'investigation', 'verification'] as const) {
      assert.equal(phaseNames[phase], runPhaseOf(phase).label)
      assert.equal(PHASE_LABEL[phase], runPhaseOf(phase).label)
    }
  })

  it('a default scan goal names the scan mode, and the run viewer titles it by app and target', () => {
    const none = { mountedRepos: [], diff: null }
    const goals = ([0, 1, 2, 3] as const).map(tier =>
      defaultScanGoal({ tier, origins: [ORIGIN], ...none }),
    )
    assert.deepEqual(goals, [
      `Offline Review of ${ORIGIN}.`,
      `Passive Scan of ${ORIGIN}.`,
      `Passive Scan of ${ORIGIN}.`,
      `Supervised Scan of ${ORIGIN}.`,
    ])
    const full = defaultScanGoal({
      ...{ tier: 3, origins: [ORIGIN], mountedRepos: ['app-a'] },
      diff: { base: 'main', changedFiles: ['src/a.ts', 'src/b.ts'] },
    })
    assert.equal(
      full,
      `Supervised Scan of ${ORIGIN} with mounted repos: app-a. PR-diff mode (main...HEAD): ` +
        'prioritize changed files and their callers: src/a.ts, src/b.ts.',
    )
    const title = { title: `app-a · ${ORIGIN}`, permissionLevel: null }
    for (const name of [...goals, full]) assert.deepEqual(runTitleOf({ name, app: 'app-a' }), title)
    const sources = defaultScanGoal({ tier: 0, origins: [], ...none })
    assert.equal(
      runTitleOf({ name: sources, app: 'app-a' }).title,
      'app-a · mounted source repositories',
    )
  })

  it('splits what the policy allowed from what it denied', () => {
    const of = (status: string, decidedBy: string | null) =>
      policyDecisionOf({ kind: 'approval', ap: { status, decidedBy } } as unknown as QueueItem)
    assert.equal(of('approved', 'auto-yolo'), 'allowed')
    assert.equal(of('denied', 'auto-review:local-lab'), 'denied')
    assert.equal(of('expired', 'auto-review:rule'), null)
    assert.equal(of('denied', 'operator'), null)
    assert.equal(of('pending', null), null)
  })

  it('a long history is no error, but a history that did not load is', () => {
    const end = { targetCursor: 2764, reachedId: 2764, delivered: 2000, truncated: 764 }
    assert.equal(historyBackfillNotice({ ...end, status: 'complete' }), null)
    assert.match(historyBackfillNotice({ ...end, status: 'failed' }) ?? '', /could not be loaded/)
    assert.match(historyBackfillNotice({ ...end, status: 'timeout' }) ?? '', /stopped at #2764/)
  })

  it('Compose alone runs the `latest` worker image; the CLI pins a tag', () => {
    const image = (tag: string) => ({ KOVO_WORKER_IMAGE: `ghcr.io/kovo-sh/kovo-worker:${tag}` })
    assert.equal(kovoInstallKind(image('latest')), 'compose')
    assert.equal(kovoInstallKind(image('v1.2.3')), 'cli')
    assert.equal(kovoInstallKind({}), 'cli')
  })
})

describe('rendered run page', () => {
  const h = useRunWorkbenchHarness()
  const EVENTS = 2_100
  let extra = false

  function seedExtra(runId: string): void {
    if (extra) return
    extra = true
    const at = Date.now() - 3_600_000
    h.withDb(db => {
      const post = db.prepare(
        `INSERT INTO board_messages (id, run_id, seq, author_handle, author_role, kind, mentions, body,
           ref_fact_ids, ref_exchange_ids, ref_finding_ids, ref_step_id, ref_approval_id, reply_to_seq,
           scope_revision, goal_revision, source_origins, tainted, created_at)
         VALUES (?, ?, ?, 'system', 'system', 'lead', '[]', ?, '[]', '[]', '[]', NULL, NULL, NULL, 1, 1, '[]', 0, ?)`,
      )
      const bodies = [
        '[board_lead coordinator (root) @ src/api -&gt; src/orders]\n`GET /orders/:id` reads by id.',
        `[final_reply w1 (child) @ src/orders]\n## Result\n- **No** owner check in \`orders.ts\`\n- ${'long_path/'.repeat(30)}`,
        '[final_reply w2 (child) @ src/users]\nNothing found.',
      ]
      bodies.forEach((body, i) => post.run(`audit-post-${i}`, runId, 1000 + i, body, at + i * 1000))
      const approval = db.prepare(
        `INSERT INTO approval_requests (id, run_id, assignment_id, scope_revision, origin, method, path_and_query,
           rationale, request_preview, status, decided_by, decided_at, expires_at, created_at)
         VALUES (?, ?, 'w-0', 1, 'https://app.acme-cloud.example', 'POST', ?, 'r', 'p', ?, ?, ?, ?, ?)`,
      )
      const rows = [
        ['approved', 'auto-yolo'],
        ['denied', 'auto-review:local-lab'],
        ['denied', 'auto-review:local-lab'],
      ] as const
      rows.forEach(([status, by], i) =>
        approval.run(`audit-ap-${i}`, runId, `/api/items/${i}`, status, by, at, at + 60_000, at),
      )
      const { workspace_id } = db
        .prepare('SELECT workspace_id FROM runs WHERE id = ?')
        .get(runId) as { workspace_id: string }
      const event = db.prepare(
        "INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES (?, ?, 'chain_step.added', ?, '{}', ?)",
      )
      db.exec('BEGIN')
      for (let i = 0; i < EVENTS; i += 1) event.run(workspace_id, runId, `Step ${i}`, at + i)
      db.exec('COMMIT')
    })
  }

  const shots = process.env.KOVO_UI_SHOTS_DIR ?? ''
  async function shoot(page: Page, name: string): Promise<void> {
    if (!shots) return
    mkdirSync(shots, { recursive: true })
    await page.screenshot({ path: join(shots, `${name}.png`) })
  }

  for (const combo of COMBOS.filter(c => c.width >= 1280 && !c.reduced)) {
    it(
      `overview, queue, activity and board at ${comboName(combo)}`,
      { timeout: 240_000 * CI_MULT },
      async t => {
        const { seeded } = h
        if (h.skip || !seeded) return t.skip(h.skip ?? 'not seeded')
        seedExtra(seeded.runId)
        const visit = async (view: string, check: (page: Page) => Promise<void>) => {
          const { page, ctx } = await h.open(combo, `/runs/${seeded.runId}?view=${view}`)
          try {
            await check(page)
            assert.deepEqual(await geometryOffenders(page, false), [], view)
            assert.equal(await page.getByTestId('run-error-banner').count(), 0, 'no error box')
            await shoot(page, `audit-${view}__${comboName(combo)}`)
          } finally {
            await ctx.close()
          }
        }

        await visit('overview', async page => {
          const text = await page.locator('body').innerText()
          assert.doesNotMatch(text, /\bRound\b|Tier 3|Threat model|@specialist|@broker|@canary/)
          // The run line hides low-priority items on narrow screens: read the item itself.
          assert.match(
            (await page.locator('[data-kpi="phase"]').textContent()) ?? '',
            /3\/5\s*Testing/,
          )
          const board = page.getByTestId('board-pane')
          assert.deepEqual(await board.locator('[data-board-author]').allInnerTexts(), [
            ...['Root', 'w1', 'w2'],
          ])
          const timeline = await page.getByTestId('board-timeline').innerText()
          assert.doesNotMatch(timeline, /final_reply|\(child\)|\*\*|##|&gt;/)
          const long = page.locator('[data-seq="1001"]')
          const height = async () => (await long.boundingBox())!.height
          const folded = await height()
          await long.getByRole('button', { name: 'Show more' }).click()
          assert.ok((await height()) > folded + 19, 'a long post starts folded')
          assert.equal(await page.getByLabel('Ask about this run').count(), 1)
          assert.equal(await board.getByRole('button', { name: 'Blockers' }).count(), 0)
          await board.getByRole('button', { name: 'Agents (3)' }).click()
          await page.locator('[data-agent="w1"]').click()
          assert.deepEqual(await board.locator('[data-board-author]').allInnerTexts(), ['w1'])
        })

        await visit('queue', async page => {
          const done = page.locator('[data-policy-group]')
          if (!(await done.count())) await page.getByText('Done', { exact: true }).first().click()
          await done.first().waitFor({ state: 'visible' })
          const group = (d: string) => page.locator(`[data-policy-group="${d}"]`)
          assert.match(await group('allowed').innerText(), /^Allowed by policy\s*1/)
          assert.match(await group('denied').innerText(), /^Denied by policy\s*2/)
          assert.equal(await group('denied').locator('[data-id]').count(), 2)
        })

        await visit('activity', async page => {
          const line = page.locator('[data-activity-truncated]')
          await line.waitFor({ state: 'visible' })
          assert.match(await line.innerText(), /^\d+ older events not loaded/)
          assert.equal(await page.getByRole('tab', { name: /Planner/ }).count(), 0)
        })
      },
    )
  }

  it('no page errors', t => {
    if (h.skip) return t.skip(h.skip)
    assert.deepEqual(h.pageErrors, [])
  })
})
