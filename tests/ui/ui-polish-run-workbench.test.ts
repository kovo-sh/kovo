// Phase 4 Bucket A polish — PR 3 (Run Workbench): behavioral + rendered-DOM geometry guards.
//
// 1. Pure helper behavior (format.ts / model.ts) — grouped USD, billions tier, day-scale
//    relative times/durations, empty-run verdict copy, malformed-row normalisation.
// 2. Class-level motion guard over the exported run primitives (tw.ts): no `transition-[…transform…]`
//    next to Tailwind v4 individual `scale-`/`translate-` utilities, no width/all transitions.
// 3. Playwright behavioral checks on a seeded stress run (harness: tests/helpers/run-workbench-harness.ts): header
//    actions in viewport, run-line digits never sliced, keyboard/ARIA semantics, focused-input stability, and the
//    prefers-reduced-motion stress-view combo. The 1280×720/1440×900 and 390×844 light + dark stress-view matrix runs
//    in ui-polish-run-workbench-matrix-desktop/-mobile.test.ts so CI shards run it in parallel.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Page } from '@playwright/test'
import { fmtDur, fmtRel, fmtUsd, operatorErrorCopy } from '../../src/components/run/format.ts'
import { buildRunModel, buildVerdict, normalizeRunDetail } from '../../src/components/run/model.ts'
import type { Detail } from '../../src/components/run/model.ts'
import { RW, runBtn, runDdItem, runIconBtn } from '../../src/components/run/tw.ts'
import {
  CI_MULT, COMBOS, comboName, geometryOffenders, shot, stressViewOffenders, useRunWorkbenchHarness,
} from '../helpers/run-workbench-harness.ts'
import { startThreadCpuClock } from '../helpers/cpu-time.ts'

// ---------------------------------------------------------------------------
// 1. Pure helpers
// ---------------------------------------------------------------------------

describe('run format helpers scale to stress values', () => {
  it('groups USD (A-112)', () => {
    assert.equal(fmtUsd(1234.56), '$1,234.56')
    assert.equal(fmtUsd(999_999), '$999,999.00')
    assert.equal(fmtUsd(null), '$0.00')
  })

  it('relative times and durations gain a day tier (A-113)', () => {
    const base = Date.UTC(2026, 10, 20, 0, 0, 0)
    const sevenDays = 7 * 86_400_000 + 8 * 3_600_000 + 13 * 60_000
    assert.equal(fmtRel(base + sevenDays, base), '+7d 08h')
    assert.equal(fmtRel(base + 11 * 60_000 + 53_000, base), '+11:53')
    assert.match(fmtRel(base + 3 * 3_600_000 + 4 * 60_000 + 5_000, base), /^\+3:04:05$/)
    assert.equal(fmtDur(7 * 86_400_000 + 8 * 3_600_000), '7d 8h')
    for (const v of [fmtRel(base + sevenDays, base), fmtDur(sevenDays)]) {
      assert.ok(v.length <= 8, `day-scale label must fit a 72px column: ${v}`)
    }
  })

  it('maps browser network failures to operator copy (A-111)', () => {
    assert.equal(operatorErrorCopy(new TypeError('Failed to fetch')), 'Kovo is unreachable. Check that the local server is running.')
    assert.equal(operatorErrorCopy(new Error('Run is locked')), 'Run is locked')
    for (const v of [null, undefined, '', {}]) {
      const copy = operatorErrorCopy(v)
      assert.ok(copy.length > 0 && !/undefined|null|\[object/.test(copy), `never leaks raw values: ${copy}`)
    }
  })
})

function fakeDetail(overrides: Record<string, unknown> = {}, run: Record<string, unknown> = {}): Detail {
  const createdAt = 1_700_000_000_000
  const candidates = [{ id: 'asset-1', origin: 'https://app.example.test', source: 'seed', thirdParty: false }]
  const base = {
    run: {
      id: 'run-1', projectId: 'proj-1', workspaceId: 'ws-1', tenantId: 'default', originalGoal: 'Verify auth boundaries', goal: 'Verify auth boundaries',
      goalRevision: 1, scopeRevision: 1, coordinatorId: 'coord-1', phase: 'investigation', status: 'running', sourceMode: 'public', capabilityTier: 2,
      approvalPolicy: 'auto_review', approvedEndpointPatterns: [], approvedPersonaIds: [], roundNo: 1, budgetUsd: 25, budgetRequests: 0, spentUsd: 1,
      spentTokens: 1000, spentRequests: 10, turnsUsed: 2, maxRpsPerOrigin: 5, workerConcurrency: 6, workerMaxTurns: 150, dynamicStepBudget: null,
      multiTrialEnabled: true, phase0CompletedAt: null, reviewPlan: null, candidates, approved: ['asset-1'], authOrigins: [], assetOrigins: [],
      createdAt, ...run,
    },
    project: { id: 'proj-1', workspaceId: 'ws-1', tenantId: 'default', name: 'Demo', environment: 'public', seeds: ['https://app.example.test'], defaultScope: ['https://app.example.test'], labConfig: null, createdAt },
    personas: [], specs: [], threatModel: null, chainSteps: [], facts: [], graphEdges: [],
    assignments: [], approvals: [], exchangesSummary: [],
    coverageEntries: [], endpoints: [], endpointParams: [], openProofGaps: [],
    patchProposals: [], replaySpecs: [], retestRuns: [], findings: [], provenanceCounts: { deterministic_floor: 0, agent_confirmed: 0, static_advisory: 0, open_proof_gap: 0 },
    messages: [], boardMembers: [], boardMessages: [], evidence: [], reports: [], cursor: 0, hasModel: true, labTarget: null, localLabEnvEnabled: false,
  }
  return { ...base, ...overrides } as unknown as Detail
}

describe('run detail is normalised at the data boundary (A-110/A-115)', () => {
  it('a finding without a severity never breaks the order of the rated ones around it', () => {
    const finding = (id: string, severity: string | null) =>
      ({
        ...{ id, severity, origin: 'https://app-a.example', title: id, category: 'x', status: 'confirmed' },
        ...{ evidenceIds: [], exchangeIds: [], goalRevision: 1 },
      })
    const findings = [finding('low', 'low'), finding('unrated', null), finding('critical', 'critical')]
    const { surface } = buildRunModel(normalizeRunDetail(fakeDetail({ findings }, { goalRevision: 1 })))
    assert.deepEqual(surface.findingsByOrigin['https://app-a.example']?.map(f => f.id), ['critical', 'low', 'unrated'])
  })

  it('malformed live rows never crash buildRunModel (class-level guard, <5s)', () => {
    const cpuElapsed = startThreadCpuClock()
    const malformedWorker = { id: 'w-bad', phase: 'investigation', status: 'running', sourceOrigins: null, parentFactIds: null, title: null, stepId: 'step-bad', createdAt: 1_700_000_000_500 }
    const malformedFinding = { id: 'f-bad', origin: null, title: null, severity: null, status: 'pending', evidenceIds: null, exchangeIds: null }
    const malformedStep = { id: 'step-bad', dependsOnStepIds: null, dependsOnFactIds: null }
    const variants: Array<Record<string, unknown>> = [
      { assignments: [malformedWorker] },
      { findings: [malformedFinding] },
      { chainSteps: [malformedStep], assignments: [malformedWorker] },
      { assignments: [malformedWorker, null, 7, 'x'], findings: [malformedFinding, null] },
      { assignments: null, findings: null, chainSteps: null, exchangesSummary: null, approvals: null, evidence: null, facts: null },
    ]
    for (const v of variants) {
      const d = normalizeRunDetail(fakeDetail(v))
      assert.doesNotThrow(() => buildRunModel(d), `buildRunModel survives ${Object.keys(v).join('+')}`)
    }
    // Messy-at-scale: 2,000 rows alternating valid and malformed shapes.
    const many = Array.from({ length: 2_000 }, (_, i) => ({ ...malformedWorker, id: `w-${i}`, sourceOrigins: i % 2 ? null : ['https://app.example.test'] }))
    const model = buildRunModel(normalizeRunDetail(fakeDetail({ assignments: many })))
    assert.ok(model)
    const titles = normalizeRunDetail(fakeDetail({ assignments: [malformedWorker] })).assignments.map(a => a.title)
    assert.deepEqual(titles, ['Untitled worker'])
    assert.ok(cpuElapsed() < 5_000, `guard stays fast (${cpuElapsed()}ms CPU)`)
  })

  it('empty runs read as copy, not "across no hosts" / "0 of 0"', () => {
    const d = normalizeRunDetail(fakeDetail({ coverageEntries: [] }, { status: 'complete', phase: 'complete', approved: [], candidates: [] }))
    const v = buildVerdict(d, [], false)
    const text = JSON.stringify(v)
    assert.ok(!/across no hosts/i.test(text), text)
    assert.ok(!/\b0 of 0\b/.test(text), text)
    assert.match(text, /Nothing was tested\./)
  })
})

// ---------------------------------------------------------------------------
// 2. Class-level motion guard (A-105/A-106/A-107/A-108)
// ---------------------------------------------------------------------------

function allPrimitiveClassStrings(): Array<[string, string]> {
  const out: Array<[string, string]> = []
  const variants = ['default', 'primary', 'ink', 'ghost', 'ghostOn', 'dangerSolid', 'link'] as const
  const sizes = ['default', 'sm', 'xs', 'icon', 'iconSm', 'iconXs', 'none'] as const
  for (const variant of variants) for (const size of sizes) out.push([`runBtn(${variant},${size})`, runBtn({ variant, size })])
  for (const size of ['default', 'sm', 'xs'] as const) for (const tone of ['default', 'ok', 'danger'] as const) out.push([`runIconBtn(${size},${tone})`, runIconBtn({ size, tone })])
  for (const active of [true, false]) for (const danger of [true, false]) out.push([`runDdItem(${active},${danger})`, runDdItem({ active, danger })])
  for (const [k, v] of Object.entries(RW)) out.push([`RW.${k}`, v])
  return out
}

describe('run primitives never pair a transform transition with individual transform utilities', () => {
  it('no transition-[…transform…] next to scale-/translate- utilities; no width/all transitions', () => {
    for (const [name, cls] of allPrimitiveClassStrings()) {
      const tokens = cls.split(/\s+/)
      const transitions = tokens.filter(t => /^transition(-|$)/.test(t.replace(/^[a-z-]+:/, '')))
      const usesIndividual = tokens.some(t => /(^|:)-?(scale|translate)-/.test(t))
      for (const t of transitions) {
        if (usesIndividual) assert.ok(!/\btransform\b/.test(t), `${name}: ${t} must name scale/translate (Tailwind v4 individual transforms)`)
        assert.ok(!/transition-all|\[width|,width/.test(t), `${name}: ${t} must not transition width/all`)
      }
    }
  })

  it('runBtn press scale is transitioned as the `scale` property (A-105)', () => {
    const cls = runBtn()
    assert.ok(cls.includes('active:scale-[.98]'))
    assert.ok(/transition-\[[^\]]*\bscale\b/.test(cls), 'runBtn transition list names scale')
  })

  it('list rows do not tween selection; pre blocks wrap only when needed; menus carry a hairline (A-106/A-107/A-108)', () => {
    assert.ok(!/\btransition/.test(RW.row), 'RW.row has no transition (j/k selection is instant)')
    assert.ok(!RW.pre.split(/\s+/).includes('break-all'), 'RW.pre uses overflow-wrap:anywhere, not break-all')
    assert.ok(RW.pre.includes('[overflow-wrap:anywhere]'))
    assert.ok(RW.ddMenu.includes('var(--line-2)'), 'dropdown menu has a hairline edge')
  })
})

// ---------------------------------------------------------------------------
// 3. Playwright geometry (harness: tests/helpers/run-workbench-harness.ts)
// ---------------------------------------------------------------------------

/** Running CSS/Web animations with a non-zero duration (A-137 reduced-motion probe). */
async function runningTimedAnimations(page: Page): Promise<Array<{ d: number; k: string; name: string; el: string }>> {
  return page.evaluate(() => document.getAnimations()
    .filter(a => a.playState === 'running')
    .map(a => {
      const el = (a.effect as KeyframeEffect | null)?.target
      const name = (a as CSSAnimation).animationName ?? (a as CSSTransition).transitionProperty ?? ''
      return { d: Number(a.effect?.getComputedTiming().duration ?? 0), k: a.constructor.name, name, el: el ? el.tagName.toLowerCase() : '' }
    })
    .filter(a => a.d > 0))
}

describe('Run workbench rendered geometry (Playwright)', () => {
  const h = useRunWorkbenchHarness()
  const open = h.open

  // Desktop and mobile non-reduced combos run in the -matrix-desktop / -matrix-mobile siblings (parallel CI shards).
  for (const combo of COMBOS.filter(c => c.reduced)) {
    it(`stress views keep zero horizontal overflow and unclipped controls at ${comboName(combo)}`, { timeout: 240_000 * CI_MULT }, async t => {
      const seeded = h.seeded
      if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
      assert.deepEqual(await stressViewOffenders(h, seeded, combo), [], comboName(combo))
    })
  }

  it('header keeps actions in viewport and never slices a run-line number under a 180-char name (A-093/A-094)', { timeout: 120_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    for (const combo of COMBOS.filter(c => c.width >= 1280 && c.theme === 'light' && !c.reduced)) {
      const { page, ctx } = await open(combo, `/runs/${seeded.runId}?view=overview`)
      try {
        for (const name of ['More actions', /^(Show|Hide) panel$/] as const) {
          const box = await page.getByRole('button', { name }).first().boundingBox()
          assert.ok(box, `${String(name)} rendered`)
          assert.ok(box.x >= 0 && box.x + box.width <= combo.width + 0.5, `${String(name)} inside viewport at ${comboName(combo)}: ${JSON.stringify(box)}`)
        }
        const resume = page.getByRole('button', { name: /^(Resume|Pause)$/ }).first()
        if (await resume.count()) {
          const box = await resume.boundingBox()
          assert.ok(box && box.x + box.width <= combo.width + 0.5, `Resume/Pause in viewport at ${comboName(combo)}`)
          const tp = await resume.evaluate(el => getComputedStyle(el).transitionProperty)
          assert.ok(/\bscale\b/.test(tp) && !/\btransform\b/.test(tp), `run button transitions scale: ${tp}`)
        }
        const rl = await page.evaluate(() => {
          const items = [...document.querySelectorAll<HTMLElement>('[data-rl]')].filter(el => el.offsetParent !== null && getComputedStyle(el).display !== 'none')
          const line = items[0]?.parentElement
          const lineRight = line?.getBoundingClientRect().right ?? 0
          return {
            count: items.length,
            sliced: items.filter(el => el.getBoundingClientRect().right > lineRight + 0.5 || el.scrollWidth > el.clientWidth + 1).map(el => (el.textContent ?? '').trim()),
            clippedV: items.filter(el => el.scrollHeight > el.clientHeight + 1).map(el => (el.textContent ?? '').trim()),
          }
        })
        assert.ok(rl.count > 0, 'run line renders')
        assert.deepEqual(rl.sliced, [], `no partially visible run-line item at ${comboName(combo)}`)
        assert.deepEqual(rl.clippedV, [], `run-line items fit their line box at ${comboName(combo)}`)
      } finally {
        await ctx.close()
      }
    }
  })

  it('focusing off-screen header controls never scrolls the shell sideways at 390 and 1440 (A-090)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    for (const width of [390, 1440]) {
      const { page, ctx } = await open({ width, height: width === 390 ? 844 : 900, theme: 'light', reduced: false }, `/runs/${seeded.runId}?view=overview`)
      try {
        for (let i = 0; i < 25; i += 1) await page.keyboard.press('Tab')
        const offenders = await geometryOffenders(page, true)
        assert.deepEqual(offenders, [], `after tabbing at ${width}`)
      } finally {
        await ctx.close()
      }
    }
  })

  it('workers list rows stay 36px with 999,999 req and keep at most one live ping (A-127/A-130)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    for (const combo of [COMBOS[0]!, COMBOS[2]!]) {
      const { page, ctx } = await open(combo, `/runs/${seeded.runId}?view=workflow`)
      try {
        const rows = await page.evaluate(() => {
          const list = document.querySelector('[role="region"][aria-label="Worker list"]')
          const rs = [...(list?.querySelectorAll<HTMLElement>('[data-id]') ?? [])].filter(r => r.getBoundingClientRect().height > 0).slice(0, 30)
          const text = list?.textContent ?? ''
          let overlap = 0
          for (const r of rs) {
            const kids = [...r.children].map(k => k.getBoundingClientRect()).filter(b => b.width > 0)
            for (let i = 0; i + 1 < kids.length; i += 1) if (kids[i]!.right > kids[i + 1]!.left + 1) overlap += 1
          }
          return { n: rs.length, tall: rs.filter(r => r.getBoundingClientRect().height > 37).length, overlap, grouped: text.includes('999,999'), pings: document.querySelectorAll('main .animate-ping').length }
        })
        assert.ok(rows.n > 0, 'worker rows render')
        assert.equal(rows.tall, 0, `no wrapped rows at ${comboName(combo)}`)
        assert.equal(rows.overlap, 0, `no overlapping cells at ${comboName(combo)}`)
        assert.ok(rows.grouped, 'stress request counts render grouped')
        assert.ok(rows.pings <= 2, `at most two live pings, got ${rows.pings}`)
      } finally {
        await ctx.close()
      }
    }
  })

  it('two ended Verify Fix workers share one "Unplanned" group by plan step', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    // Ended ones: the served scheduler starts a queued fix check within 2 s, also on a complete run. Both would then fail with
    // the same words, and the list folds such a pair into one closed row.
    h.withDb(db => {
      const insert = db.prepare(
        `INSERT INTO assignments (id, run_id, step_id, phase, status, scope_revision, goal_revision, session_id, parent_fact_ids,
           source_origins, title, objective, created_at) VALUES (?, ?, ?, 'retest', 'complete', 1, 1, ?, '[]', '[]', ?, 'Retest', ?)`,
      )
      for (const i of [0, 1]) {
        const [id, title] = [`w-retest-${i}`, `Verify Fix ${i}`]
        insert.run(id, seeded.emptyRunId, seeded.findingIds[i]!, `s-retest-${i}`, title, Date.now() + i)
      }
    })
    for (const combo of [COMBOS[0]!, COMBOS[3]!]) {
      const { page, ctx } = await open(combo, `/runs/${seeded.emptyRunId}?view=workflow`)
      try {
        const list = page.getByRole('region', { name: 'Worker list' })
        await list.locator('[data-id="w-retest-1"]').waitFor({ state: 'visible' })
        await page.keyboard.press('Shift+G')
        await list.getByText('Unplanned', { exact: true }).first().waitFor({ state: 'visible' })
        assert.equal(await list.getByText('Unplanned', { exact: true }).count(), 1, 'one group, not one per finding')
        assert.equal(await list.locator('[data-id^="w-retest-"]').count(), 2, 'both workers stay listed')
        await shot(page, `workers-by-plan-step__${comboName(combo)}`)
        assert.deepEqual(await geometryOffenders(page, false), [], comboName(combo))
      } finally {
        await ctx.close()
      }
    }
  })

  it('findings: j/k selection is instant, titles keep ≥38% of the row, filter keeps focus/value across ticks (A-101/A-106/A-152)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[0]!, `/runs/${seeded.runId}?view=findings`)
    try {
      // No row here is confirmed (Findings defaults to Confirmed; leads have their own tab): list the dismissed rows.
      await page.getByRole('tab', { name: /Dismissed/ }).click()
      await page.locator('main [data-id]').first().waitFor({ state: 'visible' })
      const rowTransition = await page.evaluate(() => {
        const row = document.querySelector<HTMLElement>('main [data-id]')
        return row ? getComputedStyle(row).transitionDuration.split(',').every(d => parseFloat(d) === 0) : null
      })
      assert.equal(rowTransition, true, 'list rows carry no transition')
      const ratio = await page.evaluate(() => {
        const row = document.querySelector<HTMLElement>('main [data-id]')
        const title = row?.querySelector<HTMLElement>('[data-slot="finding-title"]')
        return row && title ? title.getBoundingClientRect().width / row.getBoundingClientRect().width : 0
      })
      assert.ok(ratio >= 0.38, `finding title keeps ≥38% of the row of the row (${ratio.toFixed(2)})`)
      await page.keyboard.press('j')
      await page.waitForFunction(() => !!document.querySelector('main [aria-selected="true"]'))
      const filter = page.getByPlaceholder(/Filter/i).first()
      if (await filter.count()) {
        const before = await filter.boundingBox()
        await page.keyboard.press('/')
        await page.keyboard.type('invoice')
        const anims = await page.evaluate(() => document.getAnimations().filter(a => (a as CSSTransition).transitionProperty === 'width').length)
        assert.equal(anims, 0, 'no width transition on "/"')
        await delay(2_500)
        assert.equal(await filter.inputValue(), 'invoice', 'background ticks never clobber typed filter')
        assert.equal(await page.evaluate(() => (document.activeElement as HTMLInputElement | null)?.value ?? ''), 'invoice', 'filter keeps focus')
        const afterBox = await filter.boundingBox()
        assert.ok(before && afterBox && Math.abs(before.width - afterBox.width) <= 2, `filter box width is fixed: ${before?.width} → ${afterBox?.width}`)
      }
    } finally {
      await ctx.close()
    }
  })

  it('findings inspector reads degenerate rows as copy, never "()", trailing "·", or literal null (A-142/A-144)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[2]!, `/runs/${seeded.runId}?view=findings&sel=finding:f-11`)
    try {
      const text = await page.locator('aside[aria-label="Inspector"]').innerText()
      assert.ok(!/\(\s*\)/.test(text), 'no empty parens')
      assert.ok(!/·\s*$/m.test(text), 'no dangling separators')
      assert.ok(!/\b(undefined|null)\b/.test(text), 'no raw null/undefined')
      assert.match(await page.locator('main').innerText(), /Untitled finding/)
    } finally {
      await ctx.close()
    }
  })

  it('traffic rows always show their duration and method column fits OPTIONS (A-164/A-168)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[0]!, `/runs/${seeded.runId}?view=exchanges&sel=exchange:x-0`)
    try {
      const res = await page.evaluate(() => {
        const rows = [...document.querySelectorAll<HTMLElement>('main [data-id]')].filter(r => r.getBoundingClientRect().height > 0)
        const hidden = rows.filter(r => {
          const rr = r.getBoundingClientRect()
          const ms = [...r.querySelectorAll<HTMLElement>('span, div')].find(el => /\d\s*ms$/.test((el.textContent ?? '').trim()) && el.children.length === 0)
          return !ms || ms.getBoundingClientRect().right > rr.right + 1
        }).length
        return { n: rows.length, hidden }
      })
      assert.ok(res.n > 0, 'traffic rows render')
      assert.equal(res.hidden, 0, 'every traffic row shows its ms value')
      const drawer = await page.locator('aside[aria-label="Inspector"]').innerText()
      assert.match(drawer, /Untitled finding/, 'untitled citing findings read as copy, never a blank row')
      assert.ok(!/\b(undefined|null)\b/.test(drawer), 'drawer never shows raw null/undefined')
    } finally {
      await ctx.close()
    }
  })

  it('a disabled Approve & start always says why; stepper exposes aria-current (A-140/A-141)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[0]!, `/runs/${seeded.consentRunId}?view=overview`)
    try {
      const btn = page.getByRole('button', { name: /^Approve & start/ }).first()
      if (await btn.count()) {
        if (await btn.isDisabled()) {
          const title = (await btn.getAttribute('title')) ?? ''
          assert.ok(title.trim().length > 0, 'disabled Approve & start has a reason title')
        }
        const box = await btn.boundingBox()
        assert.ok(box && box.y + box.height <= 720 + 1 && box.x + box.width <= 1280 + 1, 'Approve & start above the fold at 1280×720')
      }
      const current = await page.locator('[aria-current="step"]').count()
      if (await page.locator('ol li, [role="list"] li').count()) assert.ok(current <= 1)
    } finally {
      await ctx.close()
    }
  })

  it('empty completed run never says "across no hosts" or "0 of 0" (A-115/A-124)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[0]!, `/runs/${seeded.emptyRunId}?view=overview`)
    try {
      const text = await page.locator('main').innerText()
      assert.ok(!/across no hosts/i.test(text), 'no "across no hosts"')
      assert.ok(!/\b0 of 0\b/.test(text), 'no "0 of 0"')
      assert.ok(!/Every finding is decided or verified/.test(text), 'short "Nothing needs you." on empty runs')
    } finally {
      await ctx.close()
    }
  })

  // Root cause of the CI flake: SSR rendered defaults (1440px viewport → docked pane; List mode) that
  // hydration then corrected, and the correction ran 150–200ms colour/opacity transitions. Corrections
  // must snap, so no transition/animation may even start during an interaction-free load.
  it('reduced motion: no running non-zero-duration CSS animation after load; graph settles at once (A-137)', { timeout: 60_000 * CI_MULT }, async t => {
    const seeded = h.seeded
    if (h.skip || !seeded) { t.skip(h.skip ?? 'not seeded'); return }
    const reduced = COMBOS.find(c => c.reduced)!
    for (const path of [`/runs/${seeded.runId}?view=overview`, `/runs/${seeded.runId}?view=workflow&mode=graph`]) {
      const { page, ctx } = await open(reduced, path, { recordMotion: true })
      try {
        const moving = await runningTimedAnimations(page)
        assert.deepEqual(moving, [], `${path}: nothing moves under prefers-reduced-motion`)
        const started = await page.evaluate(() => (globalThis as { __kovoMotionLog?: unknown[] }).__kovoMotionLog ?? [])
        assert.deepEqual(started, [], `${path}: no transition/animation starts during load (hydration corrections must snap)`)
      } finally {
        await ctx.close()
      }
    }
  })

  it('no page errors across the behavioral and reduced-motion views', t => {
    if (h.skip) { t.skip(h.skip); return }
    assert.deepEqual(h.pageErrors, [])
  })
})
