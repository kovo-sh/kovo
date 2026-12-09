---
trigger: glob
globs:
  - 'src/components/**'
  - 'src/app.css'
  - 'tests/ui/**'
description: 'Playwright screenshot, DOM geometry/stability, bare-element CSS, and copy QA gate for UI changes.'
---

# UI visual & geometry QA gate

1. **Playwright screenshots + visual inspection:** any change to `src/components/**` or CSS (`src/app.css`, Tailwind) must `npm run build`, capture Playwright screenshots at **1280×720** and **1440×900** (light and dark mode for modals/cards) into the conversation `scratch/` directory, and visually inspect them before handoff.
2. **DOM geometry & stability assertions:** add/update Playwright checks in `tests/ui/e2e-ui-journeys.test.ts` (or a feature Playwright test) verifying zero horizontal overflow (`scrollWidth <= clientWidth`), primary CTA above the fold at `1280×720`, zero overlapping controls or clipped text (`scrollHeight <= clientHeight + 2`), and controlled input stability across SSE/polling ticks.
3. **`src/app.css` bare-element guard:** never rely on bare `button` defaults (`height: 26px; white-space: nowrap; box-shadow`) for multi-line, card, or radio buttons — apply `h-auto whitespace-normal shadow-none` (or class-scoped rules).
4. **No raw `null`/`undefined` interpolation:** build arrays and `.filter(Boolean)` for user-visible copy.
