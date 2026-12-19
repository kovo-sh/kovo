/**
 * Persona error row UX, static half of `tests/ux-persona-error-row.test.ts` (the typed status label and in-place
 * persona update stay runtime tests there): `ProjectPersonasTab` renders a full-width inline error callout with Edit
 * account / Retry / Copy / dismiss controls, the `PersonaFormModal` family pre-fills for edit mode, and
 * `persona-auth.ts` (move-ledger canonical) keeps an MFA abort message pointing at browser-session capture and the
 * imported cookie/token adapter.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const TAB = 'src/components/project/ProjectPersonasTab.tsx'
const AUTH = 'src/server/persona-auth.ts'
/** `PersonaFormModal.tsx` (entry point) followed by the sibling modules it is split into. */
const MODAL_FILES = [
  'src/components/project/PersonaFormModal.tsx',
  'src/components/project/persona-form-model.ts',
  'src/components/project/usePersonaCaptureBrowser.ts',
  'src/components/project/PersonaCaptureBrowserPanel.tsx',
  'src/components/project/PersonaFormSteps.tsx',
  'src/components/project/PersonaCredentialsStep.tsx',
] as const
const TAB_PINS = [
  /data-slot="persona-error-callout"/,
  /role="alert"/,
  /whitespace-normal break-words/,
  /Edit account/,
  /Retry/,
  /isCopied \? 'Copied' : 'Copy'/,
  /Dismiss error for/,
  /formatPersonaTestStatusLabel\(test\)/,
  /openEditModal\(persona\)/,
  />[\s\n]*Edit[\s\n]*<\/Button>/,
] as const
const MODAL_PINS = [
  /editingPersona\?: PublicPersona \| null/,
  /Edit test account/,
  /Save changes/,
  /Leave blank to keep existing secret/,
] as const
const MFA_PHRASES = [
  'Multi-factor authentication (MFA / second factor) is required',
  'capture a browser session',
  'import a cookie/token (imported adapter)',
] as const

const CLEAN = {
  [TAB]: `export const Row = () => <div data-slot="persona-error-callout" role="alert" className="whitespace-normal break-words">
  {formatPersonaTestStatusLabel(test)} Edit account Retry {isCopied ? 'Copied' : 'Copy'} Dismiss error for
  <Button onClick={() => openEditModal(persona)}>
    Edit
  </Button></div>
`,
  ...Object.fromEntries(MODAL_FILES.map(f => [f, '\n'])),
  [MODAL_FILES[0]]:
    "type P = { editingPersona?: PublicPersona | null }\nconst t = ['Edit test account', 'Save changes', 'Leave blank to keep existing secret']\n",
  [AUTH]: `function mfaAbortMessage() {
  return \`${MFA_PHRASES[0]}; capture a browser session or import a cookie/token (imported adapter).\`
}
`,
}

export const invariant: RepoInvariant = {
  id: 'ux-persona-error-row',
  description:
    'persona error callout controls, edit-mode modal copy and MFA remediation guidance stay wired',
  check(ctx) {
    const out: string[] = []
    const tab = ctx.read(TAB)
    for (const re of TAB_PINS) if (!re.test(tab)) out.push(`${TAB} must match ${re}`)
    const modal = MODAL_FILES.map(f => ctx.read(f)).join('\n')
    for (const re of MODAL_PINS)
      if (!re.test(modal)) out.push(`PersonaFormModal family must match ${re}`)
    const auth = ctx.canonical(AUTH)
    const template = ctx.read(auth).match(/function mfaAbortMessage[\s\S]*?return `([^`]+)`/)?.[1]
    if (template === undefined) out.push(`${auth} must define mfaAbortMessage`)
    else
      for (const phrase of MFA_PHRASES)
        if (!template.includes(phrase)) out.push(`${auth}: MFA message must include "${phrase}"`)
    return out
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [TAB]: CLEAN[TAB].replace('role="alert"', ''),
      [AUTH]: 'function mfaAbortMessage() {\n  return `MFA required`\n}\n',
    },
  },
}
