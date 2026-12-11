import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const REPO_ROOT = resolve(import.meta.dirname, '..', '..')

/**
 * `PersonaFormModal.tsx` (public entry point) followed by the sibling modules it is split into.
 * Source-contract tests read the whole family so UI copy / input-name guards follow moved JSX.
 */
export const PERSONA_FORM_MODAL_FILES = Object.freeze([
  'src/components/project/PersonaFormModal.tsx',
  'src/components/project/persona-form-model.ts',
  'src/components/project/usePersonaCaptureBrowser.ts',
  'src/components/project/PersonaCaptureBrowserPanel.tsx',
  'src/components/project/PersonaFormSteps.tsx',
  'src/components/project/PersonaCredentialsStep.tsx',
])

/** Concatenated source of the PersonaFormModal family, entry point first. */
export function readPersonaFormModalSource(): string {
  return PERSONA_FORM_MODAL_FILES.map(rel => readFileSync(join(REPO_ROOT, rel), 'utf8')).join('\n')
}
