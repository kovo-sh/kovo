/** `/kovo-sdk/errors/control_or_budget_gap.md`: a missing control leg, or a registered budget / timing boundary. */
import type { KovoSdkErrorCard } from './card.ts'

export const CONTROL_OR_BUDGET_GAP_CARD: KovoSdkErrorCard<'control_or_budget_gap'> = {
  kind: 'control_or_budget_gap',
  oracle: 'missing_authentication',
  mode: 'anonymous_state_creation',
  fields: {
    gap: '`missing_leg` (`anon` / `outsider` / `control`), `budget_exhausted` or `timing_window`',
  },
  // Every leg rides one round: the sibling guard (anon refused on the same resource's guarded read) shows the anon jar
  // is really unauthenticated, `observe` reads the collection back around the probe, each create carries its own title.
  example: `// kovo-run --prove missing_authentication --mode anonymous_state_creation <<'EOF' ... EOF
const { owner, anon } = kovo.users
if (!owner || !anon) throw new Error('needs an owner and the anonymous user')
const url = '/fixture-a/notes', create = (title: string) => ({ method: 'POST', json: { title } })
await anon.fetch(\`\${url}/1\`) // sibling guard: 401 on the guarded read
await kovo.diff({
  observe: () => owner.fetch(url),
  control: () => owner.fetch(url, create('owner-note')),
  probe: () => anon.fetch(url, create('anon-note')),
})
`,
}
