import { Popover } from '@base-ui/react/popover'
import { useId, useRef, useState } from 'react'
import type { PublicPersona } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import type { PersonaTestState } from './types.ts'
import { formatPersonaAuthBadge } from './types.ts'

/** Chips shown before the "+N" overflow pill; six fit two lines of the 680px sheet. */
export const MAX_VISIBLE_ACCOUNT_CHIPS = 5

/**
 * Selected-account chip row: show every chip when one more would not need a
 * "+1" pill, otherwise cap at `max` and report the rest as overflow.
 */
export function summarizeAccountChips<T>(
  selected: readonly T[],
  max = MAX_VISIBLE_ACCOUNT_CHIPS,
): { visible: T[]; overflow: number } {
  if (selected.length <= max + 1) return { visible: [...selected], overflow: 0 }
  return { visible: selected.slice(0, max), overflow: selected.length - max }
}

/** Case-insensitive match on handle, account label, tenant, and auth summary. */
export function filterAccounts<
  T extends Pick<PublicPersona, 'handle' | 'roleLabel'> & { tenantRef?: string | null },
>(personas: readonly T[], query: string, describe: (persona: T) => string = () => ''): T[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return [...personas]
  return personas.filter(persona =>
    [persona.handle, persona.roleLabel, persona.tenantRef ?? '', describe(persona)].some(field =>
      field.toLowerCase().includes(needle),
    ),
  )
}

/** "4 of 12 selected" */
export function formatAccountSelection(selected: number, total: number): string {
  return `${selected} of ${total} selected`
}

function verifyLabelFor(test: PersonaTestState | undefined): string {
  if (test?.status === 'testing') return 'Verifying…'
  if (test?.status === 'ok') return 'Verified ✓'
  if (test?.status === 'warn') return 'Retry sign-in'
  if (test?.status === 'error') return 'Sign-in failed'
  return 'Verify sign-in'
}

function verifyToneFor(test: PersonaTestState | undefined): string {
  if (test?.status === 'ok') return 'text-ok'
  if (test?.status === 'warn') return 'text-warn-text'
  if (test?.status === 'error') return 'text-danger'
  return 'text-fg-subtle hover:text-fg'
}

function SelectedCheck() {
  return (
    <svg viewBox="0 0 12 12" className="size-[9px]" aria-hidden="true">
      <path
        d="m2.5 6.2 2.2 2.2 4.8-5"
        stroke="currentColor"
        strokeWidth="1.8"
        fill="none"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

function PersonaPill({
  persona,
  selected,
  test,
  onToggle,
  onTestPersona,
}: {
  persona: PublicPersona
  selected: boolean
  test: PersonaTestState | undefined
  onToggle: () => void
  onTestPersona: (persona: PublicPersona) => void
}) {
  return (
    <div
      data-slot="persona-pill"
      className={cn(
        'inline-flex h-[26px] min-w-0 max-w-[min(200px,100%)] items-center overflow-hidden rounded-full border transition-colors',
        selected
          ? 'border-accent-line bg-accent-soft text-fg'
          : 'border-line-2 bg-sunk text-fg-muted',
      )}
    >
      <button
        type="button"
        aria-pressed={selected}
        aria-label={`${persona.handle} selected for this run (click to remove)`}
        className="inline-flex h-full min-w-0 flex-1 cursor-pointer items-center gap-1.5 whitespace-nowrap border-0 bg-transparent py-0 pl-2 pr-1.5 text-[12px] font-medium text-inherit shadow-none transition-colors hover:bg-hover/60"
        onClick={onToggle}
        title={`${[persona.handle, persona.roleLabel].filter(Boolean).join(' · ')} (${formatPersonaAuthBadge(persona)})`}
      >
        <span
          className={cn(
            'inline-grid size-[13px] flex-none place-items-center rounded-full border',
            selected
              ? 'border-accent bg-accent text-accent-fg'
              : 'border-line-strong text-transparent',
          )}
          aria-hidden="true"
        >
          <SelectedCheck />
        </span>
        <span className="min-w-0 truncate font-mono text-[12px]">{persona.handle}</span>
      </button>
      <button
        type="button"
        disabled={test?.status === 'testing'}
        className={cn(
          'inline-flex h-full flex-none cursor-pointer items-center whitespace-nowrap border-0 border-l border-line/80 bg-transparent px-2 py-0 text-[11px] font-medium shadow-none transition-colors hover:bg-hover/80 disabled:cursor-default disabled:opacity-60',
          verifyToneFor(test),
        )}
        aria-label={`Verify sign-in for ${persona.handle}`}
        title={test?.message ?? `Verify sign-in for ${persona.handle}`}
        onClick={() => onTestPersona(persona)}
      >
        {verifyLabelFor(test)}
      </button>
    </div>
  )
}

function QuietAction({ children, className, ...props }: React.ComponentProps<'button'>) {
  return (
    <button
      type="button"
      className={cn(
        'h-6 cursor-pointer whitespace-nowrap rounded-[5px] border-0 bg-transparent px-[7px] text-[11.5px] font-medium text-fg-muted shadow-none transition-colors hover:bg-hover hover:text-fg disabled:cursor-default disabled:opacity-45 disabled:hover:bg-transparent',
        className,
      )}
      {...props}
    >
      {children}
    </button>
  )
}

/**
 * Searchable multi-select account picker ([U12]): a summary header, an
 * input-like trigger that opens a listbox popover with search, and a compact
 * chip row of the selected accounts capped to two lines with a "+N" overflow.
 */
export function AccountCombobox({
  personas,
  selectedIds,
  setSelectedIds,
  personaTests,
  onTestPersona,
  onAddAccount,
}: {
  personas: readonly PublicPersona[]
  selectedIds: readonly string[]
  setSelectedIds: React.Dispatch<React.SetStateAction<string[]>>
  personaTests: Record<string, PersonaTestState>
  onTestPersona: (persona: PublicPersona) => void
  onAddAccount: () => void
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const searchRef = useRef<HTMLInputElement | null>(null)
  const listboxId = useId()

  const selectedSet = new Set(selectedIds)
  const matches = filterAccounts(personas, query, formatPersonaAuthBadge)
  const selectedPersonas = selectedIds
    .map(id => personas.find(persona => persona.id === id))
    .filter((persona): persona is PublicPersona => Boolean(persona))
  const chips = summarizeAccountChips(selectedPersonas)
  const activeOption = matches[Math.min(activeIndex, Math.max(0, matches.length - 1))]

  function toggle(id: string) {
    setSelectedIds(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]))
  }

  function onSearchKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      if (matches.length === 0) return
      const delta = event.key === 'ArrowDown' ? 1 : -1
      setActiveIndex(
        index => (Math.min(index, matches.length - 1) + delta + matches.length) % matches.length,
      )
      return
    }
    if (event.key === 'Enter') {
      event.preventDefault()
      if (activeOption) toggle(activeOption.id)
    }
  }

  return (
    <div className="flex min-w-0 flex-col gap-2" data-slot="account-combobox">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex min-w-0 items-baseline gap-2 text-[12px] font-semibold text-fg">
          Test accounts
          {personas.length > 0 && (
            <span
              className="font-normal tabular-nums text-fg-subtle"
              data-slot="account-selection-count"
            >
              {formatAccountSelection(selectedPersonas.length, personas.length)}
            </span>
          )}
        </span>
        <div className="flex flex-wrap items-center gap-0.5">
          {personas.length > 1 && (
            <QuietAction
              disabled={selectedPersonas.length === personas.length}
              onClick={() => setSelectedIds(personas.map(persona => persona.id))}
            >
              Select all
            </QuietAction>
          )}
          {selectedPersonas.length > 0 && (
            <>
              <QuietAction onClick={() => setSelectedIds([])}>Clear</QuietAction>
              {selectedPersonas.length > 1 && (
                <QuietAction
                  onClick={() => selectedPersonas.forEach(persona => onTestPersona(persona))}
                >
                  Verify all
                </QuietAction>
              )}
            </>
          )}
          <Button type="button" variant="outline" className="ml-1" onClick={onAddAccount}>
            + Add test account
          </Button>
        </div>
      </div>

      {personas.length === 0 ? (
        <span className="text-[12px] text-fg-subtle">
          No test accounts configured yet — add User A &amp; User B to test signed-in views and
          cross-user isolation.
        </span>
      ) : (
        <>
          <Popover.Root
            open={open}
            onOpenChange={next => {
              setOpen(next)
              if (!next) {
                setQuery('')
                setActiveIndex(0)
              }
            }}
          >
            <Popover.Trigger
              data-slot="account-combobox-trigger"
              aria-label="Choose test accounts for this run"
              className="flex h-[30px] w-full min-w-0 cursor-pointer items-center gap-2 whitespace-nowrap rounded-[6px] border border-line-2 bg-panel px-2.5 text-left text-[12px] font-normal text-fg-subtle shadow-none transition-colors hover:border-line-strong hover:bg-panel data-[popup-open]:border-accent-line"
            >
              <Icon name="search" size={13} className="flex-none" />
              <span className="min-w-0 flex-1 truncate">
                {`Search ${personas.length} test ${personas.length === 1 ? 'account' : 'accounts'}…`}
              </span>
              <Icon name="chevD" size={12} className="flex-none" />
            </Popover.Trigger>
            <Popover.Portal>
              <Popover.Positioner side="bottom" align="start" sideOffset={4} className="z-[70]">
                <Popover.Popup
                  initialFocus={searchRef}
                  data-slot="account-combobox-popup"
                  className={cn(
                    'flex w-[var(--anchor-width)] max-w-[calc(100vw-32px)] flex-col overflow-hidden rounded-card border border-line-2 bg-raise text-fg shadow-popover outline-none',
                    'origin-[var(--transform-origin)] transition-[opacity,scale] duration-150 ease-kovo data-[ending-style]:scale-[.98] data-[ending-style]:opacity-0 data-[starting-style]:scale-[.98] data-[starting-style]:opacity-0',
                  )}
                >
                  <div className="flex h-9 flex-none items-center gap-2 border-b border-line px-2.5">
                    <Icon name="search" size={13} className="flex-none text-fg-subtle" />
                    <input
                      ref={searchRef}
                      type="search"
                      role="combobox"
                      aria-expanded="true"
                      aria-controls={listboxId}
                      aria-autocomplete="list"
                      aria-activedescendant={
                        activeOption ? `${listboxId}-${activeOption.id}` : undefined
                      }
                      aria-label="Search test accounts"
                      placeholder="Search by handle, label, or tenant…"
                      className="h-[26px] w-full min-w-0 flex-1 rounded-none border-0 bg-transparent p-0 text-[12.5px] shadow-none outline-none focus:shadow-none [&::-webkit-search-cancel-button]:appearance-none"
                      value={query}
                      onChange={event => {
                        setQuery(event.target.value)
                        setActiveIndex(0)
                      }}
                      onKeyDown={onSearchKeyDown}
                    />
                  </div>
                  <div
                    id={listboxId}
                    role="listbox"
                    aria-multiselectable="true"
                    aria-label="Test accounts"
                    className="max-h-[232px] overflow-y-auto p-1"
                  >
                    {matches.length === 0 ? (
                      <div className="px-2 py-3 text-[12px] text-fg-subtle">
                        No test accounts match “{query.trim()}”.
                      </div>
                    ) : (
                      matches.map(persona => {
                        const checked = selectedSet.has(persona.id)
                        const active = activeOption?.id === persona.id
                        const test = personaTests[persona.id]
                        return (
                          <div
                            key={persona.id}
                            id={`${listboxId}-${persona.id}`}
                            role="option"
                            aria-selected={checked}
                            data-active={active ? 'true' : undefined}
                            className="flex min-h-[36px] cursor-pointer select-none items-center gap-2 rounded-[6px] px-2 py-1 data-[active=true]:bg-hover hover:bg-hover"
                            onMouseDown={event => event.preventDefault()}
                            onMouseEnter={() => setActiveIndex(matches.indexOf(persona))}
                            onClick={() => toggle(persona.id)}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                'inline-grid size-[14px] flex-none place-items-center rounded-[4px] border',
                                checked
                                  ? 'border-accent bg-accent text-accent-fg'
                                  : 'border-line-strong text-transparent',
                              )}
                            >
                              <SelectedCheck />
                            </span>
                            <span className="flex min-w-0 flex-1 flex-col">
                              <span className="truncate font-mono text-[12px] font-medium text-fg">
                                {persona.handle}
                              </span>
                              <span className="truncate text-[11px] text-fg-subtle">
                                {[
                                  persona.roleLabel,
                                  persona.tenantRef,
                                  formatPersonaAuthBadge(persona),
                                ]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </span>
                            </span>
                            {test && (
                              <span
                                className={cn(
                                  'flex-none text-[11px] font-medium',
                                  verifyToneFor(test),
                                )}
                              >
                                {verifyLabelFor(test)}
                              </span>
                            )}
                          </div>
                        )
                      })
                    )}
                  </div>
                  <div className="flex flex-none items-center justify-between gap-2 border-t border-line px-2.5 py-1.5 text-[11.5px] text-fg-subtle">
                    <span className="tabular-nums">
                      {formatAccountSelection(selectedPersonas.length, personas.length)}
                    </span>
                    <Popover.Close className="h-6 cursor-pointer rounded-[5px] border-0 bg-transparent px-[7px] text-[11.5px] font-medium text-accent shadow-none hover:bg-hover">
                      Done
                    </Popover.Close>
                  </div>
                </Popover.Popup>
              </Popover.Positioner>
            </Popover.Portal>
          </Popover.Root>

          {chips.visible.length > 0 && (
            <div
              className="flex min-w-0 flex-wrap gap-1.5"
              role="group"
              aria-label="Selected test accounts"
              data-slot="account-chips"
            >
              {chips.visible.map(persona => (
                <PersonaPill
                  key={persona.id}
                  persona={persona}
                  selected
                  test={personaTests[persona.id]}
                  onToggle={() => toggle(persona.id)}
                  onTestPersona={onTestPersona}
                />
              ))}
              {chips.overflow > 0 && (
                <button
                  type="button"
                  data-slot="account-chip-overflow"
                  aria-label={`Show ${chips.overflow} more selected test accounts`}
                  className="h-[26px] cursor-pointer whitespace-nowrap rounded-full border border-line-2 bg-sunk px-2.5 text-[11.5px] font-medium tabular-nums text-fg-muted shadow-none hover:bg-hover hover:text-fg"
                  onClick={() => setOpen(true)}
                >
                  {`+${chips.overflow}`}
                </button>
              )}
            </div>
          )}
        </>
      )}
    </div>
  )
}
