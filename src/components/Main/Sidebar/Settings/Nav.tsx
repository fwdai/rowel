import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import type { Section } from '@/store'
import { LABEL } from '@/components/elements/tokens'
import Footer from './Footer'
import { GROUPS, SECTIONS } from './sections'

interface Props {
  section: Section
  onSelect: (section: Section) => void
  /** Every other section is out of reach for now (see `settingsLocked`). */
  disabled?: boolean
}

export default function Nav({ section, onSelect, disabled = false }: Props) {
  const { t } = useTranslation()

  return (
    // No title of its own: the section names the dialog in the header beside
    // it, and a second 20px heading on the same line only competed with it.
    <nav className="flex w-[240px] flex-none flex-col border-r border-line bg-rail p-4">
      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">
        {GROUPS.map((group, index) => (
          <div key={group.key}>
            <div className={cx(LABEL, 'px-2 pb-2', index === 0 ? 'pt-1.5' : 'pt-5')}>
              {t(group.label)}
            </div>
            <ul className="m-0 flex flex-col gap-0.5 p-0">
              {SECTIONS.filter(item => item.group === group.key).map(({ key, label, Glyph }) => {
                const active = key === section
                return (
                  <li key={key}>
                    <button
                      type="button"
                      aria-current={active ? 'page' : undefined}
                      data-testid={`settings-nav-${key}`}
                      disabled={disabled && !active}
                      onClick={() => onSelect(key)}
                      className={cx(
                        'group flex h-10 w-full items-center gap-2.5 rounded-sm px-2 text-left text-base transition-colors',
                        active
                          ? 'bg-lens font-medium text-text shadow-lens'
                          : 'text-text2 hover:bg-hover hover:text-text focus-visible:bg-hover',
                        disabled && !active ? 'cursor-default opacity-50' : 'cursor-pointer'
                      )}
                    >
                      {/* The glyph a tier under the label: a 16px stroke lays
                          down more ink than 13px text, so the same token reads
                          darker on it. text3 is the glyph tier for exactly
                          that, and hover lifts both to the full ink together.
                          The selected tile takes the accent wash a lit
                          SettingsRow tile does, not the fill: "you are here"
                          is the lens, as on the rail, and the accent is for
                          verbs. */}
                      <span
                        className={cx(
                          'grid h-7 w-7 flex-none place-items-center rounded-sm transition-colors',
                          active
                            ? 'bg-accent-soft text-accent'
                            : 'bg-tile text-text3 group-hover:text-text'
                        )}
                      >
                        <Glyph size={16} />
                      </span>
                      <span className="min-w-0 flex-1 truncate">{t(label)}</span>
                    </button>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </div>
      <Footer />
    </nav>
  )
}
