import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import CopyButton from '@/components/elements/CopyButton'

// Config for the user to paste where Rowel does not write, under a line that
// says where it goes: shown as it is to be pasted, with its copy button, as
// Command line tool shows its path.
export default function ConfigLine({
  caption,
  value,
  testid
}: {
  caption: ReactNode
  value: string
  testid: string
}) {
  const { t } = useTranslation()
  return (
    <div className="text-sm text-text2">
      {caption}
      <div className="mt-1 flex items-center gap-2">
        <code
          className="min-w-0 flex-1 font-mono break-all whitespace-pre-wrap text-text select-text"
          data-testid={testid}
        >
          {value}
        </code>
        <CopyButton value={value} title={t('Copy')} testid={`${testid}-copy`} stay />
      </div>
    </div>
  )
}
