import { useTranslation } from 'react-i18next'
import type { LocalAgent } from '@/api/browser'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'

// The quiet line under a connected agent's row: how many of its servers keep
// keys in plain text, with the way to secure them, or — once none do — how
// many start through Rowel. The row shows it only when there is one.
export default function Plaintext({
  agent,
  disabled,
  onSecure
}: {
  agent: LocalAgent
  disabled: boolean
  onSecure: () => void
}) {
  const { t } = useTranslation()
  const testid = `settings-local-agent-${agent.id}`

  if (agent.plaintext.length > 0)
    return (
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Note testid={`${testid}-plaintext`} className="min-w-0 flex-1">
          {t('{{count}} servers keep keys in plain text', { count: agent.plaintext.length })}
        </Note>
        <Button
          variant="pale"
          size="md"
          disabled={disabled}
          onClick={onSecure}
          testid={`${testid}-secure`}
        >
          {t('Secure…')}
        </Button>
      </div>
    )

  return (
    <Note tone="good" testid={`${testid}-secured`}>
      {t('{{count}} servers start through {{appName}}', { count: agent.secured })}
    </Note>
  )
}
