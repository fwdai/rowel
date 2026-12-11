import { useTranslation } from 'react-i18next'
import SwitchRow from './SwitchRow'

interface Props {
  value: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  testidPrefix: string
}

// The lockbox's agent-access switch: off by default, and the one thing that
// decides whether a rule or a grant can ever name an item in it. The note is
// the plain-language consequence, since "agents" alone says nothing about
// what happens while the vault is open.
export default function AgentsToggle({ value, onChange, disabled, testidPrefix }: Props) {
  const { t } = useTranslation()
  return (
    <SwitchRow
      label={t('Agents can use items in this lockbox')}
      note={t(
        'While {{appName}} is unlocked, an agent with a standing rule uses items here without asking.'
      )}
      name="agents"
      value={value}
      onChange={onChange}
      disabled={disabled}
      testid={`${testidPrefix}-agents`}
    />
  )
}
