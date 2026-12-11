import { useTranslation } from 'react-i18next'
import { providerName, type WebDavLogin } from '@/api/provider'
import ProviderMark from '../ProviderMark'
import SettingsRow from '../SettingsRow'
import { providerHint } from '../providerCopy'
import { CARD } from '../tokens'
import WebDavForm from '.'

interface Props {
  onConnect: (login: WebDavLogin) => void
  onCancel: () => void
  testid: string
}

/**
 * The WebDAV form where Settings lists the providers: a card of its own,
 * headed like the provider's row in the list it replaces.
 */
export default function WebDavCard({ onConnect, onCancel, testid }: Props) {
  const { t } = useTranslation()
  return (
    <div className={CARD}>
      <SettingsRow
        icon={<ProviderMark provider="webDav" size={16} />}
        label={providerName('webDav')}
        description={providerHint(t, 'webDav')}
        testid={`${testid}-row`}
      >
        <WebDavForm onConnect={onConnect} onCancel={onCancel} testid={testid} />
      </SettingsRow>
    </div>
  )
}
