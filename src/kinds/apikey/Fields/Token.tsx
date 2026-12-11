import { t } from '@/i18n'
import Panel from '@/components/elements/Panel'
import { Field, useFields } from '@/components/elements/fields'
import { filled, normalizeUrl } from '@/components/elements/fields/formats'

// Rowel exchanges the refresh token only over HTTPS; saying so at the box beats
// a refusal at the first request.
const httpsError = (value: string): string =>
  value.trim().toLowerCase().startsWith('https://') ? '' : t('Not an HTTPS address')

/**
 * How a key mints short-lived tokens, when it does: the OAuth token endpoint
 * its refresh token — the key itself — is exchanged at, the client it is
 * exchanged as, and that client's secret, masked like the key. Reading, a key
 * that mints nothing has no panel.
 */
export default function Token() {
  const { entry, set } = useFields()
  const mints =
    !!set || filled(entry.tokenUrl) || filled(entry.clientId) || filled(entry.clientSecret)
  if (!mints) return null

  return (
    <Panel>
      <Field
        name="tokenUrl"
        label="Token URL"
        placeholder="https://auth.example.com/oauth/token"
        normalize={normalizeUrl}
        check={httpsError}
      />
      <Field name="clientId" label="Client ID" />
      <Field name="clientSecret" label="Client secret" secure placeholder="••••••••" />
    </Panel>
  )
}
