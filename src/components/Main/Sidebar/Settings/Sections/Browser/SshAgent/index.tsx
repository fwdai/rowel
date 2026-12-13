import { useTranslation } from 'react-i18next'
import type { BrowserStatus } from '@/api/browser'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { SshGlyph } from '@/components/Main/icons'
import ConfigLine from './ConfigLine'

const GIT_SIGNING = 'git config --global gpg.format ssh\ngit config --global commit.gpgsign true'

// The SSH agent card: its switch — its own, not the Agents one — and, while
// it is on, what points SSH and git at it: the `IdentityAgent` line for
// ~/.ssh/config and the git settings that sign commits with SSH. Both are for
// the user to paste; Rowel writes neither file. The signing key itself is
// copied from the SSH item it is, and git's ssh-keygen reads no ssh config,
// so it finds the agent only through SSH_AUTH_SOCK.
export default function SshAgent({
  sshAgent,
  busy,
  onToggle
}: {
  sshAgent: BrowserStatus['sshAgent']
  busy: boolean
  onToggle: (enabled: boolean) => void
}) {
  const { t } = useTranslation()
  const label = t('Sign with SSH keys from the open lockbox')

  return (
    <SettingsGroup label={t('SSH agent')}>
      <SettingsRow
        label={label}
        icon={<SshGlyph />}
        iconActive={sshAgent.enabled}
        description={t(
          'SSH and git ask {{appName}} for each signature: a grant you approve, or a rule you wrote. The key never leaves {{appName}}. Off by default.'
        )}
        control={
          <Toggle
            name="sshAgent"
            checked={sshAgent.enabled}
            disabled={busy}
            onChange={onToggle}
            aria-label={label}
            testid="settings-ssh-agent-toggle"
          />
        }
        testid="settings-ssh-agent-row"
      >
        {sshAgent.enabled && (
          <div className="flex flex-col gap-3">
            <p className="text-sm text-text2" data-testid="settings-ssh-agent-offers">
              {t(
                '{{appName}} offers the Ed25519 and ECDSA keys in the open lockbox. RSA keys are not offered, and no key is offered while {{appName}} is locked.'
              )}
            </p>
            <ConfigLine
              caption={t('Add at the top of ~/.ssh/config:')}
              value={`IdentityAgent "${sshAgent.socket}"`}
              testid="settings-ssh-agent-config"
            />
            <ConfigLine
              caption={t('To sign git commits with SSH, run:')}
              value={GIT_SIGNING}
              testid="settings-ssh-agent-git"
            />
            <p className="text-sm text-text2">
              {t(
                'Then copy the Git signing line from the SSH key you sign with. git signs through ssh-keygen, which finds the agent only through SSH_AUTH_SOCK: set it to the path above where git runs.'
              )}
            </p>
          </div>
        )}
      </SettingsRow>
    </SettingsGroup>
  )
}
