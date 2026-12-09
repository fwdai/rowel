import { isMobile } from '@/lib/platform'
import SubpageScroller from '../../../SubpageScroller'
import Automatic from './Automatic'
import Saves from './Saves'

// Sync & backup › Back up the vault: backups made by themselves on a computer,
// then a file of each lockbox to save. Bringing one back is the overview's
// other row, not a step from here.
export default function BackupSubpage() {
  return (
    <SubpageScroller testid="settings-backup">
      {/* No heading over the cards: the page's own title is the heading.
          Automatic backups are the desktop's alone. */}
      {!isMobile && <Automatic />}
      <Saves />
    </SubpageScroller>
  )
}
