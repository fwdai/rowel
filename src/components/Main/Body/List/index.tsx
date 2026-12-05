import { useUi } from '@/store'
import Manager from './Manager'
import HealthList from '../../Health/List'

export default function List() {
  const view = useUi(state => state.view)
  return view === 'health' ? <HealthList /> : <Manager />
}
