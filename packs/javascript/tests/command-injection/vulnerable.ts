import { exec, execSync, spawn } from 'child_process'
import * as cp from 'child_process'
export function handler(req: Request, res: Response) {
  const host: string = req.query.host as string
  exec('ping -c 1 ' + host) // finds
  execSync(`nslookup ${req.body.name}`) // finds
  cp.exec('ls ' + req.params.dir, () => {}) // finds
  spawn('sh', ['-c', host], { shell: true }) // finds
}
