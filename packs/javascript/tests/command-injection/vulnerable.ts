import { exec, execSync, spawn } from 'child_process'
import * as cp from 'child_process'
export function handler(req: Request, res: Response) {
  const host: string = req.query.host as string
  exec('ping -c 1 ' + host) // finds
  execSync(`nslookup ${req.body.name}`) // finds
  cp.exec('ls ' + req.params.dir, () => {}) // finds
  spawn('sh', ['-c', host], { shell: true }) // finds
}
const execAsync = promisify(exec)
export async function second(req: Request, res: Response) {
  await execAsync('ping ' + req.query.host) // finds
  execFile('sh', ['-c', req.query.cmd]) // finds
  spawn('bash', ['-c', req.query.cmd]) // finds
  const { cmd } = await req.json()
  execSync(`ls ${cmd}`) // finds
}
app.get('/c', (c) => {
  exec('ls ' + c.req.query('dir')) // finds
})
