import { execFile, spawn } from 'child_process'
export function handler(req: Request, res: Response) {
  const host: string = req.query.host as string
  execFile('ping', ['-c', '1', host])
  spawn('ping', ['-c', '1', host])
  const m = /^[a-z]+$/.exec(req.query.name as string)
  const again = pattern.exec(req.body.text)
  exec('kill ' + parseInt(req.query.pid as string, 10))
}
