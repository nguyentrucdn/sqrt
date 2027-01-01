const a = fs.readFileSync('/proc/meminfo')
const b = fs.readFileSync(`/proc/${pid}/stat`)
const c = process.memoryUsage()
