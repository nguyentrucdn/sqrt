const a = fs.openSync(`/proc/${pid}/mem`, 'r') // finds
const b = fs.openSync('/proc/' + pid + '/mem') // finds
lib.ReadProcessMemory(handle, address, buffer, size, null) // finds
