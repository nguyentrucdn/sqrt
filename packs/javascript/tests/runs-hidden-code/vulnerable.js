eval(atob('YQ==')) // finds
const code = Buffer.from(text, 'base64').toString()
new Function(code)() // finds
execSync(Buffer.from(parts.join(''), 'hex').toString()) // finds
vm.runInThisContext(zlib.gunzipSync(blob).toString()) // finds
