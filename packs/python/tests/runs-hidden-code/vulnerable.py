import base64, zlib, marshal
exec(base64.b64decode("YQ=="))  # finds
code = zlib.decompress(blob)
exec(compile(code, "x", "exec"))  # finds
exec(marshal.loads(blob))  # finds
os.system(bytes.fromhex(text).decode())  # finds
