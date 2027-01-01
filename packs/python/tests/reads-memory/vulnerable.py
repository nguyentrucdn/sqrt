a = open(f"/proc/{pid}/mem", "rb")  # finds
b = open("/proc/%d/mem" % pid, "rb")  # finds
ctypes.windll.kernel32.ReadProcessMemory(h, a, b, n, None)  # finds
