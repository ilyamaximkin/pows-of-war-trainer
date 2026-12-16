# Read/write process memory helper (Windows, own-user processes).
import ctypes, struct, subprocess
from ctypes import wintypes

k32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x10
PROCESS_VM_WRITE = 0x20
PROCESS_VM_OPERATION = 0x8
PROCESS_QUERY_INFORMATION = 0x400

class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD),("th32ModuleID",wintypes.DWORD),("th32ProcessID",wintypes.DWORD),
                ("GlblcntUsage",wintypes.DWORD),("ProccntUsage",wintypes.DWORD),("modBaseAddr",ctypes.POINTER(ctypes.c_byte)),
                ("modBaseSize",wintypes.DWORD),("hModule",wintypes.HMODULE),("szModule",wintypes.WCHAR*256),("szExePath",wintypes.WCHAR*260)]

def find_pid(name="Pawns OF WAR.exe"):
    out = subprocess.check_output(['tasklist','/FI',f'IMAGENAME eq {name}','/FO','CSV','/NH'], text=True)
    for line in out.splitlines():
        if name.lower() in line.lower():
            return int(line.split(',')[1].strip('"'))
    return None

def get_module_base(pid, modname="GameAssembly.dll"):
    hs = k32.CreateToolhelp32Snapshot(0x08 | 0x10, pid)
    me = MODULEENTRY32W(); me.dwSize = ctypes.sizeof(MODULEENTRY32W)
    ok = k32.Module32FirstW(hs, ctypes.byref(me))
    base = None
    while ok:
        if me.szModule.lower() == modname.lower():
            base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value
            break
        ok = k32.Module32NextW(hs, ctypes.byref(me))
    k32.CloseHandle(hs)
    return base

class Mem:
    def __init__(self, pid):
        self.h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, False, pid)
        if not self.h:
            raise RuntimeError("OpenProcess failed (err %d)" % ctypes.GetLastError())
    def read(self, addr, size):
        buf = (ctypes.c_char * size)()
        n = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, size, ctypes.byref(n)):
            return None
        return buf.raw[:n.value]
    def write(self, addr, data: bytes):
        n = ctypes.c_size_t(0)
        buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
        if not k32.WriteProcessMemory(self.h, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(n)):
            raise RuntimeError("WriteProcessMemory failed at %#x (err %d)" % (addr, ctypes.GetLastError()))
        return n.value
    def q(self, addr):
        b = self.read(addr, 8)
        return struct.unpack('<Q', b)[0] if b else None
    def w_i32(self, addr, v):
        self.write(addr, struct.pack('<i', v))
    def w_f32(self, addr, v):
        self.write(addr, struct.pack('<f', v))
    def close(self):
        k32.CloseHandle(self.h)
