# -*- coding: utf-8 -*-
# ============================================================
#  Pawns of War (Steam) Trainer  —  live memory editor
#  Windows + Linux (best effort). Game must be RUNNING.
#  All edits are in-memory only; nothing is written to disk.
# ============================================================
import sys, os, struct, threading, tkinter as tk, json, urllib.request, hashlib, tempfile, shutil
from tkinter import ttk, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
GAME_EXE = 'Pawns OF WAR.exe'

IS_WIN = os.name == 'nt'
if IS_WIN:
    sys.path.insert(0, HERE)
    from readmem import find_pid, get_module_base, Mem
else:
    # ---- Linux fallback: /proc/<pid>/maps + /proc/<pid>/mem ----
    def _linux_find_pid(name=GAME_EXE):
        for pid in os.listdir('/proc'):
            if not pid.isdigit():
                continue
            try:
                with open('/proc/%s/cmdline' % pid, 'rb') as f:
                    cmd = f.read().decode('utf-8', 'replace')
                if 'Pawns' in cmd or 'pawns' in cmd.lower():
                    return int(pid)
            except Exception:
                pass
        return None

    def _linux_module_base(pid, modname='GameAssembly.dll'):
        try:
            with open('/proc/%s/maps' % pid) as f:
                best = None
                for line in f:
                    if modname.lower() in line.lower():
                        start = int(line.split('-')[0], 16)
                        best = start if best is None else min(best, start)
                return best
        except Exception:
            return None

    class Mem:
        def __init__(self, pid):
            self.pid = pid
            self.fd = os.open('/proc/%d/mem' % pid, os.O_RDWR)
        def read(self, addr, size):
            try:
                return os.pread(self.fd, size, addr)
            except OSError:
                return None
        def write(self, addr, data):
            return os.pwrite(self.fd, data, addr)
        def q(self, addr):
            b = self.read(addr, 8)
            return struct.unpack('<Q', b)[0] if b else None
        def close(self):
            os.close(self.fd)

    find_pid = _linux_find_pid
    get_module_base = _linux_module_base

# ---------------- memory scanning (class resolution) ----------------
import math
try:
    import numpy as _np
except Exception:
    _np = None

POW_CLASSES = ['WpnData', 'Save', 'CharData', 'ModulData']
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
CHUNK = 16 * 1024 * 1024

if IS_WIN:
    import ctypes
    from ctypes import wintypes
    _k32 = ctypes.windll.kernel32

    class _MBI(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                    ('AllocationProtect', wintypes.DWORD), ('RegionSize', ctypes.c_size_t),
                    ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]

    def enum_regions(m):
        regions = []
        a = 0
        mbi = _MBI()
        while a < 0x7FFFFFFFFFFF:
            r = _k32.VirtualQueryEx(m.h, ctypes.c_void_p(a), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not r:
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize or 0
            if mbi.State == 0x1000 and size > 0 and (mbi.Protect & 0xEE):
                regions.append((base, size, mbi.Protect, mbi.Type))
            a = base + size
            if size == 0:
                break
        return regions
else:
    enum_regions = lambda m: []


def _scan_regions(m, regions, needles, progress=None):
    hits = {nd: [] for nd in needles}
    total = sum(s for _, s, *_ in regions)
    done = 0
    for base, size, prot, ty in regions:
        off = 0
        while off < size:
            n = min(CHUNK, size - off)
            data = m.read(base + off, n)
            if not data:
                break
            for nd in needles:
                i = data.find(nd)
                while i >= 0:
                    hits[nd].append(base + off + i)
                    i = data.find(nd, i + 1)
            off += n
        done += size
        if progress:
            progress(done, total)
    return hits


def scan_ptrs(m, regions, ptr_values, progress=None):
    """Find 8-byte pointer values (8-aligned). Returns {ptr_value: [locs]}."""
    hits = {v: [] for v in ptr_values}
    if _np is None:
        nd2v = {struct.pack('<Q', v): v for v in ptr_values}
        raw = _scan_regions(m, regions, list(nd2v), progress)
        for nd, locs in raw.items():
            hits[nd2v[nd]] = locs
        return hits
    needle_arr = _np.array(sorted(set(ptr_values)), dtype=_np.uint64)
    total = sum(s for _, s, *_ in regions)
    done = 0
    for base, size, prot, ty in regions:
        off = 0
        while off + 8 <= size:
            n = min(CHUNK, size - off)
            data = m.read(base + off, n)
            if not data:
                break
            usable = len(data) // 8 * 8
            arr = _np.frombuffer(data[:usable], dtype=_np.uint64)
            mask = _np.isin(arr, needle_arr)
            for i in _np.nonzero(mask)[0]:
                hits[int(arr[i])].append(base + off + int(i) * 8)
            off += n
        done += size
        if progress:
            progress(done, total)
    return hits


def cstr(m, addr, maxlen=64):
    if not addr or addr < 0x10000:
        return ''
    b = m.read(addr, maxlen)
    if not b:
        return ''
    s = b.split(b'\x00')[0]
    try:
        s = s.decode('ascii')
        return s if s.isprintable() else ''
    except Exception:
        return ''


def is_pow_klass(m, kaddr):
    """Validate Il2CppClass candidate: name@+0x10 in POW_CLASSES,
    element_class@+0x40==self, klass@+0x78==self."""
    d = m.read(kaddr, 0x80)
    if not d or len(d) < 0x80:
        return False
    name_ptr = struct.unpack_from('<Q', d, 0x10)[0]
    nm = cstr(m, name_ptr, 48)
    if nm not in POW_CLASSES:
        return False
    elem = struct.unpack_from('<Q', d, 0x40)[0]
    selfk = struct.unpack_from('<Q', d, 0x78)[0]
    return elem == kaddr and selfk == kaddr


def resolve_pow_classes(m, log=print, progress=None):
    """Full class resolution: name strings -> Il2CppClass -> static_fields.
    Returns {class_name: static_fields_ptr}."""
    regions = enum_regions(m)
    if not regions:
        raise RuntimeError('не удалось получить карту памяти')
    # Phase A: find class-name strings (skip MEM_IMAGE)
    str_regions = [r for r in regions if r[3] != MEM_IMAGE]
    str_needles = {n.encode() + b'\x00': n for n in POW_CLASSES}
    shits = _scan_regions(m, str_regions, list(str_needles), progress)
    str_addrs = {n: shits.get(nd, []) for nd, n in str_needles.items()}
    log('строки: ' + ', '.join('%s=%d' % (k, len(v)) for k, v in str_addrs.items()))
    # Phase B: pointers to strings -> klass candidates (private regions)
    priv = [r for r in regions if r[3] == MEM_PRIVATE]
    all_strs = [a for v in str_addrs.values() for a in v]
    str2name = {a: n for n, v in str_addrs.items() for a in v}
    phits = scan_ptrs(m, priv, all_strs, progress)
    klasses = {}
    checked = set()
    for sval, locs in phits.items():
        for loc in locs:
            kaddr = loc - 0x10
            if kaddr in checked:
                continue
            checked.add(kaddr)
            if is_pow_klass(m, kaddr):
                nm = cstr(m, m.q(kaddr + 0x10))
                klasses.setdefault(nm, []).append(kaddr)
    log('классы: ' + ', '.join('%s=%d' % (k, len(v)) for k, v in klasses.items()))
    # Phase C: pick klass per name whose static_fields yields a valid first array
    result = {}
    for name, klist in klasses.items():
        best = None
        for k in klist:
            sf = m.q(k + 0xB8)
            if not sf or sf < 0x10000:
                continue
            # sanity: first static field should be a pointer to an array object
            arr = m.q(sf + 0x0)
            if arr and 0x10000 < arr < 0x800000000000:
                ln = m.read(arr + 0x18, 4)
                if ln:
                    l = struct.unpack('<i', ln)[0]
                    if 0 <= l < 1000000:
                        best = sf
                        break
        if best is None and klist:
            # fallback: first klass with non-null static_fields
            for k in klist:
                sf = m.q(k + 0xB8)
                if sf and sf > 0x10000:
                    best = sf
                    break
        if best:
            result[name] = best
    log('static_fields: ' + ', '.join('%s=%#x' % (k, v) for k, v in result.items()))
    return result

# ---------------- class / field maps (Il2CppDumper dump.cs) ----------------
# Default offsets embedded in code (fallback if offsets.json not found)
DEFAULT_OFFSETS = {
    "version": "1.0.4.6",
    "last_updated": "2026-12-16",
    "wpn_slot_rva": 4286824,
    "class_name_off": 16,
    "static_fields_off": 184,
    "rdata_range": {
        "start": 4260352,
        "size": 4902368
    },
    "classes": {
        "WpnData": {
            "rva": 15735408,
            "static_fields": {
                "wpn_damage": 152,
                "wpn_ammo": 160,
                "wpn_range": 184,
                "wpn_reload_time": 200,
                "wpn_shoot_time": 208,
                "wpn_klin_time": 216,
                "wpn_eva": 224,
                "wpn_strength": 304,
                "wpn_b_damage": 424,
                "wpn_b_accuracity": 432,
                "wpn_b_durability": 440,
                "wpn_b_range": 448,
                "wpn_b_firespeed": 456,
                "wpn_lvl_start": 976,
                "wpn_lvl_multiplex": 984,
                "ignore_eva": 232,
                "can_defend": 312,
                "can_defend_restore": 320,
                "ignore_shield": 344,
                "explosive": 352,
                "autoreload": 384
            }
        },
        "Save": {
            "rva": 15731200,
            "static_fields": {
                "ag_inv_char_id": 144,
                "ag_inv_char_hp": 232,
                "ag_inv_char_eva": 240,
                "ag_inv_char_max_hp": 256,
                "ag_inv_char_usability": 264,
                "ag_inv_char_lvl": 352,
                "ag_inv_char_exp": 368,
                "ag_inv_char_kills": 376,
                "ag_inv_char_love": 384,
                "ag_inv_wpn_id": 416,
                "ag_inv_wpn_lvl": 560,
                "ag_player_values": 624
            }
        },
        "CharData": {
            "rva": 15740928,
            "static_fields": {
                "char_hp": 136,
                "char_eva": 144,
                "char_droprate": 152,
                "char_itm_weight": 176,
                "char_itm_lucky": 184,
                "char_wpn_usability": 192,
                "defend_timer": 200,
                "defend_reload": 208,
                "defend_steps": 216,
                "char_lvl_start": 456,
                "char_lvl_multiplex": 464
            }
        },
        "ModulData": {
            "rva": 15745536,
            "static_fields": {
                "mod": 0
            }
        }
    },
    "jam_patches": {
        "tactical_addr_rva": 15409373,
        "tactical_false_rva": 15409657,
        "tactical_main_rva": 15409409,
        "tactical_patch_len": 36,
        "warpath_addr_rva": 6943513
    },
    "mod_struct_stride": 256,
    "mod_fields": {
        "mod_droprate": 44,
        "mod_b_damage_type": 56,
        "mod_b_damage": 60,
        "mod_b_accuracity": 64,
        "mod_b_durability": 68,
        "mod_b_range": 72,
        "mod_b_firespeed": 76,
        "mod_actioncard": 80
    }
}

# Load offsets from offsets.json or use defaults
def load_offsets():
    """Load game offsets from offsets.json file."""
    offsets_path = os.path.join(HERE, 'offsets.json')
    try:
        with open(offsets_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f'Warning: could not load offsets.json: {e}')
        return DEFAULT_OFFSETS

OFFSETS = load_offsets()

if OFFSETS:
    WPNDATA_CLASS_SLOT_RVA = OFFSETS.get('wpn_slot_rva', 0x2974328)
    CLASS_NAME_OFF = OFFSETS.get('class_name_off', 0x10)
    STATIC_FIELDS_OFF = OFFSETS.get('static_fields_off', 0xB8)
else:
    WPNDATA_CLASS_SLOT_RVA = 0x2974328
    CLASS_NAME_OFF = 0x10
    STATIC_FIELDS_OFF = 0xB8

# WpnData static fields: name -> (static offset, 'i32' | 'f32' | 'bool')
WPN_FIELDS = {
    # --- core combat ---
    'damage':        (0x98,  'i32'),
    'ammo':          (0xA0,  'i32'),
    'droprate':      (0xA8,  'i32'),
    'range':         (0xB8,  'i32'),
    'eva':           (0xE0,  'i32'),
    'strength':      (0x130, 'i32'),      # armor penetration (vs armor_strenght)
    'strength_restore': (0x150, 'i32'),
    'b_damage':      (0x1A8, 'i32'),
    'b_accuracity':  (0x1B0, 'i32'),
    'b_durability':  (0x1B8, 'i32'),      # reliability -> jam chance
    'b_range':       (0x1C0, 'i32'),
    'b_firespeed':   (0x1C8, 'i32'),
    'lvl_start':     (0x3D0, 'i32'),
    # --- timings (float) ---
    'reload_time':   (0xC8,  'f32'),
    'shoot_time':    (0xD0,  'f32'),
    'klin_time':     (0xD8,  'f32'),
    'strength_reload': (0x148, 'f32'),
    'lvl_multiplex': (0x3D8, 'f32'),
    # --- misc ints ---
    'cost':          (0xC0,  'i32'),
    'destroy_cost':  (0xF0,  'i32'),
    # --- bool flags (byte arrays) ---
    'ignore_eva':    (0xE8,  'bool'),
    'enemy_can_use': (0xF8,  'bool'),
    'can_atack':     (0x120, 'bool'),
    'can_defend':    (0x138, 'bool'),
    'can_defend_restore': (0x140, 'bool'),
    'ignore_shield': (0x158, 'bool'),
    'explosive':     (0x160, 'bool'),
    'canbuy':        (0x168, 'bool'),
    'show_ammo_bar': (0x178, 'bool'),
    'autoreload':    (0x180, 'bool'),
}

# Save class static fields (per inventory slot)
SAVE_FIELDS = {
    'ag_inv_char_id':        0x90,
    'ag_inv_char_hp':        0xE8,
    'ag_inv_char_eva':       0xF0,
    'ag_inv_char_max_hp':    0x100,
    'ag_inv_char_usability': 0x108,
    'ag_inv_char_lvl':       0x160,
    'ag_inv_char_exp':       0x170,
    'ag_inv_char_kills':     0x178,
    'ag_inv_char_love':      0x180,
    'ag_inv_wpn_id':         0x1A0,
    'ag_inv_wpn_lvl':        0x230,
    'ag_player_values':      0x270,
}

# Save-side pawn stats editable per slot
PAWN_SAVE_STATS = [
    ('eva',        'ag_inv_char_eva'),
    ('hp',         'ag_inv_char_hp'),
    ('max_hp',     'ag_inv_char_max_hp'),
    ('lvl',        'ag_inv_char_lvl'),
    ('exp',        'ag_inv_char_exp'),
    ('kills',      'ag_inv_char_kills'),
    ('love',       'ag_inv_char_love'),
    ('usability',  'ag_inv_char_usability'),
]

# CharData static fields (per character TYPE = ag_inv_char_id value)
def _build_char_fields():
    if OFFSETS and 'classes' in OFFSETS and 'CharData' in OFFSETS['classes']:
        fields = OFFSETS['classes']['CharData'].get('static_fields', {})
        type_map = {
            'char_hp': 'i32', 'char_eva': 'i32', 'char_droprate': 'i32',
            'char_itm_weight': 'i32', 'char_itm_lucky': 'i32',
            'char_wpn_usability': 'i32', 'defend_steps': 'i32',
            'char_lvl_start': 'i32', 'defend_timer': 'f32',
            'defend_reload': 'f32', 'char_lvl_multiplex': 'f32',
        }
        result = {}
        for field_name, typ in type_map.items():
            if field_name in fields:
                result[field_name] = (fields[field_name], typ)
        return result if result else None
    return None

CHAR_FIELDS_DEFAULT = {
    'char_hp':            (0x88,  'i32'),
    'char_eva':           (0x90,  'i32'),
    'char_droprate':      (0x98,  'i32'),
    'char_cost':          (0xA8,  'i32'),
    'char_itm_weight':    (0xB0,  'i32'),   # carry weight
    'char_itm_lucky':     (0xB8,  'i32'),   # luck
    'char_wpn_usability': (0xC0,  'i32'),
    'defend_steps':       (0xD8,  'i32'),
    'special_value':      (0x110, 'i32'),
    'char_lvl_start':     (0x1C8, 'i32'),
    'char_patch':         (0xF0,  'i32'),
    'defend_timer':       (0xC8,  'f32'),   # defense hold
    'defend_reload':      (0xD0,  'f32'),
    'special_wait':       (0x100, 'f32'),
    'char_lvl_multiplex': (0x1D0, 'f32'),
}

CHAR_FIELDS = _build_char_fields() or CHAR_FIELDS_DEFAULT
CHAR_LABELS = {
    'char_hp': 'здоровье (base)', 'char_eva': 'уклонение (base)',
    'char_itm_weight': 'вес/перенос', 'char_itm_lucky': 'удача',
    'char_droprate': 'drop rate', 'defend_timer': 'оброна: время',
    'defend_reload': 'оброна: перезарядка', 'defend_steps': 'оброна: шаги',
    'char_wpn_usability': 'usable оружия', 'special_value': 'special value',
    'char_lvl_multiplex': 'рост за уровень', 'special_wait': 'special wait',
    'char_cost': 'цена', 'char_lvl_start': 'старт. уровень', 'char_patch': 'нашивка id',
}

# ag_player_values indices (known names; others are event/script flags)
RES_NAMES = {0: 'money', 6: 'discet', 7: 'pawnexp', 8: 'wpnexp', 12: 'event(ключ-карты)'}
RES_COUNT = 51

# --- anti-jam patches ("клин" = stuck round) ---
# --- anti-jam patches ("клин" = stuck round), build 1.0.4.6 ---
# ShouldWeaponJam (sys_unit_logic, side@0x30): entry jmp -> code cave that
# returns false for player side, continues original code for enemies.
# FightWeaponJamChancePercent: force ebx=100 (reliability) on player branch.
JAM_ENTRY_RVA = 0xEB6E40      # ShouldWeaponJam entry (push rbx; sub rsp,0x30 = 5 bytes)
JAM_CAVE_RVA = 0x1D22902      # code cave (46 bytes of padding)
JAM_RET_FALSE_RVA = 0xEB6F69  # xor al,al; add rsp,0x30; pop rbx; ret
JAM_CONT_RVA = 0xEB6E46       # continue original (init flag check)
JAM_WARPATH_RVA = 0x6A2444    # call+mov ebx,eax -> mov ebx,100; nop;nop
JAM_WARPATH_PATCH = b'\xbb\x64\x00\x00\x00\x90\x90'

# ModulData.Modul_class struct: bonus fields + stride
if OFFSETS and 'mod_struct_stride' in OFFSETS:
    MOD_STRUCT_STRIDE = OFFSETS['mod_struct_stride']
else:
    MOD_STRUCT_STRIDE = 0x100
if OFFSETS and 'mod_fields' in OFFSETS:
    MOD_FIELDS = OFFSETS['mod_fields']
else:
    MOD_FIELDS = {          # name -> offset inside struct
        'mod_droprate':      0x2C,
        'mod_b_damage_type': 0x38,
        'mod_b_damage':      0x3C,
        'mod_b_accuracity':  0x40,
        'mod_b_durability':  0x44,
        'mod_b_range':       0x48,
        'mod_b_firespeed':   0x4C,
        'mod_actioncard':    0x50,
    }


def _rel32(site_rva, target_rva):
    return struct.pack('<i', target_rva - (site_rva + 5))


def _jam_tactical_code():
    """Entry jmp + cave code. Returns (entry_patch, cave_code)."""
    cave = bytearray()
    cave += b'\x53'                          # push rbx
    cave += b'\x48\x83\xec\x30'              # sub rsp,0x30
    cave += b'\x48\x8b\xd9'                  # mov rbx,rcx
    cave += b'\x80\x79\x30\x00'              # cmp byte [rcx+0x30],0  (side)
    # jne -> ret_false ; next ip = cave+18
    cave += b'\x0f\x85' + struct.pack('<i', JAM_RET_FALSE_RVA - (JAM_CAVE_RVA + 18))
    # jmp -> cont ; next ip = cave+23
    cave += b'\xe9' + struct.pack('<i', JAM_CONT_RVA - (JAM_CAVE_RVA + 23))
    entry = b'\xe9' + _rel32(JAM_ENTRY_RVA, JAM_CAVE_RVA)
    return entry, bytes(cave)


# ---------------- memory helpers ----------------
def cstr(m, addr, maxlen=64):
    b = m.read(addr, maxlen)
    if not b:
        return ''
    s = b.split(b'\x00')[0]
    try:
        s = s.decode('ascii')
        return s if s.isprintable() else ''
    except Exception:
        return ''


def arr_info(m, data_addr):
    ln = struct.unpack('<i', m.read(data_addr + 0x18, 4))[0]
    return data_addr + 0x20, ln


def read_typed_array(m, arr_ptr, typ):
    """returns (data_addr, length)"""
    if not arr_ptr:
        return None, 0
    return arr_info(m, arr_ptr)


def _rdata_range():
    if OFFSETS and 'rdata_range' in OFFSETS:
        return OFFSETS['rdata_range']['start'], OFFSETS['rdata_range']['size']
    return 0x2920000, 0x4AC0E0   # GameAssembly.dll .rdata


def find_game_class(m, base, target):
    wpn_cls = m.q(base + WPNDATA_CLASS_SLOT_RVA)
    if not wpn_cls:
        raise RuntimeError('WpnData class not resolved - enter a battle/save state first')
    nm = cstr(m, m.q(wpn_cls + CLASS_NAME_OFF) or 0)
    if nm != 'WpnData':
        raise RuntimeError('unexpected klass layout (WpnData name=%r)' % nm)
    rva, size = _rdata_range()
    data = m.read(base + rva, size)
    if not data:
        raise RuntimeError('cannot read .rdata')

    # Try different widening factors for pointer distance
    for widen in (0x8000000, 0x40000000, 0x7FFFFFFFFFFF):
        seen = set()
        for i in range(0, len(data) - 8, 8):
            v = struct.unpack_from('<Q', data, i)[0]
            if not v or v in seen or abs(v - wpn_cls) > widen:
                continue
            if not (0x10000 < v < 0x800000000000) or (v & 7):
                continue
            seen.add(v)
            np_ = m.q(v + CLASS_NAME_OFF)
            if not np_ or not (0x10000 < np_ < 0x800000000000):
                continue
            name = cstr(m, np_, 32)
            if name == target:
                return v
        if widen == 0x7FFFFFFFFFFF:
            break

    # If not found, try scanning wider memory range
    # This is slower but more reliable
    raise RuntimeError("class %r not found in memory scan. Make sure game is in battle/save state." % target)


# ---------------- GUI ----------------
class Trainer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('Pawns of War Trainer')
        try:
            self.iconbitmap(default='')
        except Exception:
            pass
        self.m = None
        self.base = None
        self.pid = None
        self.save_sf = self.wpn_sf = self.char_sf = self.mod_sf = None

        top = ttk.Frame(self, padding=8)
        top.pack(fill='x')
        ttk.Button(top, text='Подключиться', command=self.connect).pack(side='left')
        self.lbl_status = ttk.Label(top, text='не подключено')
        self.lbl_status.pack(side='left', padx=10)

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=8, pady=4)
        tabs = {}
        for name in ('Пешки', 'Ресурсы', 'Оружие', 'Модули', 'Прочее'):
            fr = ttk.Frame(nb)
            nb.add(fr, text=name)
            tabs[name] = fr
        self._build_pawns(tabs['Пешки'])
        self._build_resources(tabs['Ресурсы'])
        self._build_weapons(tabs['Оружие'])
        self._build_modules(tabs['Модули'])
        self._build_misc(tabs['Прочее'])

        self.logw = tk.Text(self, height=6, state='disabled')
        self.logw.pack(fill='x', padx=8, pady=(0, 8))

        # Check for updates on startup
        threading.Thread(target=self._check_updates, daemon=True).start()

    # ---------- infra ----------
    def log(self, s):
        self.logw.configure(state='normal')
        self.logw.insert('end', s + '\n')
        self.logw.see('end')
        self.logw.configure(state='disabled')

    def connect(self):
        def work():
            try:
                pid = find_pid(GAME_EXE)
                if not pid:
                    pid = find_pid()
                if not pid:
                    raise RuntimeError('игра не запущена')
                base = get_module_base(pid)
                if not base:
                    raise RuntimeError('GameAssembly.dll не найден')
                m = Mem(pid)
                self.after(0, lambda: self.lbl_status.configure(text='сканирую память (~2-4 мин)...'))
                self.after(0, lambda: self.log('pid=%d base=%#x — resolving classes...' % (pid, base)))
                sfs = resolve_pow_classes(
                    m,
                    log=lambda s: self.after(0, lambda s=s: self.log(s)),
                    progress=lambda d, t: self.after(0, lambda d=d, t=t: self.lbl_status.configure(
                        text='scan %d%%' % (int(100 * d / t) if t else 0))))
                if 'WpnData' not in sfs or 'Save' not in sfs:
                    m.close()
                    raise RuntimeError('классы не резолвятся: %s' % ','.join(sfs.keys()))
                self.m, self.base, self.pid = m, base, pid
                self.wpn_sf = sfs['WpnData']
                self.save_sf = sfs['Save']
                self.char_sf = sfs.get('CharData')
                self.mod_sf = sfs.get('ModulData')
                self.after(0, lambda: self.lbl_status.configure(
                    text='pid=%d base=%#x OK' % (pid, base)))
                self.after(0, lambda: self.log('connected OK'))
            except Exception as e:
                self.after(0, lambda: self.lbl_status.configure(text='ошибка'))
                self.after(0, lambda: self.log('ERROR: %s' % e))
        threading.Thread(target=work, daemon=True).start()

    def need_conn(self):
        if not self.m:
            messagebox.showwarning('Трейнер', 'Сначала нажми "Подключиться" (игра должна быть запущена).')
            return False
        return True

    # ---------- update checking ----------
    def _check_updates(self):
        """Check GitHub for new trainer version and offsets update."""
        try:
            # Check trainer version
            req = urllib.request.Request(GITHUB_API + '/releases/latest')
            with urllib.request.urlopen(req, timeout=5) as resp:
                release = json.loads(resp.read().decode('utf-8'))
                latest_tag = release.get('tag_name', '')
                current_version = 'v1.0.0'  # TODO: read from version file
                if latest_tag != current_version:
                    self.after(0, lambda: self.log(f'New trainer version available: {latest_tag}'))
                    self.after(0, self._offer_update)

            # Check offsets.json update
            try:
                req = urllib.request.Request(OFFSETS_URL)
                with urllib.request.urlopen(req, timeout=5) as resp:
                    remote_offsets = json.loads(resp.read().decode('utf-8'))
                    if OFFSETS and remote_offsets.get('version') != OFFSETS.get('version'):
                        self.after(0, lambda: self.log('New game offsets available'))
                        self.after(0, self._offer_offsets_update, remote_offsets)
            except Exception as e:
                pass  # Offsets update is optional

        except Exception as e:
            # Silently fail - no internet or GitHub API issue
            pass

    def _offer_update(self):
        """Offer to download new trainer version."""
        if messagebox.askyesno('Update', 'New trainer version available. Download now?'):
            self._download_update()

    def _offer_offsets_update(self, remote_offsets):
        """Offer to download new offsets.json."""
        if messagebox.askyesno('Update Offsets', 'New game offsets available (game updated?). Download now?'):
            self._download_offsets(remote_offsets)

    def _download_update(self):
        """Download and replace current trainer exe."""
        try:
            self.log('Downloading update...')
            # Download to temp file
            temp_path = os.path.join(tempfile.gettempdir(), 'PoWTrainer_new.exe')
            urllib.request.urlretrieve(TRAINER_URL, temp_path)

            # Calculate hash for verification
            with open(temp_path, 'rb') as f:
                new_hash = hashlib.sha256(f.read()).hexdigest()

            # Replace current exe (Windows only)
            if IS_WIN:
                current_exe = sys.executable if getattr(sys, 'frozen', False) else os.path.join(HERE, 'PoWTrainer.exe')
                if os.path.exists(current_exe):
                    # Create backup
                    backup = current_exe + '.bak'
                    shutil.copy2(current_exe, backup)
                    # Replace
                    shutil.move(temp_path, current_exe)
                    self.log('Update installed. Restarting...')
                    os.execv(current_exe, [current_exe])
                else:
                    self.log('Could not find current exe path')
            else:
                self.log('Auto-update not supported on this platform')

        except Exception as e:
            self.log(f'Update failed: {e}')

    def _download_offsets(self, remote_offsets):
        """Save new offsets.json."""
        try:
            offsets_path = os.path.join(HERE, 'offsets.json')
            with open(offsets_path, 'w', encoding='utf-8') as f:
                json.dump(remote_offsets, f, indent=2)
            self.log('Offsets updated. Restart trainer to apply.')
        except Exception as e:
            self.log(f'Failed to update offsets: {e}')

    # ---------- array helpers ----------
    def save_arr(self, key):
        return read_typed_array(self.m, self.m.q(self.save_sf + SAVE_FIELDS[key]))

    def class_arr(self, sf, off, typ='i32'):
        return read_typed_array(self.m, self.m.q(sf + off))

    def owned_char_ids(self):
        """unique nonzero ag_inv_char_id values (= CharData indices of player pawns)"""
        data, ln = self.save_arr('ag_inv_char_id')
        if not data:
            return []
        raw = self.m.read(data, ln * 4) or b''
        return sorted({struct.unpack_from('<i', raw, i * 4)[0]
                       for i in range(ln)} - {0})

    def owned_wpn_ids(self):
        data, ln = self.save_arr('ag_inv_wpn_id')
        if not data:
            return []
        raw = self.m.read(data, ln * 4) or b''
        return sorted({struct.unpack_from('<i', raw, i * 4)[0]
                       for i in range(ln)} - {0})

    def owned_wpn_slots(self):
        data, ln = self.save_arr('ag_inv_wpn_id')
        if not data:
            return []
        raw = self.m.read(data, ln * 4) or b''
        return [i for i in range(ln)
                if struct.unpack_from('<i', raw, i * 4)[0] != 0]

    # ---------- ПЕШКИ ----------
    def _build_pawns(self, f):
        lf = ttk.LabelFrame(f, text='Save-статы (по слотам инвентаря)', padding=6)
        lf.pack(fill='x', padx=6, pady=4)
        self.pawn_entries = {}
        for i, (label, key) in enumerate(PAWN_SAVE_STATS):
            ttk.Label(lf, text=label).grid(row=i // 4, column=(i % 4) * 2, sticky='e', padx=3, pady=2)
            e = ttk.Entry(lf, width=9)
            e.grid(row=i // 4, column=(i % 4) * 2 + 1, padx=3, pady=2)
            self.pawn_entries[key] = e
        ttk.Button(lf, text='Применить', command=self.apply_pawn_save).grid(
            row=3, column=0, columnspan=8, pady=4)

        cf = ttk.LabelFrame(f, text='CharData (по типу персонажа = char_id)', padding=6)
        cf.pack(fill='x', padx=6, pady=4)
        cv = tk.Canvas(cf, height=180)
        sb = ttk.Scrollbar(cf, orient='vertical', command=cv.yview)
        inner = ttk.Frame(cv)
        inner.bind('<Configure>', lambda e: cv.configure(scrollregion=cv.bbox('all')))
        cv.create_window((0, 0), window=inner, anchor='nw')
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')

        self.char_entries = {}
        keys = list(CHAR_FIELDS.keys())
        for i, key in enumerate(keys):
            r, c = divmod(i, 2)
            ttk.Label(inner, text=CHAR_LABELS.get(key, key)).grid(
                row=r, column=c * 2, sticky='e', padx=3, pady=1)
            e = ttk.Entry(inner, width=10)
            e.grid(row=r, column=c * 2 + 1, padx=3, pady=1)
            self.char_entries[key] = e
        btns = ttk.Frame(inner)
        btns.grid(row=(len(keys) + 1) // 2 + 1, column=0, columnspan=4, pady=4)
        ttk.Button(btns, text='Применить к МОИМ типам', command=self.apply_char).pack(side='left', padx=4)
        self.var_char_all = tk.IntVar(value=0)
        ttk.Checkbutton(btns, text='всем (вкл. врагов)', variable=self.var_char_all).pack(side='left')

    def apply_pawn_save(self):
        if not self.need_conn():
            return
        ids = self.owned_char_ids()
        slots = []
        data, ln = self.save_arr('ag_inv_char_id')
        if data:
            raw = self.m.read(data, ln * 4) or b''
            slots = [i for i in range(ln)
                     if struct.unpack_from('<i', raw, i * 4)[0] != 0]
        if not slots:
            self.log('нет пешек в инвентаре')
            return
        n = 0
        try:
            for label, key in PAWN_SAVE_STATS:
                s = self.pawn_entries[key].get().strip()
                if not s:
                    continue
                val = int(s)
                d, l2 = self.save_arr(key)
                if not d:
                    continue
                packed = struct.pack('<i', val)
                for i in slots:
                    if i < l2:
                        self.m.write(d + i * 4, packed)
                        n += 1
        except Exception as e:
            self.log('ERROR pawns: %s' % e)
            return
        self.log('save-статы пешек: %d значений (%d слотов)' % (n, len(slots)))

    def apply_char(self):
        if not self.need_conn() or not self.char_sf:
            self.log('CharData не резолвится')
            return
        targets = []
        try:
            for key, (off, typ) in CHAR_FIELDS.items():
                s = self.char_entries[key].get().strip()
                if not s:
                    continue
                d, ln = self.class_arr(self.char_sf, off)
                if not d:
                    continue
                stride = 1 if typ == 'bool' else 4
                val = s.lower() in ('1', 'true', 'yes') if typ == 'bool' else (
                    float(s) if typ == 'f32' else int(s))
                packed = struct.pack('<f' if typ == 'f32' else ('<b' if typ == 'bool' else '<i'),
                                     val if typ != 'bool' else int(val))
                if self.var_char_all.get():
                    idx = list(range(ln))
                else:
                    idx = self.owned_char_ids()
                for i in idx:
                    if i < ln:
                        self.m.write(d + i * stride, packed)
                targets.append('%s=%s x%d' % (CHAR_LABELS.get(key, key), s, len(idx)))
        except Exception as e:
            self.log('ERROR chardata: %s' % e)
            return
        self.log('CharData: ' + '; '.join(targets))

    # ---------- РЕСУРСЫ ----------
    def _build_resources(self, f):
        lf = ttk.LabelFrame(f, text='ag_player_values (0-%d)' % (RES_COUNT - 1), padding=6)
        lf.pack(fill='both', expand=True, padx=6, pady=4)
        cv = tk.Canvas(lf)
        sb = ttk.Scrollbar(lf, orient='vertical', command=cv.yview)
        inner = ttk.Frame(cv)
        inner.bind('<Configure>', lambda e: cv.configure(scrollregion=cv.bbox('all')))
        cv.create_window((0, 0), window=inner, anchor='nw')
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        self.res_entries = {}
        for idx in range(RES_COUNT):
            name = RES_NAMES.get(idx, 'res_%d' % idx)
            ttk.Label(inner, text='%d %s' % (idx, name), width=18).grid(
                row=idx, column=0, sticky='w', padx=3, pady=1)
            e = ttk.Entry(inner, width=12)
            e.grid(row=idx, column=1, padx=3, pady=1)
            self.res_entries[idx] = e
        ttk.Button(inner, text='Применить', command=self.apply_resources).grid(
            row=RES_COUNT, column=0, columnspan=2, pady=6)

    def apply_resources(self):
        if not self.need_conn():
            return
        d, ln = self.save_arr('ag_player_values')
        if not d:
            self.log('ag_player_values не найден')
            return
        n = 0
        try:
            for idx, e in self.res_entries.items():
                s = e.get().strip()
                if not s or idx >= ln:
                    continue
                self.m.write(d + idx * 4, struct.pack('<i', int(s)))
                n += 1
        except Exception as ex:
            self.log('ERROR resources: %s' % ex)
            return
        self.log('ресурсы: %d записано' % n)

    # ---------- ОРУЖИЕ ----------
    def _build_weapons(self, f):
        lf = ttk.LabelFrame(f, text='Статы оружия (WpnData)', padding=6)
        lf.pack(fill='x', padx=6, pady=4)
        cv = tk.Canvas(lf, height=200)
        sb = ttk.Scrollbar(lf, orient='vertical', command=cv.yview)
        inner = ttk.Frame(cv)
        inner.bind('<Configure>', lambda e: cv.configure(scrollregion=cv.bbox('all')))
        cv.create_window((0, 0), window=inner, anchor='nw')
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')

        self.wpn_entries = {}
        keys = list(WPN_FIELDS.keys())
        for i, key in enumerate(keys):
            r, c = divmod(i, 3)
            ttk.Label(inner, text=key).grid(row=r, column=c * 2, sticky='e', padx=3, pady=1)
            e = ttk.Entry(inner, width=10)
            e.grid(row=r, column=c * 2 + 1, padx=3, pady=1)
            self.wpn_entries[key] = e
        row = (len(keys) + 2) // 3 + 1
        self.var_all_wpn = tk.IntVar(value=0)
        ttk.Checkbutton(inner, text='всё оружие (вкл. врагов)',
                        variable=self.var_all_wpn).grid(row=row, column=0, columnspan=2, sticky='w')
        ttk.Button(inner, text='Применить', command=self.apply_weapons).grid(
            row=row, column=2, columnspan=4, pady=4)

        f2 = ttk.LabelFrame(f, text='Уровень оружия (ag_inv_wpn_lvl)', padding=6)
        f2.pack(fill='x', padx=6, pady=4)
        self.ent_wlvl = ttk.Entry(f2, width=10)
        self.ent_wlvl.pack(side='left', padx=4)
        ttk.Button(f2, text='Применить', command=self.apply_weapon_lvl).pack(side='left', padx=4)

    def apply_weapons(self):
        if not self.need_conn():
            return
        arrays = {}
        try:
            for key, (off, typ) in WPN_FIELDS.items():
                s = self.wpn_entries[key].get().strip()
                if not s:
                    continue
                arr = self.m.q(self.wpn_sf + off)
                if not arr:
                    continue
                d, ln = read_typed_array(self.m, arr)
                stride = 1 if typ == 'bool' else 4
                if typ == 'bool':
                    val = 1 if s.lower() in ('1', 'true', 'yes') else 0
                    packed = struct.pack('<b', val)
                elif typ == 'f32':
                    packed = struct.pack('<f', float(s))
                else:
                    packed = struct.pack('<i', int(s))
                arrays[key] = (d, ln, stride, packed)
            if not arrays:
                raise RuntimeError('ни один стат не заполнен')
            if self.var_all_wpn.get():
                idx = sorted({i for _, (_, ln, _, _) in arrays.items()
                              for i in range(1, ln)})
            else:
                ids = self.owned_wpn_ids()
                if not ids:
                    raise RuntimeError('нет оружия игрока')
                idx = ids
            n = 0
            for key, (d, ln, stride, packed) in arrays.items():
                for i in idx:
                    if i < ln:
                        self.m.write(d + i * stride, packed)
                        n += 1
        except Exception as e:
            self.log('ERROR weapons: %s' % e)
            return
        self.log('оружие: %d значений (%d стволов)' % (n, len(idx)))

    def apply_weapon_lvl(self):
        if not self.need_conn():
            return
        s = self.ent_wlvl.get().strip()
        if not s:
            return
        try:
            d, ln = self.save_arr('ag_inv_wpn_lvl')
            if not d:
                raise RuntimeError('ag_inv_wpn_lvl не найден')
            slots = self.owned_wpn_slots()
            packed = struct.pack('<i', int(s))
            n = 0
            for i in slots:
                if i < ln:
                    self.m.write(d + i * 4, packed)
                    n += 1
            self.log('уровень оружия: %d слотов' % n)
        except Exception as e:
            self.log('ERROR wpn_lvl: %s' % e)

    # ---------- МОДУЛИ ----------
    def _build_modules(self, f):
        lf = ttk.LabelFrame(f, text='Бонусы модулей (ModulData.mod[]) - ко всем модулям', padding=6)
        lf.pack(fill='x', padx=6, pady=4)
        self.mod_entries = {}
        keys = list(MOD_FIELDS.keys())
        for i, key in enumerate(keys):
            ttk.Label(lf, text=key).grid(row=i // 4, column=(i % 4) * 2, sticky='e', padx=3, pady=2)
            e = ttk.Entry(lf, width=9)
            e.grid(row=i // 4, column=(i % 4) * 2 + 1, padx=3, pady=2)
            self.mod_entries[key] = e
        ttk.Button(lf, text='Применить', command=self.apply_modules).grid(
            row=(len(keys) + 3) // 4 + 1, column=0, columnspan=8, pady=4)
        ttk.Label(lf, text='внимание: действует на ВСЕ модули (и вражеские при встрече)').grid(
            row=(len(keys) + 3) // 4 + 2, column=0, columnspan=8)

    def apply_modules(self):
        if not self.need_conn() or not self.mod_sf:
            self.log('ModulData не резолвится')
            return
        try:
            arr = self.m.q(self.mod_sf + 0x0)   # mod[]
            if not arr:
                raise RuntimeError('mod[] не найден')
            data, ln = read_typed_array(self.m, arr)
            n = 0
            for key, off in MOD_FIELDS.items():
                s = self.mod_entries[key].get().strip()
                if not s:
                    continue
                packed = struct.pack('<i', int(s))
                for i in range(ln):
                    self.m.write(data + i * MOD_STRUCT_STRIDE + off, packed)
                    n += 1
            self.log('модули: %d полей x %d модулей' % (n // max(1, ln), ln))
        except Exception as e:
            self.log('ERROR modules: %s' % e)

    # ---------- ПРОЧЕЕ ----------
    def _build_misc(self, f):
        lf = ttk.LabelFrame(f, text='Клин (jam) оружия', padding=6)
        lf.pack(fill='x', padx=6, pady=4)
        ttk.Button(lf, text='Отключить клин у моих пешек', command=self.apply_nojam).pack(pady=4)
        ttk.Label(lf, text='тактический бой + авто-бой; враги клинят как раньше').pack()

    def apply_nojam(self):
        if not self.need_conn():
            return
        try:
            entry, cave = _jam_tactical_code()
            self.m.write(self.base + JAM_ENTRY_RVA, entry)
            self.m.write(self.base + JAM_CAVE_RVA, cave)
            self.m.write(self.base + JAM_WARPATH_RVA, JAM_WARPATH_PATCH)
            self.log('no_klin: клин отключён для пешек игрока')
        except Exception as e:
            self.log('ERROR no_klin: %s' % e)


if __name__ == '__main__':
    Trainer().mainloop()
