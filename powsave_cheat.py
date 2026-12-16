# -*- coding: utf-8 -*-
# Pawns of War (Steam) cheat tool.
#   save - offline save edit (game must be CLOSED): pawn EVA/stats, currency, weapon level
#   live - in-memory weapon stat patch (game must be RUNNING): damage/range/accuracy/etc.
# Config: cheat_config.json next to this script. null/0 = do not change.
import sys, os, re, json, struct, hmac, hashlib, shutil, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MASTERKEY = bytes.fromhex('71a42c19d3588eb14fc625906d33fa07c25be841169d74ab38f063ce8512d74a')
MAGIC = b'POWSAVE1'
SAVE_PATH = os.path.join(os.environ.get('USERPROFILE', ''),
                         r'AppData\LocalLow\FLARE\Pawns OF WAR\save_file')
CONFIG_PATH = os.path.join(HERE, 'cheat_config.json')

DEFAULT_CONFIG = {
    "pawn_eva": 100,
    "pawn_lvl": None,
    "pawn_max_hp": None,
    "pawn_hp": None,
    "pawn_exp": None,
    "pawn_kills": None,
    "pawn_love": 100,
    "pawn_usability": None,
    "currency": None,
    "resources": {
        "money": 1000000,
        "discet": 1000000,
        "pawnexp": 500000,
        "wpnexp": 500000,
        "event": 500
    },
    "weapon_lvl": None,
    "no_klin": True,
    "live_all_weapons": False,
    "live": {
        "damage": None, "b_damage": None,
        "range": None, "b_range": None,
        "accuracy": 100, "firespeed": None, "durability": None,
        "strength": None, "eva": None, "ammo": None,
        "shoot_time": None, "reload_time": None, "klin_time": None,
        "lvl_multiplex": None
    }
}

# WpnData static-field offsets (from Il2CppDumper dump of GameAssembly.dll)
WPN_FIELDS = {
    'damage':        (0x98,  'i32'),
    'ammo':          (0xA0,  'i32'),
    'range':         (0xB8,  'i32'),
    'eva':           (0xE0,  'i32'),
    'b_damage':      (0x1A8, 'i32'),
    'accuracy':      (0x1B0, 'i32'),   # wpn_b_accuracity
    'durability':    (0x1B8, 'i32'),
    'b_range':       (0x1C0, 'i32'),
    'firespeed':     (0x1C8, 'i32'),
    'strength':      (0x130, 'i32'),
    'shoot_time':    (0xD0,  'f32'),
    'reload_time':   (0xC8,  'f32'),
    'klin_time':     (0xD8,  'f32'),
    'lvl_multiplex': (0x3D8, 'f32'),
}
# rip-relative slot (in GameAssembly.dll) that resolves to the WpnData Il2CppClass*
WPNDATA_CLASS_SLOT_RVA = 0x2974328

# --- anti-jam ("клин") patches: player pawns' weapons never jam ---
# sys_unit_logic.ShouldWeaponJam (tactical battle): player side -> return false.
# Patch at RVA 0xEB20DD (mov rbx,rcx), covering init block until 0xEB2101.
JAM_TACTICAL_ADDR_RVA = 0xEB20DD
JAM_TACTICAL_FALSE_RVA = 0xEB21F9   # xor al,al ; add rsp,0x30 ; pop rbx ; ret
JAM_TACTICAL_MAIN_RVA = 0xEB2101    # main body (xor edx,edx ; mov rcx,rbx ; ...)
JAM_TACTICAL_PATCH_LEN = 0x24

# ag_s_warpath_game.FightWeaponJamChancePercent (auto-battle): player weapon
# reliability forced to 100 -> jam chance 0. Patch RVA 0x69F319: mov ebx,eax -> mov bl,100
JAM_WARPATH_ADDR_RVA = 0x69F319
JAM_WARPATH_PATCH = b'\xb3\x64'     # mov bl,0x64 (ebx upper bits already 0)

def _jam_tactical_code(patch_va: int) -> bytes:
    # mov rbx,rcx ; cmp byte[rbx+0x30],0 ; jne ->false_ret ; jmp ->main
    p = bytearray(b'\x48\x8b\xd9')                    # mov rbx,rcx        (0-2)
    p += b'\x80\x7b\x30\x00'                          # cmp byte[rbx+0x30],0 (3-6)
    p += b'\x0f\x85\x00\x00\x00\x00'                  # jne rel32          (7-12)
    p += b'\xe9\x00\x00\x00\x00'                      # jmp rel32          (13-17)
    jne_at = patch_va + 7
    jmp_at = patch_va + 13
    rel_jne = (0x180000000 + JAM_TACTICAL_FALSE_RVA) - (jne_at + 6)
    rel_jmp = (0x180000000 + JAM_TACTICAL_MAIN_RVA) - (jmp_at + 5)
    p[9:13] = struct.pack('<i', rel_jne)
    p[14:18] = struct.pack('<i', rel_jmp)
    return bytes(p)

def derive(p):
    return hmac.new(MASTERKEY, p, hashlib.sha256).digest()

AES_KEY = derive(b'POW_SAVE_AES_KEY')
HMAC_KEY = derive(b'POW_SAVE_HMAC_KEY')

def decrypt_bytes(data: bytes) -> bytes:
    from Crypto.Cipher import AES
    assert data[:8] == MAGIC, 'bad magic'
    assert data[8] == 1, 'unsupported version'
    ivlen = data[9]
    ctlen = struct.unpack('<i', data[10:14])[0]
    iv = data[14:14 + ivlen]
    ct = data[14 + ivlen:14 + ivlen + ctlen]
    tag = data[-32:]
    if not hmac.compare_digest(hmac.new(HMAC_KEY, data[:-32], hashlib.sha256).digest(), tag):
        raise ValueError('HMAC mismatch')
    pt = AES.new(AES_KEY, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
        pt = pt[:-pad]
    return pt

def encrypt_bytes(pt: bytes) -> bytes:
    from Crypto.Cipher import AES
    iv = os.urandom(16)
    pad = 16 - (len(pt) % 16)
    ct = AES.new(AES_KEY, AES.MODE_CBC, iv).encrypt(pt + bytes([pad]) * pad)
    body = MAGIC + b'\x01' + bytes([16]) + struct.pack('<i', len(ct)) + iv + ct
    return body + hmac.new(HMAC_KEY, body, hashlib.sha256).digest()

def get_int_array(text, key):
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*\[([^\]]*)\]', text)
    return [int(x) for x in m.group(1).split(',') if x.strip() != ''] if m else None

def get_str_array(text, key):
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*\[([^\]]*)\]', text)
    if not m:
        return None
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))

def set_int_array(text, key, values):
    pat = r'("' + re.escape(key) + r'"\s*:\s*\[)[^\]]*(\])'
    return re.sub(pat, lambda m: m.group(1) + ','.join(str(v) for v in values) + m.group(2), text, count=1)

def load_config():
    cfg = dict(DEFAULT_CONFIG)
    cfg['live'] = dict(DEFAULT_CONFIG['live'])
    if os.path.exists(CONFIG_PATH):
        user = json.load(open(CONFIG_PATH, encoding='utf-8'))
        for k, v in user.items():
            if k == 'live' and isinstance(v, dict):
                cfg['live'].update(v)
            else:
                cfg[k] = v
    return cfg

def owned_indices(text, id_key):
    ids = get_int_array(text, id_key) or []
    return {i for i, v in enumerate(ids) if v}

def patch_owned_int(text, key, id_key, value):
    arr = get_int_array(text, key)
    if arr is None:
        return text, 0
    idx = owned_indices(text, id_key)
    n = 0
    for i in idx:
        if i < len(arr) and arr[i] != value:
            arr[i] = value
            n += 1
    if n:
        text = set_int_array(text, key, arr)
    return text, n

RESOURCE_NAMES = {'money': 0, 'discet': 6, 'pawnexp': 7, 'wpnexp': 8, 'event': 12}

def patch_resources(text, resources):
    arr = get_int_array(text, 'ag_player_values')
    if arr is None:
        return text, 0
    n = 0
    for name, val in resources.items():
        idx = RESOURCE_NAMES.get(str(name), None)
        if idx is None:
            try:
                idx = int(name)
            except ValueError:
                continue
        if idx < len(arr) and arr[idx] != int(val):
            arr[idx] = int(val)
            n += 1
    if n:
        text = set_int_array(text, 'ag_player_values', arr)
    return text, n

def patch_all_int(text, key, value):
    arr = get_int_array(text, key)
    if arr is None:
        return text, 0
    n = sum(1 for v in arr if v != value)
    if n:
        text = set_int_array(text, key, [value] * len(arr))
    return text, n

def cmd_save(save_path, cfg):
    raw = open(save_path, 'rb').read()
    pt = decrypt_bytes(raw)
    text = pt.decode('utf-8')
    changes = []

    def apply(fn, *a):
        nonlocal text
        text, n = fn(text, *a)
        if n:
            changes.append((a[0] if a else '?', n))

    if cfg.get('pawn_eva') is not None:
        apply(patch_owned_int, 'ag_inv_char_eva', 'ag_inv_char_id', int(cfg['pawn_eva']))
    for key, ck in [('ag_inv_char_lvl', 'pawn_lvl'),
                    ('ag_inv_char_max_hp', 'pawn_max_hp'),
                    ('ag_inv_char_hp', 'pawn_hp'),
                    ('ag_inv_char_exp', 'pawn_exp'),
                    ('ag_inv_char_kills', 'pawn_kills'),
                    ('ag_inv_char_love', 'pawn_love'),
                    ('ag_inv_char_usability', 'pawn_usability')]:
        if cfg.get(ck) is not None:
            apply(patch_owned_int, key, 'ag_inv_char_id', int(cfg[ck]))
    if cfg.get('resources'):
        text, n = patch_resources(text, cfg['resources'])
        if n:
            changes.append(('ag_player_values', n))
    elif cfg.get('currency') is not None:
        apply(patch_all_int, 'ag_player_values', int(cfg['currency']))
    if cfg.get('weapon_lvl') is not None:
        apply(patch_owned_int, 'ag_inv_wpn_lvl', 'ag_inv_wpn_id', int(cfg['weapon_lvl']))

    if not changes:
        print('Nothing to change (all values already match config).')
        return

    new_pt = text.encode('utf-8')
    new_raw = encrypt_bytes(new_pt)
    assert decrypt_bytes(new_raw) == new_pt
    bak = save_path + '.bak_cheat_' + time.strftime('%Y%m%d_%H%M%S')
    shutil.copy2(save_path, bak)
    tmp = save_path + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(new_raw)
    os.replace(tmp, save_path)
    print('OK. Backup:', bak)
    for name, n in changes:
        print('  %-24s -> %d slots' % (name, n))

def cmd_live(save_path, cfg):
    from readmem import find_pid, get_module_base, Mem
    live = cfg.get('live') or {}
    targets = {k: v for k, v in live.items() if v is not None and k in WPN_FIELDS}
    if not targets and not cfg.get('no_klin'):
        print('No live stats enabled in cheat_config.json (live section all null).')
        return

    # weapon data ids owned by the player
    ids = set()
    try:
        text = decrypt_bytes(open(save_path, 'rb').read()).decode('utf-8')
        for v in (get_int_array(text, 'ag_inv_wpn_id') or []):
            if v:
                ids.add(v)
    except Exception as e:
        print('WARN: could not read save for weapon ids:', e)
    all_weapons = bool(cfg.get('live_all_weapons'))

    pid = find_pid()
    if not pid:
        sys.exit('Game is not running. Start it first, then run live mode.')
    base = get_module_base(pid)
    if not base:
        sys.exit('GameAssembly.dll base not found.')
    print('pid=%d base=%#x' % (pid, base))

    m = Mem(pid)
    try:
        cls = m.q(base + WPNDATA_CLASS_SLOT_RVA)
        sf = m.q(cls + 0xB8) if cls else None
        if not sf:
            sys.exit('WpnData class not resolved - game may be at main menu; enter a battle/save state and retry.')
        arrays = {}
        for key, (off, typ) in WPN_FIELDS.items():
            if key not in targets:
                continue
            arr = m.q(sf + off)
            if not arr:
                print('  skip %-14s (array missing)' % key)
                continue
            ln = struct.unpack('<i', m.read(arr + 0x18, 4))[0]
            arrays[key] = (arr + 0x20, ln, typ)
        if not arrays and not cfg.get('no_klin'):
            sys.exit('No weapon stat arrays found.')

        # decide indices
        if all_weapons:
            idx_range = range(1, max(l for _, l, _ in arrays.values()))
        else:
            idx_range = sorted(i for i in ids if i > 0)
            if not idx_range:
                sys.exit('No player weapons found in save and live_all_weapons=false.')

        patched = 0
        for key, (data_addr, length, typ) in arrays.items():
            val = targets[key]
            packed = struct.pack('<f' if typ == 'f32' else '<i', float(val) if typ == 'f32' else int(val))
            for i in idx_range:
                if i < length:
                    m.write(data_addr + i * 4, packed)
                    patched += 1
            print('  %-14s = %s  (%d weapons)' % (key, val, len(idx_range)))
        print('OK: %d values written. Restart battle/scene if stats do not update.' % patched)

        if cfg.get('no_klin'):
            code = _jam_tactical_code(0x180000000 + JAM_TACTICAL_ADDR_RVA)
            code = code + b'\x90' * (JAM_TACTICAL_PATCH_LEN - len(code))
            m.write(base + JAM_TACTICAL_ADDR_RVA, code)
            m.write(base + JAM_WARPATH_ADDR_RVA, JAM_WARPATH_PATCH)
            print('  no_klin: weapon jams disabled for player pawns (enemies unaffected)')
    finally:
        m.close()

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'save'
    save = sys.argv[2] if len(sys.argv) > 2 else SAVE_PATH
    cfg = load_config()
    if mode == 'save':
        cmd_save(save, cfg)
    elif mode == 'live':
        cmd_live(save, cfg)
    else:
        sys.exit('usage: powsave_cheat.py [save|live] [save_file_path]')

if __name__ == '__main__':
    main()
