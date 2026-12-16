# -*- coding: utf-8 -*-
# Pawns of War (Steam) save tool: decrypt/encrypt POWSAVE1, set pawn EVA.
import sys, struct, hmac, hashlib, os, re, shutil, time, json

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.exit('ERROR: pycryptodome not installed. Run: pip install pycryptodome')

MASTERKEY = bytes.fromhex('71a42c19d3588eb14fc625906d33fa07c25be841169d74ab38f063ce8512d74a')
MAGIC = b'POWSAVE1'
EVA_VALUE = 100  # target evasion (percent) for every owned pawn

def derive(p):
    return hmac.new(MASTERKEY, p, hashlib.sha256).digest()

AES_KEY = derive(b'POW_SAVE_AES_KEY')
HMAC_KEY = derive(b'POW_SAVE_HMAC_KEY')

def decrypt_bytes(data: bytes) -> bytes:
    assert data[:8] == MAGIC, 'bad magic (not a POWSAVE1 file?)'
    assert data[8] == 1, 'unsupported version'
    ivlen = data[9]
    ctlen = struct.unpack('<i', data[10:14])[0]
    iv = data[14:14 + ivlen]
    ct = data[14 + ivlen:14 + ivlen + ctlen]
    tag = data[-32:]
    calc = hmac.new(HMAC_KEY, data[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(calc, tag):
        raise ValueError('HMAC mismatch - file corrupted or wrong key')
    pt = AES.new(AES_KEY, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
        pt = pt[:-pad]
    return pt

def encrypt_bytes(pt: bytes) -> bytes:
    iv = os.urandom(16)
    pad = 16 - (len(pt) % 16)
    ct = AES.new(AES_KEY, AES.MODE_CBC, iv).encrypt(pt + bytes([pad]) * pad)
    body = MAGIC + b'\x01' + bytes([16]) + struct.pack('<i', len(ct)) + iv + ct
    return body + hmac.new(HMAC_KEY, body, hashlib.sha256).digest()

def get_int_array(text: str, key: str):
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*\[([^\]]*)\]', text)
    if not m:
        return None
    return [int(x) for x in m.group(1).split(',') if x.strip() != '']

def set_int_array(text: str, key: str, values):
    pat = r'("' + re.escape(key) + r'"\s*:\s*\[)[^\]]*(\])'
    new = '[' + ','.join(str(v) for v in values) + ']'
    return re.sub(pat, lambda m: m.group(1) + new[1:-1] + m.group(2), text, count=1)

def main():
    save = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.environ.get('USERPROFILE', ''),
        r'AppData\LocalLow\FLARE\Pawns OF WAR\save_file')
    if not os.path.exists(save):
        sys.exit('save file not found: ' + save)

    raw = open(save, 'rb').read()
    pt = decrypt_bytes(raw)
    text = pt.decode('utf-8')

    ids = get_int_array(text, 'ag_inv_char_id')
    eva = get_int_array(text, 'ag_inv_char_eva')
    if ids is None or eva is None or len(ids) != len(eva):
        sys.exit('could not locate ag_inv_char_id / ag_inv_char_eva arrays')

    changed = []
    for i, cid in enumerate(ids):
        if cid and eva[i] != EVA_VALUE:
            eva[i] = EVA_VALUE
            changed.append((i, cid))
    if not changed:
        print('All pawns already have EVA =', EVA_VALUE)
        return

    text = set_int_array(text, 'ag_inv_char_eva', eva)
    new_pt = text.encode('utf-8')
    new_raw = encrypt_bytes(new_pt)

    # sanity: re-decrypt what we are about to write
    chk = decrypt_bytes(new_raw)
    assert chk == new_pt

    bak = save + '.bak_eva_' + time.strftime('%Y%m%d_%H%M%S')
    shutil.copy2(save, bak)
    tmp = save + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(new_raw)
    os.replace(tmp, save)
    print('OK: backup ->', bak)
    print('EVA set to', EVA_VALUE, 'for', len(changed), 'pawn slots:')
    for i, cid in changed:
        print('  slot', i, 'char_id', cid)

if __name__ == '__main__':
    main()
