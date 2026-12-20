# -*- coding: utf-8 -*-
"""
Parse Il2CppDumper dump.cs to extract class RVA and static field offsets.
Used for auto-updating trainer when game version changes.
"""
import re, os, json, struct

# Target classes and fields we need
TARGET_CLASSES = {
    'WpnData': {
        'static_fields': {
            'wpn_damage': 0x98,
            'wpn_ammo': 0xA0,
            'wpn_range': 0xB8,
            'wpn_reload_time': 0xC8,
            'wpn_shoot_time': 0xD0,
            'wpn_klin_time': 0xD8,
            'wpn_eva': 0xE0,
            'wpn_strength': 0x130,
            'wpn_b_damage': 0x1A8,
            'wpn_b_accuracity': 0x1B0,
            'wpn_b_durability': 0x1B8,
            'wpn_b_range': 0x1C0,
            'wpn_b_firespeed': 0x1C8,
            'wpn_lvl_start': 0x3D0,
            'wpn_lvl_multiplex': 0x3D8,
            'ignore_eva': 0xE8,
            'can_defend': 0x138,
            'can_defend_restore': 0x140,
            'ignore_shield': 0x158,
            'explosive': 0x160,
            'autoreload': 0x180,
        }
    },
    'Save': {
        'static_fields': {
            'ag_inv_char_id': 0x90,
            'ag_inv_char_hp': 0xE8,
            'ag_inv_char_eva': 0xF0,
            'ag_inv_char_max_hp': 0x100,
            'ag_inv_char_usability': 0x108,
            'ag_inv_char_lvl': 0x160,
            'ag_inv_char_exp': 0x170,
            'ag_inv_char_kills': 0x178,
            'ag_inv_char_love': 0x180,
            'ag_inv_wpn_id': 0x1A0,
            'ag_inv_wpn_lvl': 0x230,
            'ag_player_values': 0x270,
        }
    },
    'CharData': {
        'static_fields': {
            'char_hp': 0x88,
            'char_eva': 0x90,
            'char_droprate': 0x98,
            'char_itm_weight': 0xB0,
            'char_itm_lucky': 0xB8,
            'char_wpn_usability': 0xC0,
            'defend_timer': 0xC8,
            'defend_reload': 0xD0,
            'defend_steps': 0xD8,
            'char_lvl_start': 0x1C8,
            'char_lvl_multiplex': 0x1D0,
        }
    },
    'ModulData': {
        'static_fields': {
            # mod[] is at offset 0x0
        }
    },
}

# Function RVA for jam patches
JAM_FUNCTIONS = {
    'ShouldWeaponJam': 'sys_unit_logic',
    'FightWeaponJamChancePercent': None,  # search by name
}


def parse_dump_cs(dump_path):
    """Parse dump.cs and extract class RVA and field offsets."""
    if not os.path.exists(dump_path):
        raise FileNotFoundError(f'dump.cs not found: {dump_path}')

    with open(dump_path, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    result = {
        'version': 'unknown',
        'classes': {},
        'jam_patches': {},
    }

    # Extract version from game metadata if available
    version_match = re.search(r'v(\d+\.\d+\.\d+\.\d+)', content)
    if version_match:
        result['version'] = version_match.group(1)

    # Parse classes
    for class_name, target in TARGET_CLASSES.items():
        # Find class definition
        class_pattern = rf'^public class {class_name}.*?// TypeDefIndex: (\d+)'
        class_match = re.search(class_pattern, content, re.MULTILINE)
        if not class_match:
            print(f'Warning: class {class_name} not found in dump.cs')
            continue

        type_index = int(class_match.group(1))

        # Find RVA for this class
        # Look for TypeDefIndex match in metadata section
        rva_pattern = rf'// RVA: (0x[0-9A-Fa-f]+).*?// TypeDefIndex: {type_index}'
        rva_match = re.search(rva_pattern, content, re.MULTILINE)
        if not rva_match:
            print(f'Warning: RVA for class {class_name} not found')
            continue

        rva = int(rva_match.group(1), 16)

        result['classes'][class_name] = {
            'type_index': type_index,
            'rva': rva,
            'fields': target['static_fields'],
        }

    # For WpnData, we need the static field pointer RVA (rip-slot)
    # This is more complex - we'll use a known pattern
    # For now, use hardcoded value that worked before
    result['wpn_slot_rva'] = 0x2974328

    # Jam patch addresses (hardcoded for now, can be auto-detected later)
    result['jam_patches'] = {
        'tactical_addr_rva': 0xEB20DD,
        'tactical_false_rva': 0xEB21F9,
        'tactical_main_rva': 0xEB2101,
        'tactical_patch_len': 0x24,
        'warpath_addr_rva': 0x69F319,
    }

    return result


def save_offsets(offsets, path):
    """Save parsed offsets to JSON config."""
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(offsets, f, indent=2)


def load_offsets(path):
    """Load offsets from JSON config."""
    if not os.path.exists(path):
        return None
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


if __name__ == '__main__':
    # Test with existing dump.cs
    dump_path = r'R:\Tools\Il2CppDumper39\dump.cs'
    if os.path.exists(dump_path):
        offsets = parse_dump_cs(dump_path)
        print(json.dumps(offsets, indent=2))
    else:
        print(f'dump.cs not found at {dump_path}')
