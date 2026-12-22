#!/usr/bin/env python3
# /// script
# dependencies = [
#   "pyserial",
# ]
# ///
"""Read RTL9300 MODEL_NAME_INFO register via U-Boot and decode chip identity.

Connects to serial, interrupts U-Boot, reads the switchcore MODEL_NAME_INFO
register (0xbb000004), and decodes the chip ID, revision, and chip type
using the same logic as the Realtek SDK's _drv_swcore_cid9300_get().
"""

import argparse
import sys

import serial

from uboot_common import DEFAULT_BAUD, DEFAULT_PORT, read_reg, send_break, sync_prompt

# Configuration
MODEL_NAME_INFO_ADDR = 0xbb000004

# Register bit fields (from swcore_rtl9300.h)
RTL_ID_OFFSET = 16
RTL_ID_MASK = 0xFFFF0000
MODEL_CHAR_1ST_OFFSET = 11
MODEL_CHAR_1ST_MASK = 0x1F << MODEL_CHAR_1ST_OFFSET
MODEL_CHAR_2ND_OFFSET = 6
MODEL_CHAR_2ND_MASK = 0x1F << MODEL_CHAR_2ND_OFFSET
MODEL_CHAR_3RD_OFFSET = 4
MODEL_CHAR_3RD_MASK = 0x3 << MODEL_CHAR_3RD_OFFSET
RTL_VID_OFFSET = 0
RTL_VID_MASK = 0xF

# Chip IDs (from include/hal/chipdef/chip.h)
CHIP_IDS_FORMAL = {
    0x93010000: "RTL9301",
    0x93014000: "RTL9301H",
    0x93020800: "RTL9302A",
    0x93021000: "RTL9302B",
    0x93021800: "RTL9302C",
    0x93022000: "RTL9302D",
    0x93022140: "RTL9302DE",
    0x93023001: "RTL9302F",
    0x93030000: "RTL9303",
}

# Test/ES chip IDs (model_char_3rd != 0 → CHIP_TYPE_1)
CHIP_IDS_TEST = {
    0x93010000: ("RTL9301_24G",     0x93016810),
    0x93014000: ("RTL9301H_4X2_5G", 0x93014010),
    0x93020800: ("RTL9302A_12X2_5G", 0x93020810),
    0x93021000: ("RTL9302B_8X2_5G", 0x93021010),
    0x93021800: ("RTL9302C_16X2_5G", 0x93021810),
    0x93022000: ("RTL9302D_24X2_5G", 0x93022010),
    0x93030000: ("RTL9303_8XG",     0x93036810),
}

# Some chip families have two register patterns mapping to the same chip
# (e.g. RTL9301 and RTL9301_24G both map to the RTL9301 family)
CHIP_IDS_ALT = {
    0x93016800: 0x93010000,  # RTL9301_24G mask → RTL9301 family
    0x93036800: 0x93030000,  # RTL9303_8XG mask → RTL9303 family
}

# Revision names
REV_NAMES = {0: "A", 1: "B", 2: "C", 3: "D"}
LATEST_REV_FORMAL = 1
LATEST_REV_ES = 3


def decode_chip_id(reg_val):
    """Decode MODEL_NAME_INFO register using SDK logic from chip_probe.c."""
    model_info = reg_val & 0xFFFFFFC0
    model_char_3rd = (reg_val & MODEL_CHAR_3RD_MASK) >> MODEL_CHAR_3RD_OFFSET
    chip_rev_id = (reg_val & RTL_VID_MASK) >> RTL_VID_OFFSET

    # Resolve alternate register patterns to canonical family
    family_key = CHIP_IDS_ALT.get(model_info, model_info)

    is_chip_type_1 = model_char_3rd != 0

    if is_chip_type_1 and family_key in CHIP_IDS_TEST:
        chip_name, chip_id_val = CHIP_IDS_TEST[family_key]
        if chip_rev_id > LATEST_REV_ES:
            chip_rev_id = LATEST_REV_ES
    elif family_key in CHIP_IDS_FORMAL:
        chip_name = CHIP_IDS_FORMAL[family_key]
        chip_id_val = family_key
        if chip_rev_id > LATEST_REV_FORMAL:
            chip_rev_id = LATEST_REV_FORMAL
        # RTL9302DE has no test variant
        if family_key == 0x93022140:
            is_chip_type_1 = False
    else:
        chip_name = "UNKNOWN"
        chip_id_val = model_info

    return {
        'raw': reg_val,
        'model_info': model_info,
        'model_char_3rd': model_char_3rd,
        'chip_id': chip_id_val,
        'chip_name': chip_name,
        'chip_rev_id': chip_rev_id,
        'chip_rev_name': REV_NAMES.get(chip_rev_id, f"?({chip_rev_id})"),
        'chip_type_1': is_chip_type_1,
    }


def main():
    parser = argparse.ArgumentParser(description='Read RTL9300 chip type via U-Boot serial console.')
    parser.add_argument('port', nargs='?', default=DEFAULT_PORT, help=f'Serial port (default: {DEFAULT_PORT})')
    parser.add_argument('--baud', '-b', type=int, default=DEFAULT_BAUD, help=f'Baud rate (default: {DEFAULT_BAUD})')
    parser.add_argument(
        '--no-break',
        action='store_true',
        help='Skip waiting for boot / unlock sequence (already at U-Boot prompt)',
    )
    args = parser.parse_args()

    try:
        ser = serial.Serial(args.port, args.baud, timeout=0.1)
    except Exception as e:
        print(f"[!] Error opening port: {e}")
        return 1

    try:
        if args.no_break:
            if not sync_prompt(ser, timeout=2, settle=0.1):
                print("[!] Failed to sync with U-Boot prompt.")
                return 1
        else:
            if not send_break(ser):
                print("[!] Failed to enter U-Boot.")
                return 1
            sync_prompt(ser, timeout=2, settle=0.3)

        print(f"\n[-] Reading MODEL_NAME_INFO at {MODEL_NAME_INFO_ADDR:#010x}...")
        reg_val = read_reg(ser, MODEL_NAME_INFO_ADDR)
    finally:
        ser.close()

    if reg_val is None:
        print("[!] Failed to read register.")
        return 1

    info = decode_chip_id(reg_val)

    print(f"\n{'='*50}")
    print(f"RTL9300 MODEL_NAME_INFO Register")
    print(f"{'='*50}")
    print(f"  Raw value:       {info['raw']:#010x}")
    print(f"  model_info:      {info['model_info']:#010x}")
    print(f"  model_char_3rd:  {info['model_char_3rd']}")
    print(f"  chip_rev_id raw: {info['raw'] & RTL_VID_MASK}")
    print(f"{'='*50}")
    print(f"  Chip ID:         {info['chip_name']} ({info['chip_id']:#010x})")
    print(f"  Chip Revision:   {info['chip_rev_name']} ({info['chip_rev_id']})")
    print(f"  CHIP_TYPE_1:     {'YES' if info['chip_type_1'] else 'NO'}")
    print(f"{'='*50}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
