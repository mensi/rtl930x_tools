#!/usr/bin/env python3
# /// script
# dependencies = [
#   "pyserial",
# ]
# ///
"""Probe the external MCU I2C watchdog flavor (0x6f vs 0x6e) via U-Boot console.

Connects over serial, unlocks U-Boot (unless --no-break is given), disables the
internal SoC watchdog, bit-bangs I2C on Port A GPIOs (default SCL=3, SDA=4),
and probes the 0x6f (0xde, ID reg 0xfd) and 0x6e (0xdc, ID reg 0x66) MCU
watchdog flavors.
"""

from __future__ import annotations

import argparse
import sys
import time

import serial

from uboot_common import (
    DEFAULT_BAUD,
    DEFAULT_PORT,
    WATCHDOG_ARM_VAL,
    WATCHDOG_CTRL_REG,
    WATCHDOG_KEEPALIVE_REG,
    WATCHDOG_KEEPALIVE_VAL,
    WATCHDOG_UNLOCK_REG,
    WATCHDOG_UNLOCK_VAL,
    arm_mcu_watchdog,
    disable_mcu_watchdog,
    disable_soc_watchdog,
    measure_watchdog_reset,
    probe_mcu_watchdog,
    send_break,
    sync_prompt,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Probe external MCU I2C watchdog flavor (0x6f vs 0x6e) via U-Boot serial console."
    )
    parser.add_argument("port", nargs="?", default=DEFAULT_PORT, help=f"Serial port (default: {DEFAULT_PORT})")
    parser.add_argument("--baud", "-b", type=int, default=DEFAULT_BAUD, help=f"Baud rate (default: {DEFAULT_BAUD})")
    parser.add_argument("--scl-pin", type=int, default=3, help="RTL930x Port A GPIO pin for I2C SCL (default: 3)")
    parser.add_argument("--sda-pin", type=int, default=4, help="RTL930x Port A GPIO pin for I2C SDA (default: 4)")
    parser.add_argument("--retries", type=int, default=3, help="Probe attempts per watchdog address (default: 3)")
    parser.add_argument("--probe-all", action="store_true", help="Probe both 0x6f and 0x6e even after a match")
    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument("--disable", action="store_true", help="Disable the detected MCU watchdog after probing")
    action_group.add_argument(
        "--test",
        action="store_true",
        help="Arm the detected MCU watchdog (plus initial keepalive) and measure time until U-Boot appears again",
    )
    parser.add_argument(
        "--test-timeout",
        type=float,
        default=300.0,
        help="Max seconds to wait for a watchdog reset in --test mode (default: 300)",
    )
    parser.add_argument(
        "--no-break",
        action="store_true",
        help="Skip waiting for boot / unlock sequence (already at U-Boot prompt)",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Echo raw U-Boot md.l/mw.l traffic during I2C bit-banging",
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

        disable_soc_watchdog(ser)

        try:
            results, i2c = probe_mcu_watchdog(
                ser,
                scl_pin=args.scl_pin,
                sda_pin=args.sda_pin,
                retries=args.retries,
                probe_all=args.probe_all,
                read_caps=True,
                verbose=args.verbose,
            )
        except RuntimeError as e:
            print(f"[!] {e}")
            return 1

        matched_entry = next((r for r in results if r["matched"]), None)

        print(f"\n{'=' * 56}")
        print("MCU I2C Watchdog Probe Summary")
        print(f"{'=' * 56}")
        print(f"  GPIO Bus:        SCL=GPIO{args.scl_pin}, SDA=GPIO{args.sda_pin}")
        print(f"{'-' * 56}")
        for r in results:
            fl = r["flavor"]
            status = "MATCH" if r["matched"] else "no match"
            ack_str = "ACK" if r["acked"] else "NACK"
            print(
                f"  {fl['name']} (8-bit {fl['addr_8bit']:#04x}, id_reg {fl['id_reg']:#04x}): "
                f"read={r['id_val']:#04x} (exp {fl['expected_id']:#04x}) "
                f"[{ack_str}, {r['attempts']} tries] -> {status}"
            )
        print(f"{'=' * 56}")

        if matched_entry is not None:
            fl = matched_entry["flavor"]
            print(f"  Detected Flavor: {fl['name']} (7-bit {fl['addr_7bit']:#04x} / 8-bit {fl['addr_8bit']:#04x})")
            print(f"  ID Register:     {fl['id_reg']:#04x} (value {matched_entry['id_val']:#04x})")
            print(f"  Fan Ctrl/Stat:   {fl['fan_ctrl_reg']:#04x} / {fl['fan_stat_reg']:#04x}")
            caps = matched_entry.get("caps")
            if caps is not None:
                print(
                    f"  Capabilities:    reg {fl['cap_reg']:#04x} = {caps['raw']:#04x} "
                    f"(temp_flags={caps['temp_flags']:#04x}, "
                    f"fan_control={'YES' if caps['fan_control'] else 'NO'}, "
                    f"time_limit={'YES' if caps['time_limit'] else 'NO'})"
                )
            print(f"{'=' * 56}")

            if args.disable:
                disabled = disable_mcu_watchdog(
                    ser,
                    scl_pin=args.scl_pin,
                    sda_pin=args.sda_pin,
                    retries=args.retries,
                    verbose=args.verbose,
                    flavor=fl,
                    i2c=i2c,
                )
                if disabled is None:
                    print("[!] Failed to disable MCU watchdog.")
                    return 1
            elif args.test:
                arm_info = arm_mcu_watchdog(
                    ser,
                    scl_pin=args.scl_pin,
                    sda_pin=args.sda_pin,
                    retries=args.retries,
                    verbose=args.verbose,
                    flavor=fl,
                    i2c=i2c,
                    send_keepalive=True,
                )
                if arm_info is None:
                    print("[!] Failed to arm MCU watchdog.")
                    return 1

                def _ack_str(val: bool | None) -> str:
                    if val is None:
                        return "skipped"
                    return "ACK" if val else "NACK"

                unlock_status = _ack_str(arm_info["unlock_acked"])
                arm_status = _ack_str(arm_info["arm_acked"])
                keepalive_status = _ack_str(arm_info["keepalive_acked"])
                print(
                    f"[-] Writes: unlock ({WATCHDOG_UNLOCK_REG:#04x}={WATCHDOG_UNLOCK_VAL:#04x})={unlock_status}, "
                    f"arm ({WATCHDOG_CTRL_REG:#04x}={WATCHDOG_ARM_VAL:#04x})={arm_status}, "
                    f"keepalive ({WATCHDOG_KEEPALIVE_REG:#04x}={WATCHDOG_KEEPALIVE_VAL:#04x})={keepalive_status}"
                )
                print(
                    f"[-] Waiting up to {args.test_timeout:.0f}s for watchdog reset into U-Boot (Ctrl+C to abort)..."
                )
                t_ref = arm_info["t_keepalive"]
                t_arm = arm_info["t_arm"]
                try:
                    result = measure_watchdog_reset(
                        ser,
                        t_ref=t_ref,
                        timeout=args.test_timeout,
                        t_arm=t_arm,
                        echo=True,
                    )
                except KeyboardInterrupt:
                    elapsed = time.monotonic() - t_ref
                    elapsed_from_arm = time.monotonic() - t_arm
                    print(
                        f"\n[!] Aborted after {elapsed:.2f}s from keepalive ({elapsed_from_arm:.2f}s from arm)."
                    )
                    return 130

                print(f"\n{'=' * 56}")
                print("MCU Watchdog Reset Test Summary")
                print(f"{'=' * 56}")
                print(f"  Flavor:          {fl['name']} (7-bit {fl['addr_7bit']:#04x} / 8-bit {fl['addr_8bit']:#04x})")
                print(f"  Unlock Write:    {WATCHDOG_UNLOCK_REG:#04x}={WATCHDOG_UNLOCK_VAL:#04x} [{unlock_status}]")
                print(f"  Arm Write:       {WATCHDOG_CTRL_REG:#04x}={WATCHDOG_ARM_VAL:#04x} [{arm_status}]")
                print(
                    f"  Keepalive Write: {WATCHDOG_KEEPALIVE_REG:#04x}={WATCHDOG_KEEPALIVE_VAL:#04x} [{keepalive_status}]"
                )
                print(f"{'-' * 56}")
                if result["reset_detected"]:
                    first_ka = (
                        f"{result['elapsed_first_byte']:.2f}s"
                        if result["elapsed_first_byte"] is not None
                        else "n/a"
                    )
                    first_arm = (
                        f"{result['elapsed_first_byte_from_arm']:.2f}s"
                        if result["elapsed_first_byte_from_arm"] is not None
                        else "n/a"
                    )
                    print(f"  Reset Detected:  YES")
                    print(f"  From Keepalive:  first output {first_ka}, U-Boot banner {result['elapsed_uboot']:.2f}s")
                    print(
                        f"  From Arm:        first output {first_arm}, U-Boot banner {result['elapsed_uboot_from_arm']:.2f}s"
                    )
                    print(f"{'=' * 56}")
                    return 0

                print(f"  Reset Detected:  NO (timed out after {args.test_timeout:.0f}s)")
                print(f"{'=' * 56}")
                return 1
            return 0

        print("  Detected Flavor: NONE")
        print(f"{'=' * 56}")
        return 1
    finally:
        ser.close()


if __name__ == "__main__":
    sys.exit(main())
