"""Shared U-Boot serial console and GPIO bit-banged I2C helpers for imi-firmware scripts."""

from __future__ import annotations

import sys
import time

DEFAULT_PORT = "/dev/ttyUSB0"
DEFAULT_BAUD = 38400

# RTL9300 SoC MMIO registers
GPIO_DIR = 0xB8003308
GPIO_DAT = 0xB800330C
SOC_WDT_CTRL = 0xB8003268
SOC_WDT_CONF = 0xB8003260

# Known MCU watchdog flavors (imi firmware probes 0x6f first, then 0x6e)
WATCHDOG_FLAVORS: tuple[dict, ...] = (
    {
        "name": "0x6f",
        "addr_7bit": 0x6F,
        "addr_8bit": 0xDE,
        "id_reg": 0xFD,
        "expected_id": 0x91,
        "cap_reg": 0xFE,
        "fan_ctrl_reg": 0xFA,
        "fan_stat_reg": 0xFB,
    },
    {
        "name": "0x6e",
        "addr_7bit": 0x6E,
        "addr_8bit": 0xDC,
        "id_reg": 0x66,
        "expected_id": 0x91,
        "cap_reg": 0x67,
        "fan_ctrl_reg": 0x64,
        "fan_stat_reg": 0x65,
    },
)

WATCHDOG_UNLOCK_REG = 0x09
WATCHDOG_UNLOCK_VAL = 0x4F
WATCHDOG_CTRL_REG = 0x0A
WATCHDOG_ARM_VAL = 0x4F
WATCHDOG_DISABLE_VAL = 0x3F
WATCHDOG_KEEPALIVE_REG = 0x0B
WATCHDOG_KEEPALIVE_VAL = 0xEE


def wait_for_string(ser, target: str, timeout: float = 10, echo: bool = True) -> bool:
    buffer = ""
    start_time = time.time()
    while time.time() - start_time < timeout:
        if ser.in_waiting:
            chunk = ser.read(ser.in_waiting).decode("ascii", errors="ignore")
            if echo:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            buffer += chunk
            if target in buffer:
                return True
        time.sleep(0.01)
    return False


def wait_for_byte(ser, targets, timeout: float = 5, echo: bool = True) -> bytes:
    start_time = time.time()
    while time.time() - start_time < timeout:
        b = ser.read(1)
        if b in targets:
            return b
        if b and echo:
            try:
                sys.stdout.write(b.decode("ascii", errors="ignore"))
                sys.stdout.flush()
            except Exception:
                pass
    return b""


def send_break(ser, wait_timeout: float = 30) -> bool:
    print("[-] Power on the switch now...")
    if not wait_for_string(ser, "No ethernet found.", timeout=wait_timeout):
        print("\n[!] Failed to see 'No ethernet found.' message.")
        return False

    print("\n[-] Marker seen. Sending interrupt sequence (Ctrl+C, z, h)...")
    start_interrupt = time.time()
    while time.time() - start_interrupt < 5:
        ser.write(b"\x03zh")
        time.sleep(0.05)
        if ser.in_waiting:
            out = ser.read(ser.in_waiting).decode("ascii", errors="ignore")
            sys.stdout.write(out)
            sys.stdout.flush()
            if "#" in out or "RTKX" in out or "RTL9300" in out:
                print("\n[+] Entered U-Boot prompt.")
                return True

    ser.write(b"\n")
    if wait_for_string(ser, "#", timeout=2) or wait_for_string(ser, "RTKX", timeout=2):
        print("\n[+] Entered U-Boot prompt.")
        return True
    return False


def sync_prompt(ser, timeout: float = 2, settle: float = 0.3) -> bool:
    if settle > 0:
        time.sleep(settle)
    ser.reset_input_buffer()
    ser.write(b"\n")
    return wait_for_string(ser, "#", timeout=timeout)


def exec_cmd(ser, cmd: str, timeout: float = 2, echo: bool = True) -> bool:
    ser.write(f"{cmd}\n".encode("ascii"))
    return wait_for_string(ser, "#", timeout=timeout, echo=echo)


def read_reg(ser, addr: int, timeout: float = 2, echo: bool = False) -> int | None:
    ser.reset_input_buffer()
    ser.write(f"md.l {addr:#x} 1\n".encode("ascii"))

    prefix = f"{addr & 0xFFFFFFFF:08x}: "
    buffer = ""
    start_time = time.time()
    while time.time() - start_time < timeout:
        if ser.in_waiting:
            chunk = ser.read(ser.in_waiting).decode("ascii", errors="ignore")
            if echo:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            buffer += chunk
            if "#" in buffer:
                break
        time.sleep(0.01)

    for line in buffer.splitlines():
        if prefix in line:
            parts = line.split(prefix, 1)[1].strip().split()
            if parts:
                try:
                    return int(parts[0], 16)
                except ValueError:
                    pass
    return None


def write_reg(ser, addr: int, val: int, timeout: float = 2, echo: bool = False) -> bool:
    return exec_cmd(ser, f"mw.l {addr:#x} {val:#x} 1", timeout=timeout, echo=echo)


def disable_soc_watchdog(ser) -> None:
    print("[-] Disabling internal SoC hardware watchdog...")
    write_reg(ser, SOC_WDT_CTRL, 0, echo=False)
    time.sleep(0.1)
    write_reg(ser, SOC_WDT_CONF, 0, echo=False)
    time.sleep(0.1)


class UBootI2C:
    """GPIO bit-banged I2C master operating over U-Boot md.l/mw.l commands."""

    def __init__(
        self,
        ser,
        scl_pin: int = 3,
        sda_pin: int = 4,
        gpio_dir: int = GPIO_DIR,
        gpio_dat: int = GPIO_DAT,
        delay: float = 0.01,
        verbose: bool = False,
    ) -> None:
        self.ser = ser
        self.scl_pin = scl_pin
        self.sda_pin = sda_pin
        self.scl_mask = 1 << scl_pin
        self.sda_mask = 1 << sda_pin
        self.gpio_dir = gpio_dir
        self.gpio_dat = gpio_dat
        self.delay = delay
        self.verbose = verbose
        self.dir = 0
        self.dat = 0

    def init_bus(self) -> tuple[int, int]:
        initial_dir = read_reg(self.ser, self.gpio_dir, echo=self.verbose)
        initial_dat = read_reg(self.ser, self.gpio_dat, echo=self.verbose)
        if initial_dir is None or initial_dat is None:
            raise RuntimeError(
                f"Failed to read initial GPIO registers ({self.gpio_dir:#010x}/{self.gpio_dat:#010x})"
            )
        self.dir = initial_dir
        self.dat = initial_dat
        # Idle state: SCL and SDA configured as outputs driven high (preserve all other bits)
        self.dir |= self.scl_mask | self.sda_mask
        self.dat |= self.scl_mask | self.sda_mask
        self._update_dir()
        self._update_dat()
        return initial_dir, initial_dat

    def _update_dir(self) -> None:
        write_reg(self.ser, self.gpio_dir, self.dir, echo=self.verbose)
        if self.delay > 0:
            time.sleep(self.delay)

    def _update_dat(self) -> None:
        write_reg(self.ser, self.gpio_dat, self.dat, echo=self.verbose)
        if self.delay > 0:
            time.sleep(self.delay)

    def _set_scl(self, val: int) -> None:
        if val:
            self.dat |= self.scl_mask
        else:
            self.dat &= ~self.scl_mask
        self._update_dat()
        if self.delay > 0:
            time.sleep(self.delay)

    def _set_sda(self, val: int) -> None:
        if val:
            self.dat |= self.sda_mask
        else:
            self.dat &= ~self.sda_mask
        self._update_dat()
        if self.delay > 0:
            time.sleep(self.delay)

    def _set_sda_dir(self, is_output: bool) -> None:
        if is_output:
            self.dir |= self.sda_mask
        else:
            self.dir &= ~self.sda_mask
        self._update_dir()
        if self.delay > 0:
            time.sleep(self.delay)

    def start(self) -> None:
        self._set_sda_dir(True)
        self._set_sda(1)
        self._set_scl(1)
        self._set_sda(0)
        self._set_scl(0)

    def stop(self) -> None:
        self._set_sda_dir(True)
        self._set_sda(0)
        self._set_scl(1)
        self._set_sda(1)

    def write_byte(self, byte: int) -> bool:
        self._set_sda_dir(True)
        for i in range(8):
            self._set_sda((byte >> (7 - i)) & 1)
            self._set_scl(1)
            self._set_scl(0)
        # ACK bit: tristate SDA and sample while SCL is high
        self._set_sda_dir(False)
        self._set_scl(1)
        val = read_reg(self.ser, self.gpio_dat, echo=self.verbose)
        acked = val is not None and (((val >> self.sda_pin) & 1) == 0)
        self._set_scl(0)
        self._set_sda_dir(True)
        return acked

    def read_byte(self) -> int:
        byte = 0
        self._set_sda_dir(False)
        for _ in range(8):
            self._set_scl(1)
            val = read_reg(self.ser, self.gpio_dat, echo=self.verbose)
            bit = 0 if val is None else ((val >> self.sda_pin) & 1)
            byte = (byte << 1) | bit
            self._set_scl(0)
        return byte

    def send_ack(self, ack: bool) -> None:
        self._set_sda_dir(True)
        self._set_sda(0 if ack else 1)
        self._set_scl(1)
        self._set_scl(0)
        self._set_sda(1)

    def read_reg(self, addr_8bit: int, reg: int) -> tuple[int, bool]:
        """Read a single register using repeated-START; preserves full waveform on NACK."""
        self.start()
        ack1 = self.write_byte(addr_8bit)
        ack2 = self.write_byte(reg)
        self.start()
        ack3 = self.write_byte(addr_8bit | 1)
        val = self.read_byte()
        self.send_ack(False)  # NACK
        self.stop()
        return val, (ack1 and ack2 and ack3)

    def write_reg(self, addr_8bit: int, reg: int, val: int) -> bool:
        """Write a single register; preserves full waveform on NACK."""
        self.start()
        ack1 = self.write_byte(addr_8bit)
        ack2 = self.write_byte(reg)
        ack3 = self.write_byte(val)
        self.stop()
        return ack1 and ack2 and ack3


def decode_watchdog_caps(cap_val: int) -> dict:
    return {
        "raw": cap_val,
        "temp_flags": cap_val & 0x3F,
        "fan_control": bool(cap_val & 0x40),
        "time_limit": bool(cap_val & 0x80),
    }


def probe_mcu_watchdog(
    ser,
    scl_pin: int = 3,
    sda_pin: int = 4,
    retries: int = 3,
    probe_all: bool = False,
    read_caps: bool = False,
    verbose: bool = False,
    i2c: UBootI2C | None = None,
) -> tuple[list[dict], UBootI2C]:
    if i2c is None:
        i2c = UBootI2C(ser, scl_pin=scl_pin, sda_pin=sda_pin, verbose=verbose)
        initial_dir, initial_dat = i2c.init_bus()
        print(f"[+] Initial GPIO DIR: {initial_dir:#010x}, DAT: {initial_dat:#010x}")

    results: list[dict] = []
    for flavor in WATCHDOG_FLAVORS:
        print(
            f"[-] Probing MCU watchdog flavor {flavor['name']} "
            f"(8-bit {flavor['addr_8bit']:#x}, ID reg {flavor['id_reg']:#x})..."
        )
        matched = False
        id_val = 0
        acked = False
        attempts = 0
        for attempt in range(1, max(retries, 1) + 1):
            attempts = attempt
            id_val, acked = i2c.read_reg(flavor["addr_8bit"], flavor["id_reg"])
            if id_val == flavor["expected_id"]:
                matched = True
                break
            if attempt < retries:
                time.sleep(0.2)

        entry: dict = {
            "flavor": flavor,
            "matched": matched,
            "id_val": id_val,
            "acked": acked,
            "attempts": attempts,
        }
        if matched and read_caps:
            cap_val, cap_acked = i2c.read_reg(flavor["addr_8bit"], flavor["cap_reg"])
            entry["caps"] = decode_watchdog_caps(cap_val)
            entry["caps_acked"] = cap_acked
        results.append(entry)

        if matched and not probe_all:
            break

    return results, i2c


def disable_mcu_watchdog(
    ser,
    scl_pin: int = 3,
    sda_pin: int = 4,
    retries: int = 3,
    verbose: bool = False,
    flavor: dict | None = None,
    i2c: UBootI2C | None = None,
) -> dict | None:
    print("[-] Attempting to disable MCU watchdog via manual bit-banging...")
    if flavor is None:
        results, i2c = probe_mcu_watchdog(
            ser,
            scl_pin=scl_pin,
            sda_pin=sda_pin,
            retries=retries,
            probe_all=False,
            read_caps=False,
            verbose=verbose,
            i2c=i2c,
        )
        hit = next((r["flavor"] for r in results if r["matched"]), None)
        flavor = hit
    elif i2c is None:
        i2c = UBootI2C(ser, scl_pin=scl_pin, sda_pin=sda_pin, verbose=verbose)
        initial_dir, initial_dat = i2c.init_bus()
        print(f"[+] Initial GPIO DIR: {initial_dir:#010x}, DAT: {initial_dat:#010x}")

    if flavor is not None:
        print(f"[+] Found MCU watchdog flavor {flavor['name']} (8-bit {flavor['addr_8bit']:#x})")
        print(f"[-] Disabling MCU watchdog at {flavor['addr_8bit']:#x}...")
        i2c.write_reg(flavor["addr_8bit"], WATCHDOG_UNLOCK_REG, WATCHDOG_UNLOCK_VAL)
        i2c.write_reg(flavor["addr_8bit"], WATCHDOG_CTRL_REG, WATCHDOG_DISABLE_VAL)
        print("[+] MCU watchdog disabled.")
    else:
        print("[!] MCU watchdog not found, skipping disable.")

    sync_prompt(ser, timeout=1, settle=0.0)
    return flavor


def arm_mcu_watchdog(
    ser,
    scl_pin: int = 3,
    sda_pin: int = 4,
    retries: int = 3,
    verbose: bool = False,
    flavor: dict | None = None,
    i2c: UBootI2C | None = None,
    send_keepalive: bool = True,
) -> dict | None:
    print("[-] Attempting to arm MCU watchdog via manual bit-banging...")
    if flavor is None:
        results, i2c = probe_mcu_watchdog(
            ser,
            scl_pin=scl_pin,
            sda_pin=sda_pin,
            retries=retries,
            probe_all=False,
            read_caps=False,
            verbose=verbose,
            i2c=i2c,
        )
        flavor = next((r["flavor"] for r in results if r["matched"]), None)
    elif i2c is None:
        i2c = UBootI2C(ser, scl_pin=scl_pin, sda_pin=sda_pin, verbose=verbose)
        initial_dir, initial_dat = i2c.init_bus()
        print(f"[+] Initial GPIO DIR: {initial_dir:#010x}, DAT: {initial_dat:#010x}")

    if flavor is None:
        print("[!] MCU watchdog not found, skipping arm.")
        return None

    print(f"[+] Found MCU watchdog flavor {flavor['name']} (8-bit {flavor['addr_8bit']:#x})")
    print(f"[-] Arming MCU watchdog at {flavor['addr_8bit']:#x}...")
    unlock_acked = i2c.write_reg(flavor["addr_8bit"], WATCHDOG_UNLOCK_REG, WATCHDOG_UNLOCK_VAL)
    arm_acked = i2c.write_reg(flavor["addr_8bit"], WATCHDOG_CTRL_REG, WATCHDOG_ARM_VAL)
    t_arm = time.monotonic()

    keepalive_acked: bool | None = None
    t_keepalive = t_arm
    if send_keepalive:
        keepalive_acked = i2c.write_reg(
            flavor["addr_8bit"], WATCHDOG_KEEPALIVE_REG, WATCHDOG_KEEPALIVE_VAL
        )
        t_keepalive = time.monotonic()

    return {
        "flavor": flavor,
        "unlock_acked": unlock_acked,
        "arm_acked": arm_acked,
        "keepalive_acked": keepalive_acked,
        "t_arm": t_arm,
        "t_keepalive": t_keepalive,
    }


def measure_watchdog_reset(
    ser,
    t_ref: float,
    timeout: float = 300.0,
    t_arm: float | None = None,
    echo: bool = True,
) -> dict:
    time.sleep(0.05)
    ser.reset_input_buffer()

    buffer = ""
    first_byte_at: float | None = None
    uboot_at: float | None = None

    while (time.monotonic() - t_ref) < timeout:
        if ser.in_waiting:
            chunk = ser.read(ser.in_waiting).decode("ascii", errors="ignore")
            if echo:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            if first_byte_at is None and chunk.strip():
                first_byte_at = time.monotonic()
            buffer += chunk
            if "U-Boot" in buffer:
                uboot_at = time.monotonic()
                break
        else:
            time.sleep(0.01)

    return {
        "reset_detected": uboot_at is not None,
        "elapsed_first_byte": (first_byte_at - t_ref) if first_byte_at is not None else None,
        "elapsed_uboot": (uboot_at - t_ref) if uboot_at is not None else None,
        "elapsed_first_byte_from_arm": (
            (first_byte_at - t_arm) if (first_byte_at is not None and t_arm is not None) else None
        ),
        "elapsed_uboot_from_arm": (
            (uboot_at - t_arm) if (uboot_at is not None and t_arm is not None) else None
        ),
    }
