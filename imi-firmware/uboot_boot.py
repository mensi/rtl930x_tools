#!/usr/bin/env python3
# /// script
# dependencies = [
#   "pyserial",
# ]
# ///

import argparse
import os
import shutil
import struct
import sys
import time

import serial

from uboot_common import (
    DEFAULT_BAUD,
    DEFAULT_PORT,
    disable_mcu_watchdog,
    disable_soc_watchdog,
    exec_cmd,
    send_break,
    sync_prompt,
    wait_for_byte,
    wait_for_string,
)

# Constants
BAUD_UPLOAD = 115200
TFTP_LOAD_ADDR = '0x84f00000'

# YModem Constants
SOH = b'\x01'
STX = b'\x02'
EOT = b'\x04'
ACK = b'\x06'
NAK = b'\x15'
CAN = b'\x18'
CRC = b'C'


def change_baudrate(ser):
    print(f"\n[-] Requesting baudrate change to {BAUD_UPLOAD}...")
    ser.write(f'setenv baudrate {BAUD_UPLOAD}\n'.encode('ascii'))

    # Wait for Switch baudrate message
    buffer = ""
    start_time = time.time()
    while time.time() - start_time < 2:
        if ser.in_waiting:
            chunk = ser.read(ser.in_waiting).decode('ascii', errors='ignore')
            sys.stdout.write(chunk)
            sys.stdout.flush()
            buffer += chunk
            if "Switch baudrate" in buffer or "press ENTER" in buffer:
                break
        time.sleep(0.01)

    time.sleep(0.2)
    ser.baudrate = BAUD_UPLOAD
    print(f"[+] Terminal baudrate switched to {BAUD_UPLOAD}")

    time.sleep(0.5)
    ser.write(b'\r\n\n')
    if wait_for_string(ser, "#", timeout=5) or wait_for_string(ser, "RTL9300", timeout=5):
        print("\n[+] U-Boot prompt received at 115200 baud.")
        return True
    print("\n[!] Baudrate switch failed or no prompt received.")
    return False


def crc16(data):
    crc = 0
    for b in data:
        crc ^= (b << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = (crc << 1) ^ 0x1021
            else:
                crc = (crc << 1)
            crc &= 0xFFFF
    return crc


def send_ymodem(ser, filepath):
    filesize = os.path.getsize(filepath)
    filename = os.path.basename(filepath)

    print(f"\n[-] Starting Ymodem upload of {filename} ({filesize} bytes)...")

    if wait_for_byte(ser, [CRC], timeout=30) != CRC:
        print("\n[!] Timeout waiting for initial 'C'")
        return False

    header = filename.encode('ascii') + b'\x00' + str(filesize).encode('ascii') + b'\x00'
    header = header.ljust(128, b'\x00')
    packet = SOH + b'\x00\xff' + header + struct.pack('>H', crc16(header))
    ser.write(packet)

    if wait_for_byte(ser, [ACK], timeout=5) != ACK: return False
    if wait_for_byte(ser, [CRC], timeout=5) != CRC: return False

    with open(filepath, 'rb') as f:
        block_num = 1
        sent_bytes = 0
        while True:
            chunk = f.read(1024)
            if not chunk: break

            sent_bytes += len(chunk)
            chunk = chunk.ljust(1024, b'\x1a')

            packet = STX + struct.pack('BB', block_num & 0xFF, (255 - (block_num & 0xFF))) + chunk + struct.pack('>H', crc16(chunk))
            ser.write(packet)

            if wait_for_byte(ser, [ACK], timeout=10) != ACK:
                print(f"\n[!] Failed at block {block_num}")
                return False

            block_num += 1
            if block_num % 20 == 0:
                sys.stdout.write(f"\rProgress: {sent_bytes}/{filesize} bytes ({(sent_bytes/filesize)*100:.1f}%)")
                sys.stdout.flush()

            # Tiny delay for stability
            time.sleep(0.001)

    ser.write(EOT)
    wait_for_byte(ser, [NAK], timeout=2)
    ser.write(EOT)
    wait_for_byte(ser, [ACK], timeout=2)
    wait_for_byte(ser, [CRC], timeout=2)

    null_block = b'\x00' * 128
    packet = SOH + b'\x00\xff' + null_block + struct.pack('>H', crc16(null_block))
    ser.write(packet)
    wait_for_byte(ser, [ACK], timeout=2)

    print("\n[+] Upload complete!")
    return True


def boot_via_tftp(ser, image_path, tftp_server, tftp_image, usb_eth_mac):
    tftp_dest = f'/srv/tftp/{tftp_image}'
    print(f"[-] Copying {image_path} → {tftp_dest}...")
    shutil.copy2(image_path, tftp_dest)
    print("[+] Image copied.")

    if usb_eth_mac:
        print(f"[-] Setting up USB Ethernet MAC address: {usb_eth_mac}...")
        exec_cmd(ser, f'env set ethaddr {usb_eth_mac}')
        exec_cmd(ser, f'env set usbethaddr {usb_eth_mac}')
    else:
        print("[!] Warning: USB_ETH_MAC not provided, skipping MAC address setup.")

    print("[-] Starting USB subsystem...")
    if not exec_cmd(ser, 'usb start', timeout=30):
        print("[!] USB start timed out.")
        return False

    print(f"[-] Starting TFTP download from {tftp_server}:{tftp_image} to {TFTP_LOAD_ADDR}...")
    if not exec_cmd(ser, f'tftpboot {TFTP_LOAD_ADDR} {tftp_server}:{tftp_image}', timeout=120):
        print("[!] tftpboot timed out.")
        return False

    print(f"\n[+] Image successfully loaded via TFTP.")
    print(f"bootm {TFTP_LOAD_ADDR}")
    return True


def boot_via_ymodem(ser, image_path):
    print("[-] Sending 'loady 0x84f00000' command...")
    ser.write(b'loady 0x84f00000\n')
    if send_ymodem(ser, image_path):
        print("\n[+] Image successfully loaded.")
        print("bootm 0x84f00000")
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description='Boot Horaco switch via U-Boot')
    parser.add_argument('image_path', help='Path to the kernel image')
    parser.add_argument('--port', default=DEFAULT_PORT, help=f'Serial port (default: {DEFAULT_PORT})')
    parser.add_argument('--baud', type=int, default=DEFAULT_BAUD, help=f'Initial baudrate (default: {DEFAULT_BAUD})')
    parser.add_argument('--tftp-server', default='192.168.1.111', help='TFTP server IP (default: 192.168.1.111)')
    parser.add_argument('--tftp-image', default='openwrt.img', help='TFTP image filename (default: openwrt.img)')
    parser.add_argument('--usb-eth-mac', help='USB Ethernet MAC address')
    parser.add_argument('--ymodem', action='store_true',
                        help='Use YModem serial transfer instead of USB TFTP (default: TFTP)')
    parser.add_argument('--disable-watchdog', action='store_true',
                        help='Disable MCU watchdog via I2C bit-bang in U-Boot (default: let kernel driver handle it)')
    args = parser.parse_args()

    try:
        ser = serial.Serial(args.port, args.baud, timeout=0.1)
    except Exception as e:
        print(f"[!] Error opening port: {e}")
        return

    if send_break(ser):
        # Clear any initial garbage
        sync_prompt(ser, timeout=2, settle=0.5)

        # Disable hardware watchdog timer via mw command
        disable_soc_watchdog(ser)

        # Disable MCU watchdog
        if args.ymodem:
            print("[!] Warning: Disabling MCU watchdog implicitly for YModem upload to prevent interruption during the long transfer.")
            disable_mcu_watchdog(ser)
        elif args.disable_watchdog:
            disable_mcu_watchdog(ser)
        else:
            print("[-] Skipping MCU watchdog disable (kernel driver will handle it).")

        # Disable autoboot for the session
        ser.write(b'setenv bootdelay -1\n')
        time.sleep(0.1)
        ser.write(b'setenv bootcmd\n')
        time.sleep(0.1)

        if change_baudrate(ser):
            time.sleep(0.5)
            ser.reset_input_buffer()
            ser.write(b'\n')
            if not wait_for_string(ser, "#", timeout=5) and not wait_for_string(ser, "RTL9300", timeout=5):
                print("[!] Failed to get prompt after baudrate change.")
                ser.write(b'\n')
                wait_for_string(ser, "#", timeout=2)

            if args.ymodem:
                boot_via_ymodem(ser, args.image_path)
            else:
                boot_via_tftp(ser, args.image_path, args.tftp_server, args.tftp_image, args.usb_eth_mac)

    ser.close()


if __name__ == '__main__':
    main()
