#!/usr/bin/env python3
"""Verify the MKV block cipher on an ESP32 over its USB serial connection."""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import serial


ROOT = Path(__file__).resolve().parents[1]
VECTOR_FILE = Path(__file__).with_name("test_vectors_tcvn.json")
READY_LINE = "READY MKV_CORE_TEST"
SERIAL_TIMEOUT = 15


def load_vectors():
    with VECTOR_FILE.open(encoding="utf-8") as vector_file:
        vectors = json.load(vector_file)

    if not isinstance(vectors, list) or not vectors:
        raise ValueError(f"No test vectors found in {VECTOR_FILE}")

    for vector in vectors:
        vector["key"] = bytes.fromhex(vector["key_hex"])
        vector["plain"] = bytes.fromhex(vector["plain_hex"])
        vector["expected"] = bytes.fromhex(vector["cipher_hex"])
        if len(vector["key"]) not in (16, 24, 32):
            raise ValueError(f"Invalid MKV key length in {vector['name']}")
        if len(vector["plain"]) != 16 or len(vector["expected"]) != 16:
            raise ValueError(f"Invalid block length in {vector['name']}")

    return vectors


def read_response(esp, expected_prefix, deadline):
    while time.monotonic() < deadline:
        line = esp.readline().decode("ascii", errors="replace").strip()
        if line.startswith("ERROR "):
            raise RuntimeError(f"ESP32 reported: {line}")
        if line.startswith(expected_prefix):
            return line
    raise TimeoutError(f"Timed out waiting for {expected_prefix.strip()}")


def format_hex(data):
    return " ".join(f"{byte:02X}" for byte in data)


def main():
    parser = argparse.ArgumentParser(
        description="Run TCVN 14263:2024 MKV test vectors on an ESP32."
    )
    parser.add_argument("--port", required=True, help="ESP32 serial port, e.g. COM5")
    parser.add_argument("--baud", type=int, default=115200, help="Serial baud rate")
    parser.add_argument(
        "--iterations", type=int, default=1000,
        help="Encryption/decryption iterations used for timing (default: 1000)",
    )
    parser.add_argument(
        "--upload", action="store_true",
        help="Build and upload the dedicated MKV test firmware before testing",
    )
    args = parser.parse_args()

    if args.iterations < 1:
        parser.error("--iterations must be greater than zero")

    if args.upload:
        subprocess.run(
            [
                sys.executable, "-m", "platformio", "run",
                "-e", "mkv_core_test", "-t", "upload",
                "--upload-port", args.port,
            ],
            cwd=ROOT,
            check=True,
        )

    vectors = load_vectors()
    passed = 0
    failed = 0

    with serial.Serial(args.port, args.baud, timeout=1) as esp:
        print(f"Waiting for ESP32 test firmware on {args.port}...")
        read_response(esp, READY_LINE, time.monotonic() + SERIAL_TIMEOUT)

        for vector in vectors:
            esp.reset_input_buffer()
            command = (
                f"RUN {vector['key'].hex()} {vector['plain'].hex()} "
                f"{args.iterations}\n"
            )
            esp.write(command.encode("ascii"))

            response = read_response(
                esp, "RESULT ", time.monotonic() + SERIAL_TIMEOUT
            )
            fields = response.split()
            if len(fields) != 5:
                raise RuntimeError(f"Malformed ESP32 response: {response}")

            actual_cipher = bytes.fromhex(fields[1])
            actual_plain = bytes.fromhex(fields[2])
            enc_us = float(fields[3])
            dec_us = float(fields[4])

            enc_ok = actual_cipher == vector["expected"]
            dec_ok = actual_plain == vector["plain"]
            result = "PASS" if enc_ok and dec_ok else "FAIL"
            passed += result == "PASS"
            failed += result == "FAIL"

            key_bits = len(vector["key"]) * 8
            rounds = {128: 7, 192: 8, 256: 9}[key_bits]
            case_number = vector["name"].split("_")[1]
            print(f"\n[{case_number}] MKV-128/{key_bits} ({rounds} vòng)")
            print(f"Plaintext : {format_hex(vector['plain'])}")
            print(f"Key       : {format_hex(vector['key'])}")
            print(f"Expected  : {format_hex(vector['expected'])}")
            print(f"Actual(enc): {format_hex(actual_cipher)}")
            print(f"Actual(dec): {format_hex(actual_plain)}")
            print(f"Enc time  : {enc_us:.2f} us")
            print(f"Dec time  : {dec_us:.2f} us")
            print(f"Status    : {result}")

    print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, serial.SerialException, subprocess.CalledProcessError,
            TimeoutError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(1)