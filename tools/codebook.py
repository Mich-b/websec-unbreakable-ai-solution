#!/usr/bin/env python3
"""Generates a one-time-pad codebook for Unbreakable (assignment 3, step 1).

The codebook is exchanged in advance, out of band (e.g. printed and handed over), between two people.
It contains:
  * N numbered OTP key lines of L symbols from A-Z, 0-9 and '_' (space). Each line is used ONCE.
    Convention: the person who starts the conversation uses odd lines, the other one even lines,
    so both can send without coordinating and without ever reusing a line.
  * One separate HMAC-SHA256 key (256 bits, hex), never derived from or mixed with the OTP keys.

Uses the `secrets` module (OS CSPRNG). Python's `random` and JavaScript's `Math.random` are NOT suitable:
they are predictable PRNGs (Mersenne Twister / xorshift) whose state can be reconstructed from output.

Usage: python tools/codebook.py --pair alice-bob [--lines 50] [--length 40] > codebook-alice-bob.txt
The output is git-ignored (codebook*.txt) and must never be committed or sent through the app itself.
"""
import argparse
import datetime
import secrets

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--pair", required=True, help="who shares this codebook, e.g. alice-bob")
    p.add_argument("--lines", type=int, default=50)
    p.add_argument("--length", type=int, default=40)
    a = p.parse_args()

    print(f"# Unbreakable codebook for {a.pair} - generated {datetime.date.today().isoformat()}")
    print("# Odd lines: first person, even lines: second person. Cross out a line after use.")
    print(f"HMAC-KEY {secrets.token_hex(32)}")
    for n in range(1, a.lines + 1):
        key = "".join(secrets.choice(ALPHABET) for _ in range(a.length))
        print(f"{n:03d} {key}")


if __name__ == "__main__":
    main()
