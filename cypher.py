"""
szyfr.py - ochrona kryptograficzna pakietow SPP (AES-256-GCM).

Czesc A: klucz i budowa IV.

Uzycie:
    python szyfr.py --gen-key    # jednorazowo: tworzy key.bin
    python szyfr.py              # autotest
"""
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "key.bin"   # wspolny klucz ziemi i satelity (NIE commitowac!)
KEY_LEN = 32           # 32 B = 256 bitow (AES-256)
SEQ_MOD = 1 << 14      # 16384 - tyle wartosci miesci 14-bitowe pole seq
TAG_LEN = 16           # dlugosc tagu GCM w bajtach


# ---------------------------------------------------------------- klucz ----

def generate_key(path: str = KEY_FILE) -> None:
    """Tworzy nowy losowy klucz. Nie nadpisuje istniejacego pliku:
    zmiana klucza po jednej stronie zerwalaby lacznosc."""
    if os.path.exists(path):
        raise FileExistsError(f"{path} juz istnieje - nie nadpisuje klucza")
    key = AESGCM.generate_key(bit_length=256)
    with open(path, "wb") as f:
        f.write(key)


def load_key(path: str = KEY_FILE) -> bytes:
    """Wczytuje klucz i sprawdza jego dlugosc."""
    with open(path, "rb") as f:
        key = f.read()
    if len(key) != KEY_LEN:
        raise ValueError(f"{path}: klucz ma {len(key)} B, oczekiwano {KEY_LEN} B")
    return key


# ------------------------------------------------------------------- IV ----

def esn_of(w: int, seq: int) -> int:
    """ESN = W * 16384 + seq  ("numer zeszytu" * stron w zeszycie + "numer strony")."""
    if not 0 <= seq < SEQ_MOD:
        raise ValueError(f"seq poza zakresem 0..{SEQ_MOD - 1}: {seq}")
    if not 0 <= w < (1 << 32):
        raise ValueError(f"W poza zakresem 32 bitow: {w}")
    return w * SEQ_MOD + seq


def build_iv(packet_type: int, apid: int, esn: int) -> bytes:
    """IV (12 B) = pole stale (4 B) || pole wywolania (8 B).

    pole stale    : 00 00 | (typ << 11 | APID) na 2 B  -> "kto nadaje" (strumien)
    pole wywolania: ESN na 8 B                          -> "ktory pakiet z kolei"
    """
    if packet_type not in (0, 1):
        raise ValueError(f"typ musi byc 0 lub 1: {packet_type}")
    if not 0 <= apid <= 0x7FF:
        raise ValueError(f"APID poza zakresem 11 bitow: {apid}")
    if not 0 <= esn < (1 << 64):
        raise ValueError(f"ESN poza zakresem 64 bitow: {esn}")

    fixed = (packet_type << 11) | apid          # 12 bitow: typ + APID
    return bytes(2) + fixed.to_bytes(2, "big") + esn.to_bytes(8, "big")


# ------------------------------------------------------------- autotest ----

def _selftest() -> None:
    # pakiet testowy o polach:  typ 1, APID 5, W = 2, seq = 300
    esn = esn_of(2, 300)
    assert esn == 33068, esn
    iv = build_iv(1, 5, esn)
    expected = bytes.fromhex("00 00 08 05 00 00 00 00 00 00 81 2C")
    print(f"ESN = {esn} = 0x{esn:X}")
    print(f"IV  = {iv.hex(' ')}")
    assert iv == expected, "IV niezgodny z wektorem testowym!"
    assert len(iv) == 12

    # granica zawiniecia: ostatni pakiet W=1 i pierwszy W=2 maja kolejne ESN
    assert esn_of(1, SEQ_MOD - 1) + 1 == esn_of(2, 0) == 32768

    # TC i TM z tym samym ESN musza miec rozne IV
    assert build_iv(1, 0x10, esn) != build_iv(0, 0x10, esn)
    print("czesc A: OK")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--gen-key":
        generate_key()
        print(f"utworzono {KEY_FILE}")
    else:
        _selftest()