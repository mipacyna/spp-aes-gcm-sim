"""
szyfr.py - ochrona kryptograficzna pakietow SPP (AES-256-GCM).

Czesc A: klucz i budowa IV.
Czesc B: stan trwaly, Nadawca, Odbiorca.

Uzycie:
    python szyfr.py --gen-key    # jednorazowo: tworzy key.bin
    python szyfr.py              # autotest (bez sieci)
"""
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import packet

KEY_FILE = "key.bin"   # wspolny klucz ziemi i satelity (NIE commitowac!)
KEY_LEN = 32           # 32 B = 256 bitow (AES-256)
SEQ_MOD = 1 << 14      # 16384 - tyle wartosci miesci 14-bitowe pole seq
TAG_LEN = 16           # dlugosc tagu GCM w bajtach
HEADER_LEN = 6         # naglowek SPP
K_CANDIDATES = 2       # odbiorca probuje W_last, W_last+1, W_last+2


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

def esn_of(w: int, seq: int) -> int: #liczymy nasz ESN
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


# ------------------------------------------------------------ czesc B -----

class Odrzucony(Exception):
    """Pakiet odrzucony przez odbiorce. str(wyjatek) = powod."""


class Stan:
    """Trwaly stan jednego wezla (symulacja pamieci nieulotnej), plik JSON:
        tx_W       - numer "zeszytu" nadawcy
        rx_esn_max - najwiekszy przyjety ESN odbiorcy (None = nic jeszcze nie przyszlo)
    """

    def __init__(self, path: str): #tutaj wczytujemy stany poczatkowe a wiec tutaj path kieruje do stanow
        self.path = path                          
        try:
            with open(path) as f:
                d = json.load(f)
        except FileNotFoundError:
            d = {}
        self.tx_W = d.get("tx_W", 0)
        self.rx_esn_max = d.get("rx_esn_max")

    def save(self) -> None:
        with open(self.path, "w") as f:
            json.dump({"tx_W": self.tx_W, "rx_esn_max": self.rx_esn_max}, f)


class Nadawca:
    """Szyfruje pakiety jednego strumienia (typ, APID)."""

    def __init__(self, key: bytes, stan: Stan, packet_type: int, apid: int):
        self.aead = AESGCM(key)
        self.stan = stan
        self.packet_type = packet_type
        self.apid = apid
        # nowy "zeszyt" przy kazdym starcie i ZAPIS PRZED pierwszym wyslaniem:
        # po awarii i restarcie W bedzie wieksze, wiec IV sie nie powtorzy
        self.stan.tx_W += 1
        self.stan.save()
        self.w = self.stan.tx_W
        self.seq = 0

    def seal(self, data: bytes) -> bytes:
        """Zwraca gotowy pakiet: naglowek | szyfrogram | tag."""
        if len(data) + TAG_LEN > 65536:
            raise ValueError("dane za dlugie na jeden pakiet SPP")

        if self.seq == SEQ_MOD:          # zawiniecie seq: nowy zeszyt
            self.w += 1
            self.stan.tx_W = self.w
            self.stan.save()             # zapis PRZED wyslaniem
            self.seq = 0

        esn = esn_of(self.w, self.seq)
        header = packet.pack_header(self.packet_type, 0, self.apid, 0b11,
                                    self.seq, len(data) + TAG_LEN)
        iv = build_iv(self.packet_type, self.apid, esn)
        body = self.aead.encrypt(iv, data, header)   # szyfrogram + tag (16 B)
        self.seq += 1
        return header + body


class Odbiorca:
    """Sprawdza i odszyfrowuje pakiety. Przyjmuje tylko typ expected_type (R1)."""

    def __init__(self, key: bytes, stan: Stan, expected_type: int):
        self.aead = AESGCM(key)
        self.stan = stan
        self.expected_type = expected_type

    def open(self, raw: bytes):
        """Zwraca (SpacePacket, dane). Przy odrzuceniu rzuca Odrzucony(powod)."""
        #  dlugosc: minimum naglowek + tag i zgodnosc z polem dlugosci
        if len(raw) < HEADER_LEN + TAG_LEN:
            raise Odrzucony("zla dlugosc")
        length = int.from_bytes(raw[4:6], "big")
        if len(raw) != HEADER_LEN + length + 1:
            raise Odrzucony("zla dlugosc")

        #  naglowek
        p, _, _ = packet.unpack(raw)
        if p.pvn != 0 or p.seq_flag != 0b11:
            raise Odrzucony("zly naglowek")

        #  R1: kierunek (satelita tylko TC, ziemia tylko TM)
        if p.packet_type != self.expected_type:
            raise Odrzucony("zly kierunek")

        #  kandydaci W: tag rozstrzyga ktory jest prawdziwy
        header, body = raw[:HEADER_LEN], raw[HEADER_LEN:]
        esn_max = self.stan.rx_esn_max
        w_last = 0 if esn_max is None else esn_max // SEQ_MOD
        for w in range(w_last, w_last + K_CANDIDATES + 1):
            esn = esn_of(w, p.seq_number)
            iv = build_iv(p.packet_type, p.apid, esn)
            try:
                data = self.aead.decrypt(iv, body, header)
                break                    # tag zgodny: mamy W i ESN
            except InvalidTag:
                continue
        else:
            raise Odrzucony("zly tag")

        # powtorka: przyjmujemy tylko ESN wiekszy niz dotad widziany
        if esn_max is not None and esn <= esn_max:
            raise Odrzucony("powtorka")

        #  dopiero teraz zmiana stanu
        self.stan.rx_esn_max = esn
        self.stan.save()
        return p, data


# ------------------------------------------------------------- autotest ----

def _selftest_a() -> None:
    # wektor testowy ze specyfikacji: typ 1, APID 5, W = 2, seq = 300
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


def _expect_reject(rx: "Odbiorca", raw: bytes, reason: str) -> None:
    try:
        rx.open(raw)
    except Odrzucony as e:
        assert str(e) == reason, f"oczekiwano '{reason}', jest '{e}'"
        return
    raise AssertionError(f"pakiet przyjety, a mial byc odrzucony ({reason})")


def _selftest_b() -> None:
    import tempfile

    key = AESGCM.generate_key(bit_length=256)     # klucz tylko do testu
    with tempfile.TemporaryDirectory() as d:
        f_earth = os.path.join(d, "stan_ziemia.json")
        f_sat = os.path.join(d, "stan_satelita.json")

        tx = Nadawca(key, Stan(f_earth), 1, 0x10)        # ziemia nadaje TC
        rx = Odbiorca(key, Stan(f_sat), 1)               # satelita przyjmuje TC

        #  zwykly pakiet
        raw = tx.seal(b"PING")
        p, data = rx.open(raw)
        assert data == b"PING" and p.seq_number == 0
        assert b"PING" not in raw                         # dane nie leca jawnie
        print("1. zwykly pakiet: OK  ", raw.hex(" "))

        #  zmiana dowolnego bajtu -> odrzucony
        raw = tx.seal(b"PING")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 0x01
            try:
                rx.open(bytes(bad))
                raise AssertionError(f"przyjeto pakiet ze zmienionym bajtem {i}")
            except Odrzucony:
                pass
        rx.open(raw)                                      # oryginal nadal przechodzi
        print("2. zmiana kazdego bajtu: odrzucona, OK")

        #  powtorka
        _expect_reject(rx, raw, "powtorka")
        print("3. powtorka: OK")

        #  R1: odbicie TC z powrotem do ziemi (ziemia przyjmuje tylko TM)
        rx_earth = Odbiorca(key, Stan(os.path.join(d, "x.json")), 0)
        _expect_reject(rx_earth, tx.seal(b"PING"), "zly kierunek")
        print("4. odbicie (R1): OK")

        #  zawiniecie seq: 16383 -> 0, nowe W
        tx.seq = SEQ_MOD - 1
        w_before = tx.w
        for _ in range(3):
            rx.open(tx.seal(b"x"))
        assert tx.w == w_before + 1 and tx.seq == 2
        print("5. zawiniecie seq: OK")

        #  restart nadawcy: W+1, seq od 0, odbiorca nadal przyjmuje
        tx = Nadawca(key, Stan(f_earth), 1, 0x10)
        rx.open(tx.seal(b"po restarcie"))
        print("6. restart nadawcy: OK")

        #  restart odbiorcy: stan z pliku, stara powtorka dalej odrzucona
        old = tx.seal(b"stary")
        rx.open(old)
        rx = Odbiorca(key, Stan(f_sat), 1)
        _expect_reject(rx, old, "powtorka")
        print("7. restart odbiorcy: OK")

        #  obcy klucz -> zly tag
        tx_bad = Nadawca(AESGCM.generate_key(bit_length=256),
                         Stan(os.path.join(d, "y.json")), 1, 0x10)
        _expect_reject(rx, tx_bad.seal(b"SELF_DESTRUCT"), "zly tag")
        print("8. obcy klucz: OK")

        #  ZNANE OGRANICZENIE: 3 restarty nadawcy bez dostarczenia -> rozjazd
        for _ in range(3):
            tx = Nadawca(key, Stan(f_earth), 1, 0x10)
        _expect_reject(rx, tx.seal(b"za daleko"), "zly tag")
        print("9. rozsynchronizowanie po 3 restartach (ograniczenie): OK")

    print("czesc B: OK")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--gen-key":
        generate_key()
        print(f"utworzono {KEY_FILE}")
    else:
        _selftest_a()
        _selftest_b()