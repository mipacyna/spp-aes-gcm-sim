# Schemat szyfrowania pakietów SPP

Każdy pakiet SPP (TC i TM) jest chroniony algorytmem **AES-256-GCM** ze wspólnym kluczem 256-bitowym (`key.bin`). GCM w jednym przebiegu szyfruje dane i liczy 16-bajtowy **tag** (pieczęć), który obejmuje zarówno szyfrogram, jak i jawny nagłówek.

## 1. Budowa zabezpieczonego pakietu

```
 ┌──────────────── 6 B ────────────────┬──── N B ─────┬──── 16 B ────┐
 │         NAGŁÓWEK SPP                │  SZYFROGRAM  │     TAG      │
 │   jawny, chroniony tagiem (AAD)     │  zaszyfrowany│              │
 └─────────────────────────────────────┴──────────────┴──────────────┘
                                       └──────── pole danych ────────┘
                                               (N + 16 B)
```

| Część | Rozmiar | Szyfrowana? | Chroniona tagiem? |
|---|---|---|---|
| Nagłówek SPP | 6 B | **nie** (jawny) | **tak** (AAD) |
| Dane (np. `PING`) | N B | **tak** → szyfrogram o tej samej długości | **tak** |
| Tag | 16 B | nie dotyczy (to wynik GCM) | sam jest pieczęcią |

Nagłówek pozostaje jawny, ponieważ eter (sieć) musi z niego odczytać typ pakietu i długość. Jest jednak wejściem AAD do GCM, więc zmiana dowolnego jego bitu powoduje niezgodność tagu i odrzucenie pakietu.

## 2. Pola nagłówka (wszystkie jawne, wszystkie chronione tagiem)

```
 bajty 0–1                      bajty 2–3                 bajty 4–5
 ┌─────┬─────┬─────┬─────────┐  ┌──────────┬───────────┐  ┌──────────────┐
 │ pvn │ typ │ sec │  APID   │  │ seq_flag │    seq    │  │   długość    │
 │ 3 b │ 1 b │ 1 b │  11 b   │  │   2 b    │   14 b    │  │    16 b      │
 └─────┴─────┴─────┴─────────┘  └──────────┴───────────┘  └──────────────┘
```

| Pole | Bity | Wartość u nas |
|---|---|---|
| `pvn` | 3 | 0 |
| typ | 1 | 1 = TC (ziemia → satelita), 0 = TM (satelita → ziemia) |
| `sec_flag` | 1 | 0 (brak drugiego nagłówka) |
| APID | 11 | TC: `0x10`, TM: `0x11` |
| `seq_flag` | 2 | `11` (pakiet niesegmentowany) |
| `seq` | 14 | licznik pakietów 0–16383 |
| długość | 16 | (szyfrogram + tag) − 1 |

Przykład dla `PING` (4 B): nagłówek `10 10 C0 00 00 13`, pole danych 4 + 16 = 20 B, w polu długości 19.

## 3. IV (nieprzesyłany)

IV ma 12 B i jest budowany niezależnie przez nadawcę i odbiorcę, zgodnie z zaleceniem NIST SP 800-38D, pkt 8.2.1:

```
 ┌────────── pole stałe (4 B) ──────────┬──────── pole wywołania (8 B) ────────┐
 │  00 00  │  typ (1 b) + APID (11 b)   │                 ESN                  │
 └──────────────────────────────────────┴──────────────────────────────────────┘

 ESN = W · 2^14 + seq
```

- **seq**: 14 bitów, jawny w nagłówku, zawija się po 16384 pakietach.
- **W**: 32-bitowy licznik rund, **nie jest przesyłany**. Nadawca zwiększa go przy każdym starcie i przy zawinięciu `seq` i zapisuje do pliku stanu **przed** wysłaniem pakietu.
- **ESN** (Extended Sequence Number): unikalny numer pakietu w strumieniu, gwarantuje, że IV nigdy się nie powtórzy.

Przykład: TC, APID `0x10`, W = 1, seq = 0 → ESN = 16384 → IV = `00 00 08 10 00 00 00 00 00 00 40 00`.

## 4. Przebieg szyfrowania (nadawca)

```
  dane ──────────────────────────────┐
                                     ▼
  W, seq ──► ESN ──► IV ──────►  AES-256-GCM  ──►  szyfrogram + tag
                                     ▲    ▲
  klucz K ───────────────────────────┘    │
  nagłówek (pack_header) ───── AAD ───────┘

  wysyłany pakiet = nagłówek ‖ szyfrogram ‖ tag
```

## 5. Przebieg odbioru (odbiorca)

```
 pakiet
   │ 1. długość ≥ 22 B i zgodna z polem długości      → inaczej: zla dlugosc
   │ 2. pvn = 0, seq_flag = 11                         → inaczej: zly naglowek
   │ 3. R1: typ zgodny z kierunkiem                    → inaczej: zly kierunek
   │ 4. dla W ∈ {W_last, W_last+1, W_last+2}:
   │       ESN → IV → odszyfrowanie i weryfikacja tagu → żaden nie pasuje: zly tag
   │ 5. ESN > ostatnio przyjęty ESN                    → inaczej: powtorka
   ▼ 6. zapis nowego ESN, przekazanie danych
```

Odbiorca nie zna W, więc sprawdza kilka kandydatów. Tylko właściwy W daje ten sam IV co u nadawcy, a więc zgodny tag.

## 6. Podsumowanie: co chroni przed czym

| Zagrożenie | Mechanizm |
|---|---|
| podsłuch treści | szyfrowanie pola danych |
| modyfikacja danych lub nagłówka | tag (dane + nagłówek jako AAD) |
| wstrzyknięcie / podszycie | tag (bez klucza nie da się go policzyć) |
| powtórzenie pakietu | ESN musi być większy od ostatnio przyjętego |
| odbicie pakietu do nadawcy | reguła R1 (kontrola bitu typu przed odszyfrowaniem) |
| powtórzenie IV po restarcie | zapis W do pliku przed wysłaniem |

**Nie są ukrywane:** typ, APID, numer `seq` i długość pakietu (jawny nagłówek).
