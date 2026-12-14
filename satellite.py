import socket
import packet
import config
import szyfr  # NOWE


def main():
    key = szyfr.load_key()                                     # NOWE: wspolny klucz
    stan = szyfr.Stan("stan_satelita.json")                    # NOWE: "notes" satelity
    rx = szyfr.Odbiorca(key, stan, config.TC)                  # NOWE: przyjmujemy tylko TC
    tx = szyfr.Nadawca(key, stan, config.TM, config.APID_TM)   # NOWE: nadajemy TM

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((config.HOST, config.SAT_PORT))
    print("satellite is listening on port "+str(config.SAT_PORT))
    ether = (config.HOST, config.ETHER_PORT)
    while True:
        try:
            raw, addr = sock.recvfrom(65535) # odbior pakietu (zawsze z eteru)
        except ConnectionResetError:
            continue # Windows: ICMP port unreachable po poprzedniej wysylce
        try:                                   # ZMIENIONE: bylo packet.unpack(raw)
            p, data = rx.open(raw)             # sprawdzenie + odszyfrowanie
        except szyfr.Odrzucony as e:
            print(raw.hex(" "))
            print(f"odrzucono: {e}")
            continue                           # na odrzucony pakiet nie odpowiadamy
        sock.sendto(tx.seal(b"received"), ether) # ZMIENIONE: bylo packet.pack(...) z seq z TC
        print(raw.hex(" "))
        print(data)
if __name__ == "__main__":
    main()