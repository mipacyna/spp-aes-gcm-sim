import packet,config,socket
import szyfr  # NOWE
key = szyfr.load_key()                                     # NOWE: wspolny klucz
stan = szyfr.Stan("stan_ziemia.json")                      # NOWE: "notes" ziemi
tx = szyfr.Nadawca(key, stan, config.TC, config.APID_TC)   # NOWE: nadajemy TC
rx = szyfr.Odbiorca(key, stan, config.TM)                  # NOWE: przyjmujemy tylko TM
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((config.HOST, config.EARTH_PORT))  # eter dostarcza telemetrie na ten port
s.settimeout(3)
s.sendto(tx.seal(b"PING"), (config.HOST, config.ETHER_PORT))  # ZMIENIONE: bylo packet.pack(...)
try:
    raw,addr=s.recvfrom(4096)
    print(raw.hex(" "))
    try:                                   # NOWE: sprawdzenie odpowiedzi
        p, data = rx.open(raw)
        print(data)
    except szyfr.Odrzucony as e:
        print(f"odrzucono odpowiedz: {e}")
except socket.timeout:
    print("brak odpowiedzi (ramka zgubiona w eterze?)")
