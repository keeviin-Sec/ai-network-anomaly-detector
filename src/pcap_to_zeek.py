import sys
import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP

def convertir_pcap_a_zeek_csv(ruta_pcap: str, ruta_csv: str):
    paquetes = rdpcap(ruta_pcap)
    flujos = {}

    for pkt in paquetes:
        if IP not in pkt:
            continue

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ts = float(pkt.time)
        tamano = len(pkt)

        if TCP in pkt:
            proto = "tcp"
            dport = pkt[TCP].dport
            sport = pkt[TCP].sport
        elif UDP in pkt:
            proto = "udp"
            dport = pkt[UDP].dport
            sport = pkt[UDP].sport
        else:
            continue

        # Agrupar bidireccionalmente por par de IPs y puerto
        clave_ida = (src_ip, dst_ip, dport, proto)
        clave_vuelta = (dst_ip, src_ip, sport, proto)

        if clave_ida in flujos:
            f = flujos[clave_ida]
            f["orig_bytes"] += tamano
            f["orig_pkts"] += 1
            f["end_ts"] = max(f["end_ts"], ts)
        elif clave_vuelta in flujos:
            f = flujos[clave_vuelta]
            f["resp_bytes"] += tamano
            f["resp_pkts"] += 1
            f["end_ts"] = max(f["end_ts"], ts)
        else:
            flujos[clave_ida] = {
                "ts": ts,
                "end_ts": ts,
                "id.orig_h": src_ip,
                "id.resp_h": dst_ip,
                "id.resp_p": dport,
                "proto": proto,
                "orig_bytes": tamano,
                "resp_bytes": 0,
                "orig_pkts": 1,
                "resp_pkts": 0,
            }

    registros = []
    for f in flujos.values():
        f["duration"] = round(max(f["end_ts"] - f["ts"], 0.001), 4)
        del f["end_ts"]
        registros.append(f)

    df = pd.DataFrame(registros)
    df.to_csv(ruta_csv, index=False)
    print(f"[+] Conversión exitosa: {len(df)} flujos de red guardados en {ruta_csv}")

if __name__ == "__main__":
    pcap_in = sys.argv[1] if len(sys.argv) > 1 else "data/captura_real.pcap"
    csv_out = sys.argv[2] if len(sys.argv) > 2 else "data/conn_real.csv"
    convertir_pcap_a_zeek_csv(pcap_in, csv_out)
