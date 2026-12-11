import json
from typing import Tuple, List
import numpy as np
import pandas as pd

FEATURE_COLUMNS: List[str] = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "id.resp_p",
    "bytes_ratio",
    "orig_bytes_per_pkt",
    "resp_bytes_per_pkt",
    "bytes_per_sec",
]

def extraer_caracteristicas_red(df: pd.DataFrame) -> pd.DataFrame:
    """Transforma logs crudos tipo Zeek conn.log en vectores numéricos para ML."""
    data = df.copy()

    cols_numericas = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "id.resp_p"]
    for col in cols_numericas:
        if col not in data.columns:
            data[col] = 0.0
        data[col] = pd.to_numeric(data[col], errors="coerce").fillna(0.0)

    # Ingeniería de características (Feature Engineering)
    data["bytes_ratio"] = (data["orig_bytes"] + 1.0) / (data["resp_bytes"] + 1.0)
    data["orig_bytes_per_pkt"] = data["orig_bytes"] / np.maximum(data["orig_pkts"], 1.0)
    data["resp_bytes_per_pkt"] = data["resp_bytes"] / np.maximum(data["resp_pkts"], 1.0)
    total_bytes = data["orig_bytes"] + data["resp_bytes"]
    data["bytes_per_sec"] = total_bytes / np.maximum(data["duration"], 0.001)

    return data

def cargar_zeek_log(ruta_archivo: str) -> pd.DataFrame:
    """Lee un archivo conn.log de Zeek en formato NDJSON, JSON o CSV."""
    if ruta_archivo.endswith(".csv"):
        df = pd.read_csv(ruta_archivo)
    else:
        registros = []
        with open(ruta_archivo, "r", encoding="utf-8") as f:
            contenido = f.read().strip()
            if contenido.startswith("["):
                registros = json.loads(contenido)
            else:
                for linea in contenido.splitlines():
                    linea = linea.strip()
                    if linea and not linea.startswith("#"):
                        registros.append(json.loads(linea))
        df = pd.DataFrame(registros)

    return extraer_caracteristicas_red(df)

def generar_dataset_zeek_demo(ruta_salida: str = "data/zeek_conn_sample.csv", semilla: int = 42) -> pd.DataFrame:
    """Genera tráfico base corporativo normal + 3 campañas de ataque ocultas para evaluación."""
    rng = np.random.default_rng(semilla)

    # 1. Tráfico Normal (950 conexiones): Navegación HTTPS, DNS, actualizaciones y correo
    n_normal = 950
    puertos_normales = rng.choice([443, 80, 53, 993, 22], size=n_normal, p=[0.65, 0.15, 0.12, 0.05, 0.03])
    ips_internas = [f"10.10.20.{i}" for i in rng.integers(10, 80, size=n_normal)]
    ips_externas = [f"172.217.{rng.integers(1, 250)}.{rng.integers(1, 250)}" for _ in range(n_normal)]

    df_normal = pd.DataFrame({
        "ts": pd.date_range("2026-12-11 08:00:00", periods=n_normal, freq="3s").astype(str),
        "id.orig_h": ips_internas,
        "id.resp_h": ips_externas,
        "id.resp_p": puertos_normales,
        "proto": np.where(puertos_normales == 53, "udp", "tcp"),
        "service": np.where(puertos_normales == 443, "ssl", np.where(puertos_normales == 53, "dns", "http")),
        "duration": rng.uniform(0.05, 4.5, size=n_normal).round(3),
        "orig_bytes": rng.integers(120, 3500, size=n_normal),
        "resp_bytes": rng.integers(400, 45000, size=n_normal),
        "orig_pkts": rng.integers(2, 25, size=n_normal),
        "resp_pkts": rng.integers(2, 40, size=n_normal),
        "etiqueta_real": "Normal",
    })

    # 2. Ataque A: Exfiltración de datos (15 sesiones largas subiendo muchos MB a IP externa)
    n_exfil = 15
    df_exfil = pd.DataFrame({
        "ts": pd.date_range("2026-12-11 02:15:00", periods=n_exfil, freq="45s").astype(str),
        "id.orig_h": ["10.10.20.42"] * n_exfil,
        "id.resp_h": ["185.220.101.34"] * n_exfil,
        "id.resp_p": [8443] * n_exfil,
        "proto": ["tcp"] * n_exfil,
        "service": ["ssl"] * n_exfil,
        "duration": rng.uniform(25.0, 90.0, size=n_exfil).round(3),
        "orig_bytes": rng.integers(1_500_000, 8_500_000, size=n_exfil),
        "resp_bytes": rng.integers(500, 2500, size=n_exfil),
        "orig_pkts": rng.integers(1100, 6000, size=n_exfil),
        "resp_pkts": rng.integers(10, 40, size=n_exfil),
        "etiqueta_real": "Ataque: Exfiltracion",
    })

    # 3. Ataque B: C2 Beaconing (20 pulsos periódicos breves y tamaño fijo hacia servidor C2)
    n_c2 = 20
    df_c2 = pd.DataFrame({
        "ts": pd.date_range("2026-12-11 03:00:00", periods=n_c2, freq="60s").astype(str),
        "id.orig_h": ["10.10.20.19"] * n_c2,
        "id.resp_h": ["45.33.32.156"] * n_c2,
        "id.resp_p": [4444] * n_c2,
        "proto": ["tcp"] * n_c2,
        "service": ["unknown"] * n_c2,
        "duration": rng.uniform(0.01, 0.04, size=n_c2).round(4),
        "orig_bytes": rng.integers(64, 72, size=n_c2),
        "resp_bytes": rng.integers(64, 72, size=n_c2),
        "orig_pkts": [2] * n_c2,
        "resp_pkts": [2] * n_c2,
        "etiqueta_real": "Ataque: C2 Beaconing",
    })

    # 4. Ataque C: Escaneo Horizontal / Movimiento Lateral SMB y RDP (15 conexiones rápidas)
    n_scan = 15
    df_scan = pd.DataFrame({
        "ts": pd.date_range("2026-12-11 04:10:00", periods=n_scan, freq="1s").astype(str),
        "id.orig_h": ["10.10.20.77"] * n_scan,
        "id.resp_h": [f"10.10.20.{100 + i}" for i in range(n_scan)],
        "id.resp_p": rng.choice([445, 3389, 135], size=n_scan),
        "proto": ["tcp"] * n_scan,
        "service": ["smb"] * n_scan,
        "duration": rng.uniform(0.001, 0.008, size=n_scan).round(4),
        "orig_bytes": [48] * n_scan,
        "resp_bytes": [0] * n_scan,
        "orig_pkts": [1] * n_scan,
        "resp_pkts": [0] * n_scan,
        "etiqueta_real": "Ataque: Escaneo Lateral",
    })

    df_completo = pd.concat([df_normal, df_exfil, df_c2, df_scan], ignore_index=True)
    df_completo = df_completo.sample(frac=1.0, random_state=semilla).reset_index(drop=True)
    df_completo.to_csv(ruta_salida, index=False)
    return extraer_caracteristicas_red(df_completo)

if __name__ == "__main__":
    df = generar_dataset_zeek_demo()
    print(f"[+] Dataset Zeek generado con {len(df)} conexiones.")
    print(df["etiqueta_real"].value_counts())
