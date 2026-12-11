import json
import os
import time
from typing import List, Literal, Dict, Any
import pandas as pd
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from config.prompts import NETWORK_ANOMALY_SYSTEM_PROMPT

load_dotenv()

MODELO_GEMINI = "gemini-3.5-flash-lite"

class CampanaAnomala(BaseModel):
    titulo_hallazgo: str = Field(description="Nombre técnico del comportamiento detectado")
    severidad: Literal["Crítica", "Alta", "Media", "Baja"] = Field(description="Nivel de criticidad")
    ip_origen: str = Field(description="IP interna que origina el tráfico anómalo")
    ip_destino_y_puerto: str = Field(description="IP(s) destino y puerto(s) involucrados")
    por_que_es_anomalo: str = Field(description="Explicación concreta comparando sus métricas (bytes, duración, frecuencia, puerto) contra el tráfico normal")
    mitre_attack: str = Field(description="Táctica y Técnica MITRE ATT&CK (ej. TA0010 - T1041)")
    accion_contencion: str = Field(description="Medida inmediata recomendada para Firewall/EDR/SOC")

class ReporteNDR(BaseModel):
    resumen_trafico_general: str = Field(description="Breve resumen descriptivo del tráfico analizado: volumen, protocolos, puertos dominantes y comportamiento general")
    veredicto_anomalia: str = Field(description="Conclusión directa indicando si existen anomalías reales o si el tráfico es benigno")
    nivel_riesgo_red: Literal["Crítico", "Alto", "Moderado", "Bajo"] = Field(description="Riesgo global detectado")
    campanas_detectadas: List[CampanaAnomala] = Field(description="Detalle de cada comportamiento anómalo encontrado (vacío si no hay anomalías)")
    recomendaciones_tuning: List[str] = Field(description="Sugerencias para afinar falsos positivos o reglas Zeek/Suricata")

def calcular_estadisticas_trafico(df: pd.DataFrame) -> Dict[str, Any]:
    """Genera métricas descriptivas de todo el tráfico y la línea base normal."""
    normales = df[df["prediccion_ml"] == "Normal"]
    anomalias = df[df["prediccion_ml"] == "Anomalia"]

    top_puertos = df["id.resp_p"].astype(int).value_counts().head(5).to_dict()
    protocolos = df["proto"].value_counts().to_dict() if "proto" in df.columns else {}

    return {
        "total_flujos": int(len(df)),
        "flujos_normales": int(len(normales)),
        "flujos_anomalia": int(len(anomalias)),
        "protocolos": protocolos,
        "top_5_puertos_destino": top_puertos,
        "total_mb_enviados": round(float(df["orig_bytes"].sum()) / (1024 * 1024), 3),
        "total_mb_recibidos": round(float(df["resp_bytes"].sum()) / (1024 * 1024), 3),
        "linea_base_normal": {
            "duracion_promedio_seg": round(float(normales["duration"].mean()), 3) if not normales.empty else 0.0,
            "bytes_enviados_promedio": round(float(normales["orig_bytes"].mean()), 1) if not normales.empty else 0.0,
            "bytes_recibidos_promedio": round(float(normales["resp_bytes"].mean()), 1) if not normales.empty else 0.0,
            "bytes_ratio_promedio": round(float(normales["bytes_ratio"].mean()), 3) if not normales.empty else 0.0,
        },
    }

def interpretar_anomalias_red(df_resultados: pd.DataFrame) -> ReporteNDR:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "TU_GEMINI_API_KEY_AQUI":
        raise ValueError("Falta configurar GEMINI_API_KEY en el archivo .env")

    stats_trafico = calcular_estadisticas_trafico(df_resultados)
    anomalias = df_resultados[df_resultados["prediccion_ml"] == "Anomalia"].copy()

    resumen_flujos = []
    if not anomalias.empty:
        agrupado = (
            anomalias.groupby(["id.orig_h", "id.resp_h", "id.resp_p", "proto"], dropna=False)
            .agg(
                conexiones=("anomaly_score", "count"),
                score_maximo=("anomaly_score", "max"),
                duracion_promedio_seg=("duration", "mean"),
                bytes_enviados_total=("orig_bytes", "sum"),
                bytes_recibidos_total=("resp_bytes", "sum"),
                bytes_ratio_promedio=("bytes_ratio", "mean"),
            )
            .reset_index()
            .sort_values(by="score_maximo", ascending=False)
            .head(15)
        )
        resumen_flujos = agrupado.round(3).to_dict(orient="records")

    contexto_completo = {
        "estadisticas_globales_trafico": stats_trafico,
        "clústeres_anomalos_aislados": resumen_flujos,
    }

    client = genai.Client(api_key=api_key)
    prompt = f"""
    Analiza las estadísticas generales del tráfico de red y los clústeres aislados como anómalos por Isolation Forest.
    Redacta un resumen claro del tráfico y explica detalladamente por qué cada clúster es anómalo respecto a la línea base normal:

    {json.dumps(contexto_completo, indent=2, ensure_ascii=False)}
    """

    esperas = [2, 4, 8]
    ultimo_error = None
    for intento, pausa in enumerate(esperas, 1):
        try:
            response = client.models.generate_content(
                model=MODELO_GEMINI,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=NETWORK_ANOMALY_SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=ReporteNDR,
                    temperature=0.1,
                ),
            )
            return ReporteNDR.model_validate_json(response.text)
        except Exception as e:
            ultimo_error = e
            if ("503" in str(e) or "429" in str(e) or "UNAVAILABLE" in str(e)) and intento < len(esperas):
                time.sleep(pausa)
                continue
            raise e

    raise RuntimeError(f"Error tras {len(esperas)} intentos: {ultimo_error}")
