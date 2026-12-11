import os
from datetime import datetime
import plotly.express as px
import streamlit as st
from src.anomaly_model import entrenar_y_detectar
from src.soc_interpreter import interpretar_anomalias_red
from src.zeek_processor import cargar_zeek_log, generar_dataset_zeek_demo

st.set_page_config(
    page_title="AI Network Anomaly Detector",
    page_icon="📡",
    layout="wide"
)

st.title("📡 Detector de Anomalías de Red (Zeek + Isolation Forest + Gemini)")
st.markdown("Detección de amenazas sin reglas estáticas mediante **Machine Learning no supervisado** e interpretación **SOC/MITRE ATT&CK**.")

with st.sidebar:
    st.header("⚙️ Configuración del Modelo")
    origen = st.radio(
        "Fuente de telemetría Zeek:",
        [
            "Dataset Simulado (Tráfico Base + 3 Ataques)",
            "Subir log real de Zeek (conn.log / .csv)"
        ]
    )

    contaminacion = st.slider(
        "Sensibilidad del modelo (Contamination):",
        min_value=0.01,
        max_value=0.15,
        value=0.05,
        step=0.01,
        help="Proporción estimada de tráfico anómalo en la red (ej. 0.05 = 5%)"
    )

    df_entrada = None
    if origen == "Dataset Simulado (Tráfico Base + 3 Ataques)":
        df_entrada = generar_dataset_zeek_demo()
    else:
        archivo = st.file_uploader("Sube archivo conn.log (JSON/NDJSON) o .csv", type=["log", "json", "csv"])
        if archivo is not None:
            ruta_tmp = f"data/uploaded_{archivo.name}"
            with open(ruta_tmp, "wb") as f:
                f.write(archivo.getbuffer())
            df_entrada = cargar_zeek_log(ruta_tmp)

    ejecutar = st.button("🚀 Entrenar Modelo y Detectar", type="primary", use_container_width=True)

if ejecutar:
    if df_entrada is None or df_entrada.empty:
        st.warning("Carga un archivo de logs Zeek válido antes de iniciar.")
    else:
        with st.spinner("Entrenando Isolation Forest, perfilando tráfico y analizando anomalías con Gemini..."):
            try:
                df_res, metricas = entrenar_y_detectar(df_entrada, contaminacion=contaminacion)
                reporte_ia = interpretar_anomalias_red(df_res)
                st.session_state["ndr_df"] = df_res
                st.session_state["ndr_metricas"] = metricas
                st.session_state["ndr_ia"] = reporte_ia
            except Exception as e:
                st.error(f"Error durante el análisis: {e}")

if "ndr_df" in st.session_state:
    df_res = st.session_state["ndr_df"]
    met = st.session_state["ndr_metricas"]
    rep = st.session_state["ndr_ia"]

    # Métricas principales
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("🌐 Flujos Analizados", met["total_conexiones"])
    c2.metric("🚨 Anomalías Aisladas", met["anomalias_detectadas"])
    c3.metric("🛡️ Riesgo Global Red", rep.nivel_riesgo_red)
    if met.get("evaluacion_disponible"):
        c4.metric("🎯 F1-Score del Modelo", f"{met['f1_score'] * 100:.1f}%")
    else:
        total_mb = (df_res["orig_bytes"].sum() + df_res["resp_bytes"].sum()) / (1024 * 1024)
        c4.metric("📦 Volumen Total", f"{total_mb:.2f} MB")

    st.divider()

    # Bloque nuevo: Resumen del tráfico y veredicto de anomalías
    col_res1, col_res2 = st.columns(2)
    with col_res1:
        st.subheader("🌐 Resumen General del Tráfico Analizado")
        st.info(rep.resumen_trafico_general)
    with col_res2:
        st.subheader("🔎 Diagnóstico de Anomalías")
        if rep.nivel_riesgo_red in ["Crítico", "Alto"]:
            st.error(rep.veredicto_anomalia)
        elif rep.nivel_riesgo_red == "Moderado":
            st.warning(rep.veredicto_anomalia)
        else:
            st.success(rep.veredicto_anomalia)

    # Gráfica interactiva de dispersión
    st.subheader("📊 Visualización del Espacio de Características (Isolation Forest)")
    fig = px.scatter(
        df_res,
        x="duration",
        y="orig_bytes",
        color="prediccion_ml",
        size=df_res["anomaly_score"].clip(lower=0.01),
        hover_data=["id.orig_h", "id.resp_h", "id.resp_p", "anomaly_score"],
        color_discrete_map={"Normal": "#2ecc71", "Anomalia": "#e74c3c"},
        log_y=True,
        labels={
            "duration": "Duración de Conexión (seg)",
            "orig_bytes": "Bytes Enviados (escala log)",
            "prediccion_ml": "Clasificación ML"
        },
        title="Aislamiento de Comportamientos Atípicos (Duración vs. Volumen Saliente)"
    )
    st.plotly_chart(fig, use_container_width=True)

    # Hallazgos interpretados por IA con explicación de por qué es anómalo
    st.subheader("🧠 Detalle Técnico de Anomalías Detectadas")
    if rep.campanas_detectadas:
        for camp in rep.campanas_detectadas:
            with st.expander(f"[{camp.severidad.upper()}] {camp.titulo_hallazgo} — Origen: {camp.ip_origen}", expanded=True):
                col1, col2 = st.columns(2)
                col1.markdown(f"**IP Origen:** `{camp.ip_origen}`")
                col1.markdown(f"**Destino / Puerto:** `{camp.ip_destino_y_puerto}`")
                col2.markdown(f"**MITRE ATT&CK:** `{camp.mitre_attack}`")
                st.markdown(f"**¿Por qué se considera tráfico anómalo?**\n\n{camp.por_que_es_anomalo}")
                st.success(f"**Contención Recomendada:** {camp.accion_contencion}")
    else:
        st.success("No se detectaron campañas maliciosas ni comportamientos fuera de la línea base.")

    # Tabla de top conexiones anómalas
    with st.expander("📋 Ver Top 25 Conexiones Más Anómalas (Datos Crudos Zeek)"):
        top_anomalias = df_res[df_res["prediccion_ml"] == "Anomalia"].sort_values(by="anomaly_score", ascending=False).head(25)
        st.dataframe(top_anomalias, use_container_width=True)

    if st.button("💾 Exportar Reporte NDR (.md)"):
        os.makedirs("reports", exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        ruta_rep = f"reports/NDR_REPORT_{ts}.md"
        with open(ruta_rep, "w", encoding="utf-8") as f:
            f.write("# Reporte de Detección de Anomalías de Red (NDR)\n\n")
            f.write(f"- **Fecha:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"- **Flujos Analizados:** {met['total_conexiones']} | **Anomalías:** {met['anomalias_detectadas']}\n")
            f.write(f"- **Riesgo Global:** {rep.nivel_riesgo_red}\n\n")
            f.write(f"## Resumen del Tráfico Analizado\n{rep.resumen_trafico_general}\n\n")
            f.write(f"## Diagnóstico General\n{rep.veredicto_anomalia}\n\n")
            f.write("## Detalle de Anomalías Detectadas\n")
            for c in rep.campanas_detectadas:
                f.write(f"### [{c.severidad}] {c.titulo_hallazgo}\n")
                f.write(f"- **Origen:** `{c.ip_origen}` -> **Destino:** `{c.ip_destino_y_puerto}`\n")
                f.write(f"- **MITRE ATT&CK:** {c.mitre_attack}\n")
                f.write(f"- **Por qué es anómalo:** {c.por_que_es_anomalo}\n")
                f.write(f"- **Contención:** {c.accion_contencion}\n\n")
        st.success(f"Reporte guardado exitosamente en `{ruta_rep}`")
else:
    st.markdown("👈 Selecciona la fuente de telemetría en el panel izquierdo y haz clic en **Entrenar Modelo y Detectar**.")
