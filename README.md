AI Network Anomaly Detector (Zeek + Isolation Forest + Gemini)

Sistema de Detección y Respuesta de Red (NDR / UEBA) basado en comportamiento que combina telemetría de red (Zeek / PCAP), Machine Learning no supervisado (Isolation Forest) e interpretación automatizada de amenazas mediante Google Gemini (Structured Outputs / Pydantic).

A diferencia de los sistemas IDS tradicionales basados únicamente en firmas estáticas, este motor aprende la línea base de comunicación de la red y aísla desviaciones estadísticas (como Exfiltración de Datos, C2 Beaconing o Movimiento Lateral / Escaneos) sin requerir reglas escritas a mano ni etiquetas previas.

Arquitectura del Sistema

[Tráfico de Red (.pcap / Zeek conn.log / Simulación)]
                         │
                         ▼
   [1. src/pcap_to_zeek.py]      ──► (Opcional) Convierte capturas .pcap reales
                         │           a flujos bidireccionales estilo Zeek CSV
                         ▼
   [2. src/zeek_processor.py]    ──► Ingeniería de Características (Feature Engineering):
                         │           ratios de bytes, tasa de transferencia y paquetes
                         ▼
   [3. src/anomaly_model.py]     ──► Entrenamiento Isolation Forest (scikit-learn)
                         │           + StandardScaler y cálculo de Anomaly Score
                         ▼
   [4. src/soc_interpreter.py]   ──► Resumen de línea base + Diagnóstico SOC/MITRE ATT&CK
                         │           con reintentos automáticos ante saturación de API
                         ▼
            [5. app.py]          ──► Dashboard Streamlit + Gráficas Plotly + Reporte .md


Capacidades Principales

Detección Sin Reglas Estáticas (Unsupervised ML): Entrena un modelo IsolationForest (scikit-learn) estandarizando variables de red (StandardScaler) para detectar flujos atípicos incluso en tráfico cifrado.

Ingeniería de Características de Red: Calcula automáticamente métricas conductuales clave (bytes_ratio, orig_bytes_per_pkt, resp_bytes_per_pkt, bytes_per_sec) a partir de registros conn.log de Zeek.

Soporte Nativo para Capturas .pcap: Incluye un conversor integrado con Scapy (src/pcap_to_zeek.py) para procesar capturas de Wireshark o tcpdump sin requerir un sensor Zeek instalado localmente.

Intérprete SOC & MITRE ATT&CK: Utiliza Google Gemini (Pydantic) para perfilar la línea base del tráfico, explicar técnicamente por qué cada clúster anómalo se desvía de la normalidad, mapearlo a MITRE ATT&CK y sugerir medidas de contención.

Visualización Interactiva y Evaluación: Dashboard web en Streamlit y Plotly con ajuste dinámico de sensibilidad (contamination), gráficas de dispersión logarítmicas, métricas de precisión (Precision, Recall, F1-Score) y exportación de reportes NDR en Markdown.

Guía de Despliegue Local

Requisitos Previos

Python 3.10 o superior.

Git para clonar el repositorio.

Una clave de API gratuita de Google AI Studio .

1. Instalación y Despliegue en Linux (Arch / Ubuntu / Debian / Kali)

Abre una terminal y ejecuta los siguientes pasos:

# 1. Clonar el repositorio y entrar al directorio
git clone https://github.com/keeviin-Sec/ai-network-anomaly-detector.git
cd ai-network-anomaly-detector

# 2. Crear y activar el entorno virtual de Python
python3 -m venv venv
source venv/bin/activate

# 3. Instalar todas las dependencias
pip install -r requirements.txt

# 4. Configurar la clave de API de Gemini
cp .env.example .env
nano .env   # Reemplaza 'your_gemini_api_key_here' por tu clave real y guarda (Ctrl+O, Enter, Ctrl+X)

# 5. Iniciar la aplicación web
streamlit run app.py


2. Instalación y Despliegue en Windows (10 / 11 - PowerShell)

Instalar prerrequisitos (si aún no tienes Python ni Git):
Abre PowerShell y ejecuta:

winget install -e --id Python.Python.3.12
winget install -e --id Git.Git
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser


(Cierra y vuelve a abrir PowerShell tras la instalación para actualizar las variables de entorno).

Clonar, configurar e iniciar el proyecto:

# 1. Clonar el repositorio
git clone https://github.com/keeviin-Sec/ai-network-anomaly-detector.git
cd ai-network-anomaly-detector

# 2. Crear y activar el entorno virtual
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Configurar la clave de API
copy .env.example .env
notepad .env   # Pega tu GEMINI_API_KEY real, guarda (Ctrl+S) y cierra

# 5. Levantar el dashboard web
streamlit run app.py


Guía de Uso Paso a Paso

Modo A: Evaluación Rápida con Tráfico Simulado (Línea Base + 3 Ataques)

Al abrir http://localhost:8501 en tu navegador, selecciona en el panel izquierdo "Dataset Simulado (Tráfico Base + 3 Ataques)".

Ajusta el deslizador de sensibilidad (contamination, recomendado 0.05 = 5%).

Haz clic en  Entrenar Modelo y Detectar.

Revisa el Resumen General del Tráfico, la gráfica de dispersión (Duración vs. Bytes Enviados) y el desglose técnico de las 3 campañas ocultas (Exfiltración HTTPS, C2 Beaconing y Escaneo Lateral SMB/RDP).

Modo B: Análisis de Tráfico Real (.pcap de Wireshark/tcpdump o Zeek conn.log)

Capturar tráfico real:

En Linux: sudo tcpdump -i eth0 -c 500 -w data/captura_real.pcap (sustituye eth0 por tu interfaz, ej. wlo1).

En Windows: Captura paquetes con Wireshark y guárdalos en formato .pcap dentro de la carpeta data/.

Convertir la captura .pcap a flujos tabulares:

Linux: python -m src.pcap_to_zeek data/captura_real.pcap data/conn_real.csv

Windows: python -m src.pcap_to_zeek data\captura_real.pcap data\conn_real.csv

Analizar en la interfaz web:

Selecciona "Subir log real de Zeek (conn.log / .csv)" en la barra lateral, carga data/conn_real.csv (o un archivo conn.log nativo de Zeek en JSON) y presiona 🚀 Entrenar Modelo y Detectar.

Exportar Reporte: Haz clic en  Exportar Reporte NDR (.md) al final de la página para guardar el informe ejecutivo y técnico en la carpeta reports/.

 Estructura del Proyecto

ai-network-anomaly-detector/
├── app.py                      # Dashboard interactivo Streamlit + Plotly
├── config/
│   └── prompts.py              # System Prompt especializado en NDR y Threat Hunting
├── src/
│   ├── zeek_processor.py       # Feature Engineering y generador de tráfico base + ataques
│   ├── anomaly_model.py        # Entrenamiento Isolation Forest y cálculo de métricas ML
│   ├── soc_interpreter.py      # Perfilado de tráfico e interpretación SOC con Gemini
│   └── pcap_to_zeek.py         # Conversor de paquetes .pcap a flujos tabulares tipo Zeek
├── data/                       # Datasets de prueba y capturas convertidas
├── reports/                    # Reportes NDR exportados en formato Markdown
├── .env.example                # Plantilla de configuración de variables de entorno
└── requirements.txt            # Dependencias del proyecto


Aviso Ético

Herramienta desarrollada exclusivamente con fines educativos, defensivos y de investigación en Centros de Operaciones de Seguridad (SOC) y Threat Hunting.
