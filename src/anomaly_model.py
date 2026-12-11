from typing import Dict, Any, Tuple
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from sklearn.preprocessing import StandardScaler
from src.zeek_processor import FEATURE_COLUMNS, generar_dataset_zeek_demo

def entrenar_y_detectar(
    df: pd.DataFrame,
    contaminacion: float = 0.05,
    semilla: int = 42
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Entrena Isolation Forest sobre los flujos de red y detecta valores atípicos."""
    resultado = df.copy()
    X = resultado[FEATURE_COLUMNS].fillna(0.0)

    # Estandarizar variables para equilibrar escalas (bytes vs segundos)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    modelo = IsolationForest(
        n_estimators=200,
        contamination=contaminacion,
        random_state=semilla,
        n_jobs=-1
    )
    predicciones = modelo.fit_predict(X_scaled)
    # decision_function: valores más negativos = mayor grado de anomalía
    scores_crudos = modelo.decision_function(X_scaled)

    resultado["prediccion_ml"] = ["Anomalia" if p == -1 else "Normal" for p in predicciones]
    # Invertimos el signo para que un puntaje más alto indique mayor anomalía
    resultado["anomaly_score"] = (-scores_crudos).round(4)

    metricas: Dict[str, Any] = {
        "total_conexiones": len(resultado),
        "anomalias_detectadas": int((resultado["prediccion_ml"] == "Anomalia").sum()),
        "normales_detectadas": int((resultado["prediccion_ml"] == "Normal").sum()),
        "evaluacion_disponible": False,
    }

    # Si el dataset incluye etiquetas reales (modo simulación/validación), calcular métricas
    if "etiqueta_real" in resultado.columns:
        y_true = (resultado["etiqueta_real"] != "Normal").astype(int)
        y_pred = (resultado["prediccion_ml"] == "Anomalia").astype(int)

        cm = confusion_matrix(y_true, y_pred)
        metricas.update({
            "evaluacion_disponible": True,
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "matriz_confusion": cm.tolist(),
        })

    return resultado, metricas

if __name__ == "__main__":
    df_demo = generar_dataset_zeek_demo()
    df_res, met = entrenar_y_detectar(df_demo, contaminacion=0.05)
    print("\n=== MÉTRICAS DEL MODELO ISOLATION FOREST ===")
    for k, v in met.items():
        print(f"  {k}: {v}")
    print("\nTop 5 conexiones más anómalas:")
    top5 = df_res.sort_values(by="anomaly_score", ascending=False).head(5)
    print(top5[["ts", "id.orig_h", "id.resp_h", "id.resp_p", "anomaly_score", "prediccion_ml", "etiqueta_real"]])
