# Fase 25 · Corpus real y comparación multilingüe

**Mantener el MVP sin cambios.** E5 es el mejor de los métodos probados en ambos conjuntos. En español solo reconoce tres de ocho procedimientos, y el F1 macro de 0,7388 queda por debajo del objetivo de 0,85. El buen resultado en inglés no sustituye la validación en español.

## Qué se evaluó

Partimos de los 36 documentos de [fase 24](fase-24-documentos-reales.md) y añadimos 164. Hay 200 publicaciones y un extracto por publicación. Las cuatro clases tienen 50 documentos cada una. Se etiquetaron según su finalidad. Contrato incluye acuerdos modelo y condiciones de uso, procedimiento incluye guías y trámites, política incluye avisos de privacidad e informe incluye boletines estadísticos.

| Partición | Idioma | Por clase | Total | Uso |
|---|---|---:|---:|---|
| train | Español | 28 | 112 | Construir cuatro centroides. Incluye los 36 casos ya consultados en fase 24 |
| spanish | Español | 8 | 32 | Documentos nuevos de editores conocidos |
| external | Inglés | 14 | 56 | Prueba independiente con tres editores inéditos |

Las particiones se fijaron antes de obtener predicciones. Los 88 casos reservados quedan fuera de los centroides. Ninguno se empleó para ajustar hiperparámetros, calibrar o entrenar redes. El conjunto externo mide conjuntamente cambios de idioma, procedencia y temática. No permite aislar el efecto del idioma. La independencia se refiere al entrenamiento local. No se conoce la cobertura de los textos en el preentrenamiento de los modelos públicos.

## Procedencia y atribución

El [manifiesto de las 200 publicaciones](../data/manifests/phase25.json) incluye títulos, editores, URL, fecha UTC de recuperación, condiciones, idioma, clase, partición y huellas SHA-256 de original y extracto previo al saneamiento. Los materiales corresponden a las ediciones recuperadas y pueden haber cambiado desde entonces.

| Fuente y condiciones | Políticas | Contratos | Procedimientos | Informes |
|---|---:|---:|---:|---:|
| [GitHub y colaboradores](https://github.com/github/docs#license) | 28 | 17 | 21 | 0 |
| [Argentina.gob.ar](https://www.argentina.gob.ar/terminos-y-condiciones) | 8 | 19 | 15 | 3 |
| [Instituto Nacional de Estadística, España](https://www.ine.es/aviso_legal/) | 0 | 0 | 0 | 33 |
| [GOV.UK, Crown copyright](https://www.gov.uk/help/terms-conditions) | 14 | 10 | 14 | 0 |
| [Office for National Statistics, Crown copyright](https://www.ons.gov.uk/help/terms-conditions) | 0 | 0 | 0 | 14 |
| [Common Paper, acuerdos estándar](https://commonpaper.com/standards/) | 0 | 4 | 0 | 0 |

Elaboración propia basada en textos de GitHub Docs, Argentina.gob.ar, el [sitio web del INE](https://www.ine.es/) y los acuerdos estándar de Common Paper bajo [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/). Se aplicaron permisos generales de reutilización y adaptación de textos propios de los editores. Se descartaron páginas con restricciones específicas detectadas, como las condiciones del buscador de medicamentos. No se atribuye patrocinio a las fuentes. Conservar manifiesto, atribución y cambios al compartir. Las licencias no extienden derechos sobre logotipos, datos personales ni obras externas.

Se extrajeron hasta 160 palabras de cuerpo, sin concatenar etiquetas, títulos ni URL. Se normalizaron espacios, se seleccionaron listas de cláusulas cuando correspondía y se aplicó AegisDoc antes de vectorizar. No se procesaron historiales ni evidencias de usuarios. El [cargador](../scripts/corpus_phase25.py) rechaza duplicados exactos y pares entre particiones que superan 0,25 de similitud de Jaccard sobre trigramas de palabras. Quedan ediciones de series y textos emparentados dentro de una misma partición. El filtro no detecta todas las paráfrasis.

## Experimento

El [evaluador](../scripts/evaluate_phase25.py) compara vectores normalizados y asigna la clase de mayor similitud coseno con el centroide normalizado de entrenamiento. Se mantiene esta regla para las tres representaciones. Los dos modelos semánticos se ejecutan en CPU con ONNX cuantizado int8, sin ajuste de pesos. Se promedian los estados de los tokens sin relleno y las ventanas de hasta 64 palabras, subdivididas si superan 128 tokens. Se normaliza el vector final.

- [Multilingual E5 small](https://huggingface.co/intfloat/multilingual-e5-small), MIT, usa el prefijo `query: ` en ambos lados de la clasificación.
- [Paraphrase multilingual MiniLM L12 v2](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2), Apache 2.0, se usa sin prefijo.
- El control adicional es el MLP mixto de fase 24, con SHA-256 verificado. Su entrenamiento y arquitectura difieren de los centroides. La comparación que aísla el cambio de representación es entre las otras tres filas.

| Método | Español, aciertos | F1 macro | Inglés, aciertos | F1 macro |
|---|---:|---:|---:|---:|
| MLP mixto de fase 24 | 18/32 | 0,4836 | 26/56 | 0,4645 |
| Léxico del MVP | 18/32 | 0,5058 | 18/56 | 0,2772 |
| MiniLM multilingüe | 18/32 | 0,5411 | 38/56 | 0,6580 |
| **E5 multilingüe** | **24/32** | **0,7388** | **51/56** | **0,9117** |

| Clase | E5 español | E5 inglés |
|---|---:|---:|
| Política | 5/8 | 13/14 |
| Contrato | 8/8 | 12/14 |
| Procedimiento | 3/8 | 12/14 |
| Informe | 8/8 | 14/14 |

E5 confundió cuatro trámites españoles con contratos y otro con una política. Los otros tres errores fueron políticas clasificadas como contratos. La sensibilidad mínima en español fue 0,375 frente al mínimo de 0,75. En inglés todos los informes provienen de ONS y todas las políticas son avisos de privacidad de GOV.UK. La concentración por clase puede favorecer las señales de estilo editorial. No se ha demostrado que este rendimiento se traslade a expedientes privados ni a documentos completos.

### Coste de vectorización

[Medición local de una ejecución](evaluaciones/tiempos-fase25.json) sobre 200 extractos, un documento por llamada, dos hilos intraoperador en ONNX. Se excluyen descarga, carga de modelos, saneamiento y decisión final. Los tiempos dependen del equipo.

| Representación | Dimensiones | Mediana | p95 |
|---|---:|---:|---:|
| Léxica | 1.024 | 0,30 ms | 0,49 ms |
| MiniLM | 384 | 28,32 ms | 32,72 ms |
| E5 | 384 | 27,75 ms | 32,33 ms |

Para una fase posterior conviene diversificar procedimientos en español por editor, separar un conjunto de calibración y reservar otra prueba ciega en español. Los resultados actuales son de clasificación. Una migración del índice RAG requeriría evaluar recuperación y construir otro índice compatible con la dimensión y el modelo elegidos.

## Reproducción

Se utilizó Python 3.12, NumPy 2.5.5, ONNX Runtime 1.32.0 y tokenizers 0.23.3. Las versiones, revisiones de modelos, huellas, matrices de confusión y 88 decisiones individuales se encuentran en el [informe](evaluaciones/documental-fase25.json).

```powershell
python -m scripts.evaluate_phase25 --download
python -m scripts.evaluate_phase25
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase25.xml
python -m scripts.verify_delivery outputs/quality/phase25.xml
```

La primera orden solo obtiene archivos ausentes. La segunda funciona sin red. Si cambia una página se exige el mismo extracto, y en PDF se verifica además el original. Una edición distinta exige revisión. El control opcional del MLP aparece cuando se han generado los pesos de fase 24 con `python -m scripts.train_document_mixed`. La prueba de los tres centroides es independiente de esos pesos.

Los archivos locales quedan en `outputs/phase25/`. La carpeta `corpus/` contiene el manifiesto y las particiones saneadas en JSONL, enlazadas por identificador. Las huellas del manifiesto corresponden al material previo al saneamiento. Los modelos y los originales no se versionan. Se conservan el índice activo, las dependencias del MVP, los pesos previos y la configuración de la CLI y Streamlit.

## Verificación sobre la base 24768f2

Se aprobaron 498 pruebas, con 0 fallos y 3 omisiones por falta de las muestras opcionales ELF, AD1 y VMEM. Se añadieron 14 casos. Pasaron Ruff, pip check, la validación JUnit y las comprobaciones de CLI y Streamlit. La verificación de entrega simula un proveedor LLM sin configurar y confirma que el clasificador sigue en `profile_disabled` para lite y `disabled` para full. Varias ejecuciones locales dieron las mismas decisiones y métricas. No se validó la calidad de respuestas de un LLM externo.
