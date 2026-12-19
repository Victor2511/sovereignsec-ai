# Fase 22 · Dataset documental v3

Base `b610536`. El [constructor](../scripts/build_document_v3.py) usa los archivos verificados en [fase 21](fase-21-fuentes-documentales.md). Los resultados locales quedan en `data/datasets/documental_v3/`, excluido de Git. El [manifiesto versionado](../data/manifests/documental_v3.json) conserva cantidades y huellas SHA-256. La preparación no modifica los índices de ChromaDB, los modelos ni la configuración del MVP.

## Clasificador

Se conservaron los ejemplos previos en sus funciones originales. Las pruebas de v1 y v2 pasaron a regresión. Los 512 documentos de Gretel seleccionados y diez procedimientos nuevos se suman a los 1.776 ejemplos anteriores. Todo el material de clasificación es sintético.

| Archivo JSONL | Política | Contrato | Procedimiento | Informe | Total |
|---|---:|---:|---:|---:|---:|
| train | 412 | 570 | 353 | 446 | 1.781 |
| validation | 55 | 77 | 44 | 50 | 226 |
| calibration | 17 | 41 | 19 | 23 | 100 |
| test | 4 | 33 | 10 | 16 | 63 |
| regression | 32 | 32 | 32 | 32 | 128 |
| Total | 520 | 753 | 458 | 567 | 2.298 |

Cada registro conserva identificador, grupo, etiqueta, texto y fuente. El identificador de Gretel indica partición original e índice de fila desde cero. El tipo documental queda como metadato. El codificador utiliza solo el texto.

### Selección y aislamiento

1. Al decodificar `pii_spans` se identificaron 501 listas vacías que el verificador anterior contaba como cadenas presentes. Se corrigieron la verificación y la documentación previa. Se excluyeron esas filas y otras 3.501 sin correspondencia seleccionada.
2. La correspondencia se basa en tipos explícitos de contratos, informes y políticas. Se excluyen pólizas de seguro. Entre las guías de cumplimiento solo se aceptaron cuatro registros de entrenamiento con pasos identificables. Los [diez procedimientos adicionales](../data/datasets/procedimientos_v3.json) son ejemplos propios exclusivos de prueba. Las etiquetas inferidas del tipo documental requieren revisión humana antes de usos de alto impacto.
3. Se sustituyeron intervalos anotados por `[DATO]` y se aplicó AegisDoc. Esto reduce exposición sin garantizar anonimización completa. Se conservaron los derivados únicamente en local.
4. Se reservaron primero los 53 ejemplos elegibles del test original de Gretel. Se excluyeron 95 filas de entrenamiento cuyo tipo y subtipo expandidos coincidían con esos grupos. Un hash del grupo distribuye el resto con proporción objetivo 80/10/10. Se asignaron 373 a entrenamiento, 50 a validación y 36 a calibración.
5. En los candidatos de Gretel se compararon trigramas de palabras mediante Jaccard con umbral 0,70, normalizando números. No hubo descartes adicionales por este criterio. No detecta todas las paráfrasis. En el conjunto completo se verificaron textos normalizados e identificadores únicos, grupos separados y 2.298 vectores distintos y no vacíos de 1.024 dimensiones.

### Límites para la fase 23

El test contiene 53 documentos financieros sintéticos y diez procedimientos propios. La clase política tiene cuatro casos y una sola equivocación cambia su sensibilidad en 25 puntos porcentuales. El estilo y la longitud pueden correlacionarse con la fuente. Conviene informar resultados por clase y origen, usar regresión aparte y reservar documentos reales independientes antes de decidir una activación. No ajustar pesos o umbrales con la prueba final.

## Corpus normativo independiente

`rag_boe.jsonl` contiene 618 extractos por artículo, con título, párrafos seleccionados, fuente, fecha, identificador y aviso histórico. Se extrajeron 133 artículos de procedimiento administrativo, 347 de contratación pública, 97 de protección de datos y 41 del Esquema Nacional de Seguridad. Se seleccionaron encabezados numerados y párrafos de cuerpo y sangrado. Se excluyen anexos, tablas y otras estructuras. Los extractos no sustituyen el texto oficial ni acreditan vigencia. Quedan fuera del clasificador y del índice activo.

Basado en datos de la [Agencia Estatal Boletín Oficial del Estado](https://www.boe.es/). Se adaptaron la segmentación y los espacios. Conservar las atribuciones y condiciones de la [fase 21](fase-21-fuentes-documentales.md). Los textos de Gretel AI proceden de Watson y colaboradores, bajo Apache 2.0, con selección, redacción, agrupación y etiquetado propios. Conservar ficha, licencia y avisos aplicables si se distribuyen derivados.

## Reproducción

Desde el entorno de desarrollo con NumPy y PyArrow disponibles, ejecutar en la raíz del proyecto. La primera orden solo necesita red cuando faltan originales.

```powershell
python -m scripts.verify_sources --download
python -m scripts.build_document_v3
python -m pytest -q tests/deep_learning/test_document_v3.py
python -m pytest -q -ra --tb=short
```

El constructor sobrescribe los derivados locales de v3. Para comprobar la reproducción, comparar las huellas del manifiesto generado con las de `data/manifests/documental_v3.json`. Dos ejecuciones locales produjeron manifiestos idénticos. El cargador `load_v3(folder)` acepta la carpeta generada y entrega objetos `Example` compatibles con `encode`. Los cargadores v1 y v2 conservan sus rutas. Las pruebas de integración continua usan datos de prueba locales y no requieren los originales.

La suite completa terminó con 468 pruebas aprobadas, 0 fallos y 3 omitidas en 67,41 s. Se añadieron 11 pruebas. Las omisiones requieren los recursos externos DFIR_TEST_LINUX_ELF, DFIR_TEST_ENDPOINT_AD1 y DFIR_TEST_VMEM. Ruff, pip check y git diff --check pasaron. La fase 23 queda pendiente.
