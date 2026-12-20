# Fase 21 · Adquisición de fuentes para RAG y aprendizaje documental

Base `e7eacb7`. El material permanece en `data/raw/phase21/`, excluido de Git. Se versionan el [manifiesto](../data/manifests/phase21.json) y el [verificador](../scripts/verify_sources.py). El manifiesto identifica las URL, las fechas de descarga UTC, los tamaños, las huellas SHA-256 y las condiciones aplicables.

## Normativa española para recuperación documental

Fuente de los datos: [Agencia Estatal Boletín Oficial del Estado](https://www.boe.es/). Se descargaron cuatro publicaciones originales en XML. Las fechas de actualización corresponden al metadato del archivo. Estos documentos son referencias históricas y no acreditan la vigencia actual de sus disposiciones.

| Documento | Publicación | Actualización del XML | Elementos de párrafo |
|---|---|---|---:|
| [Procedimiento administrativo](https://www.boe.es/diario_boe/xml.php?id=BOE-A-2015-10565) | 02/10/2015 | 19/11/2026 | 1.089 |
| [Contratos del sector público](https://www.boe.es/diario_boe/xml.php?id=BOE-A-2017-12902) | 09/11/2017 | 04/12/2026 | 4.441 |
| [Protección de datos](https://www.boe.es/diario_boe/xml.php?id=BOE-A-2018-16673) | 06/12/2018 | 08/10/2026 | 1.143 |
| [Esquema Nacional de Seguridad](https://www.boe.es/diario_boe/xml.php?id=BOE-A-2022-7191) | 04/05/2022 | 30/10/2026 | 1.680 |

El [aviso legal del BOE](https://www.boe.es/informacion/aviso_legal/index.php) permite copia, extracción, adaptación y combinación bajo condiciones. Conservar fuente, enlace, fecha, metadatos y sentido. Identificar cambios y excluir derechos de terceros, marcas y datos personales ajenos a la finalidad. Evitar atribuir carácter oficial, apoyo o patrocinio al producto. Para fragmentos transformados emplear «Basado en datos de la [Agencia Estatal Boletín Oficial del Estado](https://www.boe.es/)». La licencia es general de reutilización. Se reserva este lote para recuperación con citas y fechas, sin inferir un permiso específico para entrenar modelos con todo su contenido.

Los 8.353 elementos de párrafo incluyen encabezados y material auxiliar. En la fase 22 conviene segmentar por artículo y anexo, conservar el identificador de origen y evaluar en un índice separado. Una ley sobre contratación no equivale a un contrato firmado.

## Corpus sintético español para clasificación y privacidad

Se descargaron las particiones españolas de [Gretel AI, Synthetic PII Finance Multilingual](https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual/tree/7b844d16738527a04264f50214cb426a4cea0897/data). La [ficha de los autores](https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual/blob/7b844d16738527a04264f50214cb426a4cea0897/README.md) declara [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) y especifica usos no dañinos. Aplicación prevista de clasificación documental y detección protectora de datos personales. Mantener la licencia, los avisos aplicables y la atribución al redistribuir, e identificar los archivos modificados. Conservar la cita de Watson y colaboradores incluida en la ficha.

Se verificaron ambas huellas contra los identificadores LFS publicados. Hay 4.148 registros de entrenamiento y 461 de prueba reservados. Los 4.609 tienen idioma declarado Spanish y texto. La fase 22 corrigió la comprobación de anotaciones. Al decodificar el campo JSON se encontraron 4.108 listas no vacías y 501 vacías. No se detectaron duplicados exactos tras normalizar espacios y mayúsculas. Esta comprobación no descarta plantillas similares, errores de anotación o coincidencias con datos reales. No registrar los textos ni importarlos a los historiales.

El entrenamiento contiene 60 tipos. Candidatos para revisar manualmente incluyen 57 contratos laborales, 46 políticas de privacidad, 43 informes de cumplimiento financiero y 29 informes de auditoría. Las 51 guías de cumplimiento requieren revisión antes de considerar la clase procedimiento. Una póliza de seguro tampoco equivale a una política interna. Separar por plantilla y procedencia antes de entrenar. Se necesitan ejemplos reales autorizados de las cuatro clases para medir generalización.

Se descartó por ahora [ALIA legal-administrative](https://huggingface.co/datasets/SINAI/ALIA-es-legal-administrative) por su tamaño, mezcla de fuentes y necesidad de estudiar las condiciones de compartir igual. No se descargaron normas ISO, sesiones ni evidencias personales.

## Verificación y recuperación

Desde el entorno del proyecto con PyArrow disponible, ejecutar:

```powershell
python -m scripts.verify_sources
python -m scripts.verify_sources --download
```

El primer comando verifica sin red. El segundo recupera solo archivos ausentes. Rechaza bytes que difieran del manifiesto sin reemplazar los originales. Las URL del BOE y los avisos pueden cambiar. Si cambian, revisar el contenido y las condiciones antes de registrar otra versión. La primera descarga depende de la disponibilidad de los proveedores.

La adquisición incluye seis archivos de datos y tres comprobantes de licencia. No se modificaron ChromaDB, los pesos, los perfiles ni los datasets anteriores. No se entrenó ni se inició la fase 22.

La suite completa de pytest terminó con 457 aprobadas, cero fallos y tres omisiones en 66,54 s. Las omisiones corresponden a los recursos opcionales DFIR_TEST_LINUX_ELF, DFIR_TEST_ENDPOINT_AD1 y DFIR_TEST_VMEM. Ruff pasó sin incidencias.
