# Fase 24 · ¿Generaliza v3 a documentos reales?

**Mantener el clasificador desactivado.** El piloto equilibrado acierta 5 de 12 documentos de un editor externo frente a 3 de v3. Pierde seis aciertos históricos y uno en la prueba sintética de fase 23. Aún clasifica como contrato ocho de los doce extractos externos. Los resultados justifican ampliar el corpus antes de considerar un cambio de modelo.

## Procedencia y alcance

El [manifiesto](../data/manifests/phase24.json) identifica 36 documentos en español. Incluye título, URL, atribución, fecha UTC de obtención, partición, etiqueta y SHA-256 del original y del extracto.

| Editor y condiciones consultadas | Uso | Documentos |
|---|---|---|
| [GitHub y colaboradores, documentación](https://github.com/github/docs#license) | Desarrollo | 6 políticas corporativas y de uso, 6 acuerdos y términos de servicio, 6 procedimientos |
| [Instituto Nacional de Estadística de España](https://www.ine.es/aviso_legal/) | Desarrollo | 6 informes estadísticos de empleo, precios, turismo, industria, hipotecas y costes laborales |
| [Argentina.gob.ar](https://www.argentina.gob.ar/terminos-y-condiciones) | Evaluación externa | 3 políticas de privacidad, 3 términos de uso, 3 trámites y 3 resúmenes fiscales |

Elaboración propia basada en textos de GitHub Docs, el [sitio web del INE](https://www.ine.es/) y [Argentina.gob.ar](https://www.argentina.gob.ar/). Se usaron las condiciones generales de [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.es) para reproducir y adaptar contenido propio de estos editores, sin atribuirles aval. Se excluyeron marcas gráficas, material de terceros y documentos con extracción defectuosa. Es una licencia general de reutilización. No se obtuvo autorización individual de cada editor para entrenar modelos. Los originales quedan fuera de Git. Para nuevas incorporaciones hay que comprobar las excepciones de cada publicación.

Se clasificó manualmente cada documento según su finalidad. Contrato incluye condiciones de uso aceptadas por el usuario. Informe incluye resúmenes de resultados cuantitativos. La prueba no mide la clasificación de contratos firmados ni de informes internos completos. Se tomaron 160 palabras por documento, sin añadir título, URL o etiqueta. En HTML se extrajeron párrafos de más de 44 caracteres del contenido principal. En dos PDF se quitaron cabeceras de las primeras dos páginas. Se normalizaron espacios y se aplicó el saneamiento habitual del MVP antes de vectorizar. No se usaron sesiones ni expedientes.

## Diseño experimental

1. Se recuperó el corpus sintético de [fase 23](fase-23-clasificador-documental-v3.md) y se reprodujeron exactamente los pesos de control mediante SHA-256.
2. La variante mixta añade a los 1.781 ejemplos de entrenamiento 24 extractos reales y cuatro ventanas de 40 palabras por extracto. Son 1.901 filas. Las ventanas no cuentan como documentos adicionales en la evaluación.
3. La variante equilibrada iguala las clases sintéticas por remuestreo a 570 filas por clase y da peso cuatro a las 120 filas reales. Total de 2.760 filas con repeticiones. Ambas conservan el MLP de v3, Adam y semilla 42.
4. Se compararon las variantes por F1 macro agregado en seis pliegues. En cada pliegue se reservaron cuatro documentos completos, uno de cada clase, antes de crear ventanas. Se eligió la variante equilibrada y se reentrenó con los 24 documentos. Los 226 ejemplos sintéticos de validación determinaron la época 72 de 80. La temperatura 1,4999 se ajustó con los 100 de calibración sintética.
5. Los 12 documentos argentinos quedaron fuera del ajuste de pesos, selección por pliegues y calibración. Se consultaron sus resultados para la primera variante antes de diseñar la equilibrada. **La segunda comparación externa es exploratoria** y necesita confirmación con otra fuente sin consultar.

## Resultados

Cada celda incluye aciertos y F1 macro. Las métricas por clase, matrices, decisiones externas y huellas están en el [informe JSON](evaluaciones/documental-v3-mixto.json).

| Muestra | V3 original | Mixta | Equilibrada |
|---|---:|---:|---:|
| Desarrollo real, predicciones fuera del pliegue | 8/24 · 0,2601 | 15/24 · 0,6233 | 16/24 · 0,6712 |
| Argentina.gob.ar | 3/12 · 0,2083 | 4/12 · 0,2992 | 5/12 · 0,4409 |
| Prueba sintética de fase 23 | 61/63 · 0,9609 | 61/63 · 0,9609 | 60/63 · 0,9251 |
| Regresión histórica | 93/128 · 0,7288 | 90/128 · 0,7033 | 87/128 · 0,6796 |

En el conjunto externo, la variante equilibrada reconoce 1/3 políticas, 2/3 contratos, 1/3 procedimientos y 1/3 informes. Recupera una política y un procedimiento respecto al control. Supera las reglas (F1 0,3143) y los centroides (0,3083) por más de 0,02. Incumple los mínimos de F1 macro de 0,85 y sensibilidad por clase de 0,75. Un solo acierto mueve la exactitud 8,33 puntos porcentuales.

La calibración conserva las etiquetas. En la muestra externa reduce la pérdida logarítmica de 2,2130 a 1,6840, Brier de 1,0227 a 0,9373 y ECE de 0,5348 a 0,4723. El ECE sigue por encima de v3 (0,4666) y su estimación con 12 documentos es inestable.

El editor y la clase están asociados en desarrollo porque todos los informes proceden del INE. Dos resúmenes fiscales externos pertenecen a una misma serie. Para la siguiente evaluación se recomienda cruzar varios editores con cada clase, reservar series completas y separar calibración real de una nueva prueba ciega.

## Reproducción

Con el entorno de fase 23 (NumPy 2.5.5) y el dataset local de fase 22 disponible, ejecutar desde la raíz del proyecto.

```powershell
python -m scripts.real_documents --download
python -m scripts.real_documents
python -m scripts.train_document_mixed
python -m pytest -q -ra --tb=short
```

La primera orden solo descarga archivos ausentes. Las páginas pueden cambiar. Se admite HTML con cambios de presentación si coincide la huella del extracto. Para los PDF se exige además la huella del original. Si cambia el contenido hay que revisar la nueva edición. Los originales locales están en `outputs/phase24/sources/` y los pesos, configuración y métricas en `outputs/phase24/pilot/`. La configuración del piloto solo se habilita dentro de esa carpeta para comprobar con DocumentClassifier las 203 predicciones finales. No sustituir la configuración del MVP.


## Verificaciones

Sobre la base `6a10f67` se aprobaron 484 pruebas, sin fallos. Se omitieron tres por ausencia de las muestras opcionales ELF, AD1 y VMEM. Pasaron Ruff, pip check y la validación de JUnit. La CLI devolvió `disabled` en full y `profile_disabled` en lite. Dos ejecuciones del experimento final produjeron el mismo informe y la misma huella de pesos. Las pruebas automatizadas de la fase 24 funcionan sin red.
