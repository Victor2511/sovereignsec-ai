# Fase 35 · Compatibilidad Linux y Windows

Base `2205144`. La validación local se hizo en Debian GNU/Linux 13.5 x86_64 bajo WSL y en Windows. El entorno Debian partió sin Python, pip, Git ni uv. Se usó uv 0.14.0 de la distribución binaria de PyPI para Linux y CPython 3.12.10 administrado por uv, sin cambiar el Python del sistema ni usar sudo. Se instalaron las dependencias del `uv.lock` existente.

## Inicio en Debian o Canaima

Usar una copia del proyecto en una carpeta del usuario con permiso de escritura, preferiblemente en el sistema de archivos Linux. Se necesita Bash y, para preparar la instalación, uv para Linux en el PATH. Si ya se dispone de Python 3 con venv y pip, se puede preparar la herramienta en un entorno propio.

```bash
python3 -m venv "$HOME/.local/share/sovereignsec/uv-cli"
"$HOME/.local/share/sovereignsec/uv-cli/bin/python" -m pip install --only-binary=:all: uv==0.14.0
export PATH="$HOME/.local/share/sovereignsec/uv-cli/bin:$PATH"
```

Si el equipo no dispone de Python, también se puede llevar el binario de uv para su arquitectura. Comprobar `uv --version`. Se necesita acceso a las distribuciones de Python y paquetes durante la primera instalación, salvo que estén ya disponibles en caché. Desde la raíz del proyecto ejecutar

```bash
bash scripts/linux.sh setup --dl
bash scripts/linux.sh check
bash scripts/linux.sh test
bash scripts/linux.sh ui
```

Abrir [Streamlit local](http://127.0.0.1:8501) y detener con Ctrl+C. Para la instalación base usar `bash scripts/linux.sh setup`. El lanzador fija Python 3.12.10 y usa `uv sync --locked --no-build`. Un paquete sin distribución binaria compatible detendrá la instalación. El entorno predeterminado es `.venv-linux`, separado de `.venv` de Windows. Solo la instalación requiere uv. Se puede exportar `SOVEREIGNSEC_LINUX_ENV` con la ruta absoluta de un entorno dedicado. La sincronización puede retirar paquetes ajenos al proyecto de ese entorno.

## Debian ya preparado en WSL

En la terminal Debian, desde la raíz del proyecto compartido con Windows, usar

```bash
export SOVEREIGNSEC_LINUX_ENV="$HOME/.local/share/sovereignsec/phase35"
bash scripts/linux.sh evaluate
bash scripts/linux.sh ui
```

Este entorno está en el disco Linux del usuario que hizo las pruebas. El ejecutable de uv utilizado para instalarlo queda en `outputs/phase35/tools/bin/uv` del equipo de pruebas. Para volver a sincronizarlo desde la raíz se puede ejecutar `export PATH="$PWD/outputs/phase35/tools/bin:$PATH"` antes de `setup --dl`. Los entornos y los pesos externos quedan fuera de Git. En una copia nueva deben prepararse de nuevo.

Al compartir el mismo directorio entre Windows y WSL también se comparten los datos locales, el archivo `.env` y las salidas. Para separar sesiones y bases de datos, usar copias independientes. En Linux deben utilizarse rutas Linux, por ejemplo `/mnt/c/...` en WSL o `/home/...` en una instalación nativa. Mantener las rutas con espacios entre comillas. Los perfiles admiten la configuración local habitual. Revisar las rutas en `.env` y la disponibilidad del proveedor LLM desde la propia distribución.

## Comandos y alcance

| Comando de Bash | Función |
|---|---|
| `bash scripts/linux.sh check` | Comprueba el grafo y memoria de lite y full. |
| `bash scripts/linux.sh cli check --profile lite` | Reenvía los argumentos a la CLI original respetando espacios. |
| `bash scripts/linux.sh test` | Ejecuta pytest y valida el JUnit de `outputs/quality/linux.xml`, las omisiones y la CLI. |
| `bash scripts/linux.sh ui` | Inicia Streamlit en la interfaz local, sin abrir un navegador ni enviar estadísticas de uso. |
| `bash scripts/linux.sh evaluate` | Reproduce los pilotos sintéticos de la fase 32. Requiere los pesos locales. |

Para la evaluación, copiar los archivos verificados `model.onnx` y `tokenizer.json` de E5 a `outputs/phase25/model/` o exportar `E5_MODEL_DIR` con la carpeta Linux que los contiene. La instalación del extra DL no descarga pesos ni habilita pilotos. El modelo de Blue Team y las capas de clasificación ya están versionados.

En Windows siguen disponibles los comandos originales con Python y Streamlit. El [lanzador](../scripts/linux.sh) se distribuye con saltos LF y funciona con Bash sin exigir el bit ejecutable. La detección opcional de Tesseract en la interfaz usa el [servicio compartido](../src/services/ocr.py) con prioridad para `TESSERACT_CMD` y PATH. Solo Windows busca también en Program Files. No se instalan herramientas OCR ni se cambia la configuración del sistema.

## Verificación de la entrega

| Entorno | Aprobadas | Omitidas | Fallidas |
|---|---:|---:|---:|
| Debian 13.5 WSL, antes de la fase | 578 | 3 | 0 |
| Debian 13.5 WSL, instalación base | 582 | 3 | 0 |
| Debian 13.5 WSL, instalación con DL | 582 | 3 | 0 |
| Windows con el entorno existente | 581 | 3 | 0 |

Las copias de prueba Debian se extrajeron del commit base con los cambios de fase sobre el sistema de archivos Linux, sin sesiones ni configuración privada. Ambas instalaciones resolvieron 133 paquetes instalados. La prueba adicional en POSIX ejecuta Bash desde otra carpeta, usa una ruta con espacios y verifica el reenvío de argumentos. Las omisiones corresponden a muestras opcionales ELF, AD1 y VMEM.

- La verificación de entrega pasó en los dos perfiles en ambos sistemas. Se usó un proveedor LLM inválido para comprobar el funcionamiento degradado. No se validó generación con un LLM real.
- Streamlit AppTest pasó en la suite. El servidor real en Debian devolvió HTTP 200 tanto en la portada como en `/_stcore/health` en un puerto local temporal. Se detuvo al finalizar.
- Con E5 local, Debian reprodujo las 452 decisiones sintéticas. La demo de observabilidad confirmó una inferencia por piloto sin respaldo.
- Pasaron Ruff y las comprobaciones de dependencias. Se verificó el bloqueo de uv en Debian. La [matriz de CI](../.github/workflows/quality.yml) configura Windows 2022 y Ubuntu 24.04 con instalación base y DL. Su ejecución remota queda pendiente del push.

## Fase 36 · Validación nativa

En Canaima registrar versión, arquitectura y recursos. Probar la instalación en una carpeta nueva, la apertura en el navegador, el funcionamiento de ambos perfiles, el guardado y reapertura de sesiones sintéticas, la descarga de informes y la evaluación con los pesos locales. Repetir el arranque sin red después de preparar los recursos. El resultado de Debian bajo WSL no certifica Canaima, su escritorio ni hardware diferente.
