#!/usr/bin/env bash
# Ejecutar con bash incluso si el repositorio proviene de Windows.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONUTF8=1
env_dir="${SOVEREIGNSEC_LINUX_ENV:-$PWD/.venv-linux}"
python="$env_dir/bin/python"
action="${1:-help}"
if (( $# )); then shift; fi

usage() {
    echo "Uso: bash scripts/linux.sh {setup [--dl]|check|test|ui|cli [argumentos]|evaluate}"
}

case "$action" in
    help|-h|--help) usage; exit 0 ;;
    setup)
        extra=()
        if [[ ${1:-} == --dl ]]; then extra=(--extra dl); shift; fi
        if (( $# )); then usage >&2; exit 2; fi
        if ! command -v uv >/dev/null; then
            echo "Se necesita uv para instalar. Consulta docs/fase-35-linux.md." >&2
            exit 1
        fi
        if [[ -e "$env_dir" && ! -x "$python" ]]; then
            echo "La ruta existente no es un entorno Linux. Usa un directorio nuevo." >&2
            exit 1
        fi
        export UV_PROJECT_ENVIRONMENT="$env_dir"
        uv sync --locked --no-build --python 3.12.10 "${extra[@]}"
        exec uv pip check --python "$python"
        ;;
    cli) ;;
    ui|check|test|evaluate) if (( $# )); then usage >&2; exit 2; fi ;;
    *) usage >&2; exit 2 ;;
esac

if [[ ! -x "$python" ]]; then
    echo "Entorno Linux ausente. Ejecuta bash scripts/linux.sh setup --dl" >&2
    exit 1
fi
case "$action" in
    cli) exec "$python" -m src.main "$@" ;;
    ui) exec "$python" -m streamlit run src/ui/app.py --server.address 127.0.0.1 \
        --server.headless true --browser.gatherUsageStats false ;;
    check)
        "$python" -m src.main check --profile lite
        exec "$python" -m src.main check --profile full
        ;;
    test)
        export LLM_PROVIDER=invalid-provider-for-test
        report=outputs/quality/linux.xml
        "$python" -m pytest -q -ra --tb=short --junitxml="$report"
        exec "$python" -m scripts.verify_delivery "$report"
        ;;
    evaluate) exec "$python" -m scripts.evaluate_pilots ;;
esac
