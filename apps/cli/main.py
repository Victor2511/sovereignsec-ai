"""CLI unificado sobre el núcleo de funciones."""

from core_ai.router import route_intent

def main() -> None:
    print("SovereignSec AI v2 CLI | ruta ejemplo:", route_intent("logs"))

if __name__ == "__main__":
    main()
