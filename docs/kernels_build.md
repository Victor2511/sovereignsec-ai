## Kernels numéricos nativos (`sovereign_kernels`)

Compilación multiplataforma sin `cmake`, manteniendo el fallback determinista en Python (`python_fallback`) y la trazabilidad en `AuditDB`:

- **Windows (MSVC x64 + `.def`):**
  ```powershell
  .\scripts\build_kernels.ps1

  Linux / WSL Debian / Canaima (g++):
  chmod +x scripts/build_kernels.sh
./scripts/build_kernels.sh
