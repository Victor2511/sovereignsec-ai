# ADR-002: Núcleo unificado por funciones y capas Rust/C++/Python

- Se reemplaza el grafo multiagente conversacional por funciones invocables en `src/core_ai/functions.py`.
- Se delega parseo/redacción/runtime crítico a `crates/` (Rust) y cómputo selectivo a `native/` (C++).
