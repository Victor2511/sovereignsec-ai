# Árbol de SovereignSec AI

Instantánea de la rama `feat/skills-and-dl-mvp` sobre `bd7152f`, incluidos los cambios locales visibles para Git y este documento.

348 archivos en 57 carpetas, con 343 archivos bajo seguimiento y 5 nuevos. Cada número entre corchetes indica el total de archivos de la carpeta y sus descendientes. La raíz queda fuera del recuento de carpetas.

Se excluyen los archivos ignorados, las carpetas vacías y los metadatos internos de Git. El inventario local completo está en `outputs/inventario/` en el equipo donde se generó.

## Cómo orientarse

- `src/main.py` inicia la CLI y `src/ui/app.py` inicia Streamlit.
- `src/graph/` coordina los agentes de `src/agents/`. Los contratos están en `src/core/` y las capacidades en `src/skills/`.
- `src/intelligence/` agrupa proveedores LLM, embeddings, RAG y Deep Learning.
- `src/privacy/`, `src/memory/` y `src/observability/` gestionan privacidad, persistencia y métricas.
- `config/` contiene los ajustes versionados. `data/` y `models/` contienen datos y modelos distribuidos con el proyecto.
- `scripts/`, `tests/` y `docs/` reúnen herramientas de ejecución, pruebas y documentación.

## Inventario

```text
sovereignsec_ai/
├── .github/  [1]
│   └── workflows/  [1]
│       └── quality.yml
├── .streamlit/  [1]
│   └── config.toml
├── config/  [6]
│   ├── agents.yaml
│   ├── logging.yaml
│   ├── models.yaml
│   ├── policies.yaml
│   ├── profiles.yaml
│   └── skills.yaml
├── data/  [18]
│   ├── datasets/  [13]
│   │   ├── documental_v1/  [3]
│   │   │   ├── test.json
│   │   │   ├── train.json
│   │   │   └── validation.json
│   │   ├── documental_v2/  [4]
│   │   │   ├── calibration.json
│   │   │   ├── test.json
│   │   │   ├── train.json
│   │   │   └── validation.json
│   │   ├── ai_safety_v1.json
│   │   ├── blue_demo.json
│   │   ├── procedimientos_v3.json
│   │   ├── rag_en_v1.json
│   │   ├── rag_v1.json
│   │   └── red_quality.json
│   ├── manifests/  [4]
│   │   ├── documental_v3.json
│   │   ├── phase21.json
│   │   ├── phase24.json
│   │   └── phase25.json
│   └── samples/  [1]
│       └── .gitkeep
├── docs/  [57]
│   ├── evaluaciones/  [16]
│   │   ├── ai-safety-v1.json
│   │   ├── blue-ae-v1.json
│   │   ├── documental-fase25.json
│   │   ├── documental-v1.json
│   │   ├── documental-v2.json
│   │   ├── documental-v3-mixto.json
│   │   ├── documental-v3.json
│   │   ├── optimizacion-fase34.json
│   │   ├── pilotos-fase32.json
│   │   ├── rag-e5-absoluto.json
│   │   ├── rag-e5-tiempos.json
│   │   ├── rag-e5.json
│   │   ├── rag-v1.json
│   │   ├── red-quality-v1.json
│   │   ├── semantica-26-1.json
│   │   └── tiempos-fase25.json
│   ├── arbol-actual.md
│   ├── architecture.md
│   ├── changelog.md
│   ├── chat-por-agente.md
│   ├── fase-0-linea-base.md
│   ├── fase-0.1-estabilizacion.md
│   ├── fase-1-contratos-core.md
│   ├── fase-10-cierre.md
│   ├── fase-11-catalogo-skills.md
│   ├── fase-12-skills-grc-report.md
│   ├── fase-13-privacidad-ia.md
│   ├── fase-14-skills-documentales.md
│   ├── fase-15-calibracion-documental.md
│   ├── fase-16-integridad.md
│   ├── fase-17-resultados-skills.md
│   ├── fase-18-observabilidad-avanzada.md
│   ├── fase-19-automatizacion-calidad.md
│   ├── fase-2-registro-permisos.md
│   ├── fase-20-evaluacion-rag.md
│   ├── fase-21-fuentes-documentales.md
│   ├── fase-22-dataset-documental-v3.md
│   ├── fase-23-clasificador-documental-v3.md
│   ├── fase-24-documentos-reales.md
│   ├── fase-25-corpus-multilingue.md
│   ├── fase-26-1-semantica-grc-report.md
│   ├── fase-26-rag-e5.md
│   ├── fase-27-ai-safety.md
│   ├── fase-29-anomalias-blue-team.md
│   ├── fase-3-skills-documentales.md
│   ├── fase-31-calidad-red-team.md
│   ├── fase-32-evaluacion-pilotos.md
│   ├── fase-33-observabilidad-dl.md
│   ├── fase-34-optimizacion-dl.md
│   ├── fase-35-linux.md
│   ├── fase-4-servicios-sesiones.md
│   ├── fase-5-caso-blue-team.md
│   ├── fase-6-intelligence.md
│   ├── fase-7-deep-learning.md
│   ├── fase-8-entrenamiento-documental.md
│   ├── fase-9-observabilidad.md
│   └── ollama-deepseek.md
├── models/  [3]
│   ├── ai_safety_v1.json
│   ├── blue_ae_v1.json
│   └── red_quality_v1.json
├── scripts/  [23]
│   ├── benchmark_dl.py
│   ├── build_document_v3.py
│   ├── check_ai_safety.py
│   ├── check_blue_anomaly.py
│   ├── check_dl_observability.py
│   ├── check_red_quality.py
│   ├── check_semantic_skills.py
│   ├── corpus_phase25.py
│   ├── evaluate_phase25.py
│   ├── evaluate_pilots.py
│   ├── evaluate_rag.py
│   ├── evaluate_rag_e5.py
│   ├── linux.sh
│   ├── real_documents.py
│   ├── train_ai_safety.py
│   ├── train_blue_anomaly.py
│   ├── train_document.py
│   ├── train_document_mixed.py
│   ├── train_document_v2.py
│   ├── train_document_v3.py
│   ├── train_red_quality.py
│   ├── verify_delivery.py
│   └── verify_sources.py
├── src/  [168]
│   ├── agents/  [13]
│   │   ├── __init__.py
│   │   ├── _common.py
│   │   ├── _document_skills.py
│   │   ├── _domain_documents.py
│   │   ├── _privacy_skills.py
│   │   ├── aegis_agent.py
│   │   ├── ai_safety_agent.py
│   │   ├── blue_team_agent.py
│   │   ├── blue_team_case.py
│   │   ├── cloud_sec_agent.py
│   │   ├── grc_agent.py
│   │   ├── red_team_agent.py
│   │   └── report_agent.py
│   ├── core/  [7]
│   │   ├── __init__.py
│   │   ├── base_agent.py
│   │   ├── base_skill.py
│   │   ├── constants.py
│   │   ├── contracts.py
│   │   ├── exceptions.py
│   │   └── logging.py
│   ├── graph/  [5]
│   │   ├── __init__.py
│   │   ├── nodes.py
│   │   ├── reducers.py
│   │   ├── scenarios.py
│   │   └── workflow.py
│   ├── intelligence/  [28]
│   │   ├── deep_learning/  [14]
│   │   │   ├── architectures/  [2]
│   │   │   │   ├── __init__.py
│   │   │   │   └── document_classifier.py
│   │   │   ├── evaluation/  [3]
│   │   │   │   ├── __init__.py
│   │   │   │   ├── calibration.py
│   │   │   │   └── metrics.py
│   │   │   ├── training/  [3]
│   │   │   │   ├── __init__.py
│   │   │   │   ├── dataset.py
│   │   │   │   └── trainer.py
│   │   │   ├── __init__.py
│   │   │   ├── ai_safety.py
│   │   │   ├── blue_anomaly.py
│   │   │   ├── inference.py
│   │   │   ├── model_registry.py
│   │   │   └── red_quality.py
│   │   ├── embeddings/  [4]
│   │   │   ├── __init__.py
│   │   │   ├── e5.py
│   │   │   ├── embedder.py
│   │   │   └── lexical.py
│   │   ├── llm/  [5]
│   │   │   ├── __init__.py
│   │   │   ├── client.py
│   │   │   ├── provider.py
│   │   │   ├── response_parser.py
│   │   │   └── routing.py
│   │   ├── rag/  [4]
│   │   │   ├── __init__.py
│   │   │   ├── context_builder.py
│   │   │   ├── ranking.py
│   │   │   └── retriever.py
│   │   └── __init__.py
│   ├── memory/  [4]
│   │   ├── __init__.py
│   │   ├── chroma_store.py
│   │   ├── e5_index.py
│   │   └── session_store.py
│   ├── observability/  [5]
│   │   ├── __init__.py
│   │   ├── audit_log.py
│   │   ├── deep_learning.py
│   │   ├── metrics.py
│   │   └── tracing.py
│   ├── privacy/  [2]
│   │   ├── __init__.py
│   │   └── aegisdoc.py
│   ├── red_team/  [12]
│   │   ├── advisor/  [2]
│   │   │   ├── __init__.py
│   │   │   └── tactical.py
│   │   ├── correlation/  [1]
│   │   │   └── __init__.py
│   │   ├── executor/  [3]
│   │   │   ├── __init__.py
│   │   │   ├── tool_manager.py
│   │   │   └── wsl_executor.py
│   │   ├── reporting/  [1]
│   │   │   └── __init__.py
│   │   ├── tools/  [2]
│   │   │   ├── __init__.py
│   │   │   └── inventory.py
│   │   ├── __init__.py
│   │   ├── remediation.py
│   │   └── scope.py
│   ├── runtime/  [4]
│   │   ├── __init__.py
│   │   ├── dependencies.py
│   │   ├── llm_client.py
│   │   └── profile_manager.py
│   ├── services/  [19]
│   │   ├── blue_team/  [11]
│   │   │   ├── __init__.py
│   │   │   ├── evidence.py
│   │   │   ├── history.py
│   │   │   ├── intents.py
│   │   │   ├── memory.py
│   │   │   ├── models.py
│   │   │   ├── network.py
│   │   │   ├── questions.py
│   │   │   ├── ranking.py
│   │   │   ├── reporting.py
│   │   │   └── samples.py
│   │   ├── __init__.py
│   │   ├── agent_chat.py
│   │   ├── ocr.py
│   │   ├── privacy_summary.py
│   │   ├── public_llm.py
│   │   ├── report_service.py
│   │   ├── session_service.py
│   │   └── skill_results.py
│   ├── skills/  [28]
│   │   ├── aegis/  [2]
│   │   │   ├── __init__.py
│   │   │   └── redaction_summary.py
│   │   ├── ai_safety/  [3]
│   │   │   ├── __init__.py
│   │   │   ├── risk_classification.py
│   │   │   └── risk_dl.py
│   │   ├── blue_team/  [3]
│   │   │   ├── __init__.py
│   │   │   ├── evidence_timeline.py
│   │   │   └── log_anomaly.py
│   │   ├── cloud_sec/  [2]
│   │   │   ├── __init__.py
│   │   │   └── control_mapping.py
│   │   ├── grc/  [2]
│   │   │   ├── __init__.py
│   │   │   └── evidence_coverage.py
│   │   ├── red_team/  [3]
│   │   │   ├── __init__.py
│   │   │   ├── report_quality.py
│   │   │   └── report_validation.py
│   │   ├── report/  [2]
│   │   │   ├── __init__.py
│   │   │   └── validate_references.py
│   │   ├── shared/  [3]
│   │   │   ├── __init__.py
│   │   │   ├── summarize.py
│   │   │   └── word_count.py
│   │   ├── __init__.py
│   │   ├── __main__.py
│   │   ├── catalog.py
│   │   ├── executor.py
│   │   ├── loader.py
│   │   ├── permissions.py
│   │   ├── registry.py
│   │   └── semantic.py
│   ├── state/  [2]
│   │   ├── __init__.py
│   │   └── security_state.py
│   ├── tools/  [24]
│   │   ├── vol_plugins/  [1]
│   │   │   └── process_review.py
│   │   ├── __init__.py
│   │   ├── _findings.py
│   │   ├── blue_windows.py
│   │   ├── capture_forensics.py
│   │   ├── dfir_evidence.py
│   │   ├── dfir_native.py
│   │   ├── dfir_transfers.py
│   │   ├── elf_forensics.py
│   │   ├── endpoint_image.py
│   │   ├── http_payloads.py
│   │   ├── iac_scanner.py
│   │   ├── memory_forensics.py
│   │   ├── network_evidence.py
│   │   ├── network_forensics.py
│   │   ├── pcap_ingestor.py
│   │   ├── red_wrappers.py
│   │   ├── reverse_exports.py
│   │   ├── sample_containers.py
│   │   ├── sample_forensics.py
│   │   ├── sample_intelligence.py
│   │   ├── sample_intelligence_catalog.json
│   │   ├── sandbox_runner.py
│   │   └── upx_isolation.py
│   ├── ui/  [13]
│   │   ├── __init__.py
│   │   ├── agent_chat.py
│   │   ├── ai_safety.py
│   │   ├── app.py
│   │   ├── console.css
│   │   ├── design.py
│   │   ├── dfir.py
│   │   ├── grc.py
│   │   ├── inference.py
│   │   ├── privacy_summary.py
│   │   ├── red_team.py
│   │   ├── shield.svg
│   │   └── skill_results.py
│   ├── __init__.py
│   └── main.py
├── tests/  [63]
│   ├── deep_learning/  [13]
│   │   ├── test_ai_safety_dl.py
│   │   ├── test_blue_anomaly.py
│   │   ├── test_dl_observability.py
│   │   ├── test_dl_optimization.py
│   │   ├── test_document_inference.py
│   │   ├── test_document_mixed.py
│   │   ├── test_document_training.py
│   │   ├── test_document_training_v3.py
│   │   ├── test_document_v2.py
│   │   ├── test_document_v3.py
│   │   ├── test_evaluate_pilots.py
│   │   ├── test_phase25.py
│   │   └── test_red_quality.py
│   ├── fixtures/  [10]
│   │   └── red_team/  [10]
│   │       ├── alert.txt
│   │       ├── notes.txt
│   │       ├── scope.json
│   │       ├── services.gnmap
│   │       ├── services.txt
│   │       ├── services.xml
│   │       ├── signing.txt
│   │       ├── traffic.jsonl
│   │       ├── web.har
│   │       └── web.txt
│   ├── integration/  [20]
│   │   ├── test_agent_chat.py
│   │   ├── test_agent_routing.py
│   │   ├── test_ai_safety_dl_agent.py
│   │   ├── test_blue_anomaly_agent.py
│   │   ├── test_case_compatibility.py
│   │   ├── test_delivery.py
│   │   ├── test_document_skills.py
│   │   ├── test_domain_documents.py
│   │   ├── test_linux_delivery.py
│   │   ├── test_migration_closure.py
│   │   ├── test_observability.py
│   │   ├── test_privacy_skills.py
│   │   ├── test_public_llm.py
│   │   ├── test_rag_e5.py
│   │   ├── test_rag_quality.py
│   │   ├── test_red_quality_agent.py
│   │   ├── test_semantic_agents.py
│   │   ├── test_session_service.py
│   │   ├── test_skill_catalog.py
│   │   └── test_skill_results.py
│   ├── unit/  [6]
│   │   ├── test_core_contracts.py
│   │   ├── test_intelligence.py
│   │   ├── test_semantic_skills.py
│   │   ├── test_session_store.py
│   │   ├── test_skill_registry.py
│   │   └── test_specialized_skills.py
│   ├── test_aegisdoc.py
│   ├── test_blue_team_case.py
│   ├── test_chroma_store.py
│   ├── test_dfir_native.py
│   ├── test_elf_forensics.py
│   ├── test_endpoint_image.py
│   ├── test_llm_client.py
│   ├── test_memory_review.py
│   ├── test_pcap_ingestor.py
│   ├── test_red_team_audit.py
│   ├── test_sandbox_runner.py
│   ├── test_state_and_profiles.py
│   ├── test_tools_and_agents.py
│   └── test_workflow_smoke.py
├── .env.example
├── .gitattributes
├── .gitignore
├── pyproject.toml
├── README.md
├── requirements-dl.txt
├── requirements.txt
└── uv.lock
```
