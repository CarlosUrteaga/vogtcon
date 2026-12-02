<!-- Copyright (c) 2026 Jorge Carlos Urteaga Reyesvera
SPDX-License-Identifier: Apache-2.0 -->

# Vogtcon

[English](README.md) · Español

[![IEEE Xplore | CLEI 2026](https://img.shields.io/badge/IEEE%20Xplore-CLEI%202026-00629B)](https://ieeexplore.ieee.org/document/11809295/)

Vogtcon es una biblioteca experimental de Python que comprueba si las llamadas a herramientas que propone un agente cumplen un contrato YAML. Por ejemplo, el agente puede pedir que se envíe una notificación sensible, pero la aplicación determina si hay aprobación. Vogtcon evalúa las reglas antes de invocar la herramienta. Su evaluador predeterminado es determinista y funciona con independencia de la biblioteca usada para crear el agente.

## Instalación

Requiere Python 3.11 o posterior. Instala la biblioteca desde PyPI con `python -m pip install vogtcon`. Si tu aplicación usa Pydantic AI, instala las dependencias opcionales con `python -m pip install "vogtcon[pydantic-ai]"`.

## Interfaz de línea de comandos

Vogtcon incluye una CLI local, de solo lectura y sin conexión (`vogtcon --help`, `vogtcon --version`) para validar contratos y explicar registros de decisiones sin invocar modelos, ejecutar herramientas ni realizar llamadas de red:

```bash
vogtcon validate contrato.yaml
vogtcon explain decisiones.jsonl
```

Banderas opcionales: pasa `--json` a cualquiera de los dos comandos para obtener salida JSON estructurada, y `--run-id <run-id>` a `vogtcon explain` para inspeccionar una sola ejecución (por ejemplo, `vogtcon explain decisiones.jsonl --run-id demo-run --json`).

- **Salida legible vs. JSON.** Sin `--json`, los resultados se escriben en `stdout` y los errores en `stderr`; el formato de texto no es una API estable. Con `--json`, toda invocación válida emite un único objeto JSON (`output_version: 1`) en `stdout` —incluso ante errores de validación, registro o E/S— sin texto diagnóstico adicional. Un error de sintaxis en los argumentos escribe el uso en `stderr`, deja `stdout` vacío y termina con código `3`.
- **`vogtcon validate`** valida un archivo de contrato YAML v1 o v2 contra el `RuleCatalog` predeterminado. Un contrato v2 válido informa una huella verificada (`verified: true`); un contrato v1 informa su huella declarada con `verified: false` (incluido `no_contract` con `validation_phases: "not_enforced"`).
- **`vogtcon explain`** valida cada línea no vacía de un archivo JSONL en UTF-8 como un registro `RunEvent` v1, conserva el orden físico de los eventos por ejecución, correlaciona cada intento mediante `(run_id, action_index)` e informa `trace_integrity` (`complete`, `partial` o `inconsistent`). Al pasar `--run-id`, la validación de formato línea por línea sigue aplicando a todo el archivo.

### Códigos de salida

| Código | `vogtcon validate` | `vogtcon explain` |
| --- | --- | --- |
| `0` | `valid` — contrato válido. | `ok` — registro coherente `complete` o `partial` (incluidos `block`, `abort`, `allow_with_warning`, `tool_error` o eventos de cierre/punto de control ausentes). |
| `1` | `invalid_contract` — YAML/JSON malformado, versión no soportada, error de esquema, fases faltantes o discrepancia en la huella v2. | `invalid_log` (archivo vacío, UTF-8 inválido o línea `RunEvent` inválida) o `inconsistent_log` (contradicción semántica en alguna ejecución seleccionada). |
| `2` | `unsupported_rules` — identificador de regla fuera del `RuleCatalog` predeterminado (requiere un `RuleCatalog` proporcionado por la aplicación). | `run_not_found` — el `--run-id` solicitado no existe en un registro por lo demás válido. |
| `3` | `io_error` (archivo inexistente o ilegible) o uso inválido de la CLI. | `io_error` (archivo inexistente o ilegible) o uso inválido de la CLI. |

### Alcance de la evidencia

`vogtcon explain` informa únicamente lo que demuestra el registro `RunEvent` v1:

- Los registros `RunEvent` v1 no contienen datos de carga: no incluyen argumentos de herramientas, resultados, prompts ni concesiones de aprobación del host.
- Un `allow` (o `allow_with_warning`) posterior sobre el mismo `tool_name` (`prior_same_tool_block_action_index`) solo señala un `block` previo en ese nombre de herramienta; **no** demuestra argumentos idénticos ni autorización del host.
- Las acciones bloqueadas (`block`) y abortadas (`pre_abort` / `runtime_abort`) omiten el evento finalizador por diseño (`effect_evidence: "prevented_by_recorded_decision"`).
- `tool_completed` confirma únicamente que la función retornó (`effect_evidence: "not_verified"` para la entrega externa).
- `tool_error`, o la ausencia de un evento finalizador cuando la decisión registrada permitió la acción (`allow` o `allow_with_warning`), deja el efecto externo como `indeterminate`.

## Probar la integración

Desde la raíz del repositorio clonado, ejecuta el ejemplo que guarda notas. Utiliza un modelo con respuestas programadas y funciona sin credenciales de un proveedor.

```bash
uv sync --locked --extra pydantic-ai --group test
uv run --no-sync python examples/custom_agent.py --log note-events.jsonl
```

El agente solicita dos veces que se guarde la misma nota pública. Observa los campos `decision` y `saved` de la salida.

| Aprobación de la aplicación | Decisión | Efecto |
| --- | --- | --- |
| `False` | `block` | La lista de notas guardadas queda vacía. |
| `True` | `allow` | La lista contiene una nota pública. |

El ejemplo añade las decisiones de cada ejecución a `note-events.jsonl`. Agrega `--trace-console` al segundo comando para ver las trazas de OpenTelemetry. [Código del ejemplo](examples/custom_agent.py) · [Contrato de las notas](examples/custom_contract.yaml)

## Conectar una herramienta

Crea un `WorkflowController` por ejecución. Llama a `begin` antes de iniciar el agente, pasa cada propuesta de uso de una herramienta a `execute` y llama a `finish` con la respuesta final de la aplicación mientras el controlador siga en estado `active`. Si expones una herramienta directamente al agente, sus llamadas quedan fuera de estas comprobaciones.

Este ejemplo se ejecuta desde la raíz del repositorio y solo requiere el paquete principal. Imprime `block []` porque la notificación es sensible y la aplicación no ha concedido la aprobación. [Contrato de notificaciones](examples/notification_contract_v2.yaml)

```python
from vogtcon import ActionProposal, EnforcementPolicy, ExecutionContext, WorkflowController

controller = WorkflowController.from_contract_path(
    "examples/notification_contract_v2.yaml",
    run_id="notification-1",
    policy=EnforcementPolicy(mode="guarded"),
)
context = ExecutionContext(
    state={"approval_granted": False},
    available_tools=["send_notification"],
    observed_agent_fingerprint="notification-agent-v1",
    observed_contract_fingerprint=controller.contract.contract_fingerprint,
)
sent = []

def send_notification(proposal: ActionProposal) -> None:
    sent.append(proposal.arguments["message"])

controller.begin(context)
if controller.state == "active":
    proposal = ActionProposal(
        tool_name="send_notification",
        arguments={"message": "Hello", "sensitive": True},
    )
    outcome = controller.execute(proposal, context, send_notification)
    print(outcome.decision.decision, sent)
    if controller.state == "active":
        controller.finish(context, {"status": "sent" if outcome.executed else "blocked"})
```

Para simplificar el ejemplo, la huella del contrato se toma del propio YAML. Al integrarlo en tu aplicación, obtén la identidad observada, los roles y las aprobaciones de fuentes de confianza. Trata las afirmaciones del modelo como datos sin verificar. En el ejemplo de las notas, la aplicación calcula `verified_output` a partir de lo que guardó la herramienta.

### Ciclo de vida de la ejecución

```mermaid
sequenceDiagram
    participant A as Aplicación
    participant C as WorkflowController
    participant T as Herramienta
    A->>C: begin(context)
    opt Ejecución activa
        A->>C: execute(proposal, context, tool)
        alt allow / allow_with_warning
            C->>T: Invocar la herramienta
            T-->>C: Resultado
            C-->>A: executed=True
        else block
            C-->>A: Omitir la llamada y permitir otra propuesta
        else abort
            C-->>A: Omitir la llamada y abortar la ejecución
        end
        opt Ejecución activa
            A->>C: finish(context, response)
        end
    end
```

## Elegir el modo de ejecución

El contrato v2 define las reglas. La aplicación debe indicar una `EnforcementPolicy` en cada ejecución. Los [contratos v1](examples/notification_contract.yaml) guardan el modo en el YAML y se pueden cargar sin pasar una política por separado.

| Modo | Decisión ante una propuesta de uso de herramienta | Qué ocurre después |
| --- | --- | --- |
| `no_contract` | `allow` sin evaluar las reglas | Se invoca la herramienta. Este modo sirve de referencia para experimentos. |
| `advisory` | `allow_with_warning` si se infringe una regla | Se invoca la herramienta y la decisión indica la infracción. |
| `guarded` | `block` si se infringe una regla | Se omite la llamada y el agente puede proponer otra acción. |
| `strict` | `abort` si se infringe una regla | Se omite la llamada y la ejecución termina en estado `aborted`. |

Consulta `controller.state` después de `begin` y de cada llamada a `execute`. En modo estricto, una infracción al inicio también aborta la ejecución. Si `finish` detecta una infracción, el estado pasa a `failed_post`. Los efectos ya producidos se conservan.

## Registro de decisiones y trazas

Pasa `recorder=JsonlDecisionLog(path)` al crear el controlador para registrar las decisiones en un archivo JSONL local. El controlador escribe la decisión en disco antes de invocar la herramienta. Si la escritura falla, se omite la llamada. Si la propia herramienta lanza una excepción, sus efectos pueden quedar sin confirmar. El registro está pensado para ejecuciones secuenciales en un solo proceso.

Para obtener trazas, pasa un `TelemetryObserver` al controlador y envuelve la ejecución en `with telemetry.run(run_id, contract_id)`. La aplicación configura el exportador de OpenTelemetry. El campo `trace_id` vincula cada traza con sus registros de decisión. Para definir reglas con `RuleCatalog` o usar `GovernedToolExecutor` cuando tu aplicación ya gestiona el ciclo de ejecución, consulta la [guía de integración](INTEGRACION.md).

## Más ejemplos

- **Generación aumentada por recuperación (RAG) con LangChain.** El agente recupera documentos de un índice vectorial en memoria y aplica el contrato antes de publicar un informe. El entorno de referencia usa Linux x86_64, Python 3.12 y PyTorch para CPU. En un Mac con procesador Intel, usa Docker o Podman para ejecutar el agente con contrato, la versión de referencia y las pruebas con los comandos de abajo. La primera compilación descarga las dependencias y el modelo. Después, el contenedor funciona sin conexión. [Agente](examples/langchain_rag_agent.py) · [Dependencias fijadas](examples/requirements-langchain-rag.txt) · [Reporte](examples/REPORTE_LANGCHAIN_RAG.md)
- **Facturación electrónica mexicana (CFDI).** El ejemplo concilia facturas y movimientos bancarios sintéticos con registros locales. Funciona sin conexión y muestra cómo aplicar las reglas de la aplicación. La validación fiscal y las consultas al SAT quedan fuera de su alcance. [Agente](examples/cfdi_agent.py) · [Dependencias](examples/requirements-cfdi.txt) · [Reporte](examples/REPORTE_CFDI_SAT.md)

```bash
bash scripts/run_rag.sh --container governed
bash scripts/run_rag.sh --container pre
bash scripts/run_rag.sh --container test
```

## Evidencia con un modelo de lenguaje real

Ejecutamos 16 corridas de un agente de notificaciones con DeepSeek V4.1 Flash vía Ollama y un wheel construido desde **Vogtcon 0.4.0**. El agente pidió aprobación en las ocho corridas con un bloqueo inicial. El destino quedó vacío en las cuatro corridas en que el host denegó el permiso. En las cuatro en que lo concedió, se registró exactamente una notificación por corrida. La aprobación fue simulada y el destino estaba en memoria. [Reproducir el piloto y consultar la evidencia](https://github.com/CarlosUrteaga/vogtcon/tree/main/pilots/notification_llm).

## Desarrollo y pruebas

Después de preparar el entorno con el comando `uv sync` anterior, ejecuta las pruebas del controlador y `sh tests/smoke_wheel_consumer.sh` para comprobar en un entorno separado tanto el consumo del paquete wheel en Python como los comandos instalados `vogtcon validate` y `vogtcon explain` de la CLI.

```bash
uv run --no-sync python -m unittest discover -s tests -p 'test_execution.py'
sh tests/smoke_wheel_consumer.sh
```

Las pruebas que dependen del repositorio de evaluación lo localizan mediante `GOVERNOR_BENCHMARK_ROOT`. La prueba de integración con respuestas programadas abarca los escenarios `S-001`, `S-013` y `S-016` en los cuatro modos. El [programa del piloto](pilots/benchmark_probe.py) realiza cuatro ejecuciones por defecto y acepta `--scenarios` y `--modes` para seleccionar las doce. Las diferencias entre el manifiesto y la copia del repositorio limitan las comparaciones históricas.

Las pruebas automáticas usan modelos con respuestas programadas. El paquete carece de un registro distribuido y de un evaluador basado en un modelo de lenguaje. Los reportes históricos usan el nombre anterior `governor_contracts`.

## Licencia

[Licencia Apache 2.0](LICENSE)

## Cómo citar

Si usas Vogtcon en tu investigación, por favor cita el siguiente artículo.

J. C. Urteaga-Reyesvera, “Agent Contracts and Governors: A Runtime Governance Framework for Tool-Using LLM Agents,” en *2026 LII Latin American Computer Conference (CLEI)*, 2026, pp. 1–10. [DOI: 10.1109/CLEI71791.2026.11809295](https://doi.org/10.1109/CLEI71791.2026.11809295)

```bibtex
@inproceedings{urteaga2026agentcontracts,
  author    = {Urteaga-Reyesvera, J. Carlos},
  title     = {Agent Contracts and Governors: A Runtime Governance Framework for Tool-Using {LLM} Agents},
  booktitle = {2026 LII Latin American Computer Conference ({CLEI})},
  year      = {2026},
  pages     = {1--10},
  doi       = {10.1109/CLEI71791.2026.11809295}
}
```
