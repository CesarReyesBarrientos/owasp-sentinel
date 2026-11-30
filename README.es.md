# owasp-sentinel

[English](README.md)

Plugin de Claude Code que audita tu código contra el **OWASP Top 10:2025** con agentes en paralelo, cada uno especializado en una categoría. Verifica cada hallazgo, agrupa los resultados por categoría para que elijas qué corregir y corrige considerando cómo cada cambio afecta a los demás hallazgos.

Te responde en **español o inglés**, y puedes cambiar de idioma en cualquier momento.

## Instalación

```text
/plugin marketplace add CesarReyesBarrientos/owasp-sentinel
/plugin install owasp-sentinel@owasp-sentinel
```

Requiere Python 3.9 o superior en el `PATH` (solo usa la biblioteca estándar).

## Comandos

| Comando | Qué hace |
| --- | --- |
| `/owasp-sentinel:owasp-scan [A01,A05] [--diff <ref>] [--path <dir>] [--full] [--forget]` | Mapea el repositorio, muestra el plan de costo (modelo y esfuerzo por agente), ejecuta un escáner por categoría en paralelo, verifica los hallazgos y los muestra agrupados por categoría. Los re-escaneos solo revisan lo que cambió (`--full` vuelve a escanear todo, `--forget` borra la memoria del escaneo). |
| `/owasp-sentinel:owasp-fix <A01 \| A05-001,A05-003 \| critical>` | Planifica las correcciones con su impacto entre hallazgos, las aplica grupo por grupo con pruebas de regresión y revisa qué resolvió, movió o introdujo cada cambio. |
| `/owasp-sentinel:owasp-report [A01 \| all \| accept <id> <motivo>]` | Muestra los hallazgos actuales, regenera `report.md` y `report.sarif`, y registra los riesgos aceptados. |
| `/owasp-sentinel:owasp-lang <en\|es>` | Define el idioma de la conversación y de los reportes. |

## Cómo funciona

```text
owasp-scan
  findings.py stamp ─► commit, rama y cambios sin commit auditados
  removed_controls.py (solo --diff) ─► controles que el cambio eliminó
  recon-mapper (sonnet/medium) ─► recon.md
  secret_scan.py (gitleaks → trufflehog → propio, enmascarado) ─► raw/secrets.json
  category-scanner × N en paralelo (modelo/esfuerzo por categoría) ─► raw/<cat>.json + cobertura
  finding-verifier × 2 enfoques por lote (+1 si hay empate) ─► votes/
  findings.py tally (2 de 3) + merge ─► findings.json
  findings.py report ─► report.md + report.sarif, agrupados por categoría

owasp-fix
  impact-planner (opus/high) ─► grupos ordenados + efectos previstos
  fixbench.py start ─► worktree aparte (tu copia de trabajo no se toca)
  por cada grupo:
    fix-writer (modelo según complejidad) ─► código + pruebas en el worktree
    fixbench.py checkpoint ─► patches/<grupo>.patch
    patch-reviewer ─► aprueba / objeta (una ronda de corrección; si no, se revierte)
    finding-verifier recheck ─► fixed / resolved-by / moved / introduced
  tú eliges: aplicar todos los parches / conservarlos / descartarlos
  findings.py update ─► solo después de aplicar los parches
```

### Modelo y esfuerzo según la tarea

Cada agente usa el modelo y el esfuerzo que su tarea necesita; el modelo más potente no se usa para todo. Por ejemplo, Opus con esfuerzo alto analiza el control de acceso y el diseño inseguro, que exigen razonar sobre la intención del código entre varios archivos. Haiku lee manifiestos y la salida de las herramientas de auditoría para la cadena de suministro. Sonnet cubre las categorías basadas en patrones. La tabla completa y las reglas de escalamiento están en [`model-routing.md`](plugins/owasp-sentinel/references/model-routing.md). Antes de escanear ves el plan y puedes cambiarlo.

### Verificación por votación

Un hallazgo solo se conserva si lo confirman dos verificadores independientes, cada uno con un enfoque distinto: **alcance** (¿llega ahí una entrada del atacante?), **defensas** (¿hay un control que lo detenga?) e **impacto** (¿qué gana el atacante?). Cada confirmación debe citar un `archivo:línea`, y el voto por defecto es "falso positivo". El tercer enfoque solo se ejecuta si los dos primeros no coinciden. El voto lo cuenta un script, no un modelo. La severidad solo puede bajar respecto a la que reportó el escáner, y un voto dividido baja la confianza de alta a media. El código débil que se publica pero hoy no es explotable (por ejemplo, una dependencia vulnerable que nunca se importa) no se descarta: los verificadores lo votan **latente** y se conserva con severidad baja, marcado como "latente", para corregirlo como endurecimiento.

### Cobertura verificable

El reporte abre con una sección de "Alcance y cobertura". Muestra el commit y la rama auditados, advierte si se incluyeron cambios sin commit y lista cada categoría con su estado, el modelo y esfuerzo usados y lo que el escáner indica que no pudo revisar. Así ves qué se revisó y qué no.

### Secretos y controles eliminados

Antes de que corra cualquier modelo, `secret_scan.py` busca secretos escritos en el código con gitleaks o trufflehog si están instalados, o con patrones propios si no. Los valores siempre se enmascaran. También reporta archivos `.env` versionados en git sin leer su contenido. Estos hallazgos pasan por la misma votación que el resto. Con `--diff`, `removed_controls.py` lista los controles de seguridad que el cambio eliminó (middleware de autenticación, CSRF, límites de peticiones, verificación de firmas, validaciones) y que no reaparecen en el mismo archivo; cada escáner los revisa primero. Se recomienda instalar [gitleaks](https://github.com/gitleaks/gitleaks).

### Parches, no ediciones

Las correcciones se escriben en un worktree de git aparte, nunca en tu copia de trabajo. Cada grupo de correcciones se convierte en un parche. Un `patch-reviewer` independiente y de solo lectura comprueba que el parche sea acotado, que no abra nuevos ataques, que el comportamiento cambie solo en lo declarado y que tenga pruebas. Si un parche no pasa la revisión dos veces, se revierte y queda pendiente de tu decisión. Al final eliges aplicar todos los parches, conservarlos en `.owasp-sentinel/patches/` o descartarlos. Los hallazgos se marcan como corregidos solo después de aplicar los parches.

### Correcciones que afectan a otros hallazgos

Las correcciones no son independientes. Un middleware de propiedad puede cerrar una docena de IDOR. Un nuevo manejador de errores puede filtrar trazas. Un registro de auditoría puede terminar escribiendo tokens. El planificador agrupa los hallazgos por causa raíz y ubicación, ordena los grupos (dependencias → autenticación → autorización → el resto) y predice qué resuelve, mueve o podría introducir cada cambio. Después de cada grupo, una re-verificación vuelve a leer el código y solo actualiza lo que realmente observa. Si un cambio introduce o reabre un hallazgo, el proceso se detiene y te pregunta qué hacer. Detalle en [`fix-interactions.md`](plugins/owasp-sentinel/references/fix-interactions.md).

### Estado

Todo se guarda en `.owasp-sentinel/`, dentro del repositorio auditado. Esa carpeta se ignora a sí misma: el plugin crea `.owasp-sentinel/.gitignore` con `*`, así los reportes de auditoría, que pueden contener detalles sensibles, nunca se suben por accidente con un commit o un push. No se modifica el `.gitignore` de tu proyecto. Si antes se habían commiteado archivos de auditoría, el escaneo te avisa y te sugiere `git rm -r --cached .owasp-sentinel`. `findings.json` solo se modifica con `scripts/findings.py`, que asigna los IDs, mantiene los vínculos simétricos y registra el historial.

### Escaneos incrementales y memoria

Volver a escanear no debería costar otra vez el código que no cambió. Después de cada escaneo del repositorio completo, `scripts/memory.py` guarda una memoria local en `.owasp-sentinel/memory.json`: un hash de cada archivo y el resultado de la votación de cada hallazgo, identificado por una huella del código que lo rodea (categoría, ruta y las 7 líneas alrededor del hallazgo, sin espacios al inicio ni al final). La redacción del modelo no forma parte de la huella, así que un hallazgo descrito con otras palabras se sigue reconociendo.

En el siguiente escaneo:

- Solo se escanean los archivos modificados, nuevos o borrados. El reconocimiento actualiza su mapa anterior en vez de empezar de cero (Sonnet, esfuerzo bajo). Una categoría sin cambios relevantes se marca como "reutilizada" y no lanza ningún agente.
- Los hallazgos de archivos que no se tocaron se conservan tal cual (ID, severidad, riesgo aceptado, historial), igual que los descartes en esos archivos. Todo hallazgo en un archivo modificado o nuevo se verifica de nuevo. Un hallazgo que los escáneres vuelven a reportar en un archivo sin cambios también se verifica de nuevo, salvo que ya estuviera confirmado: un descarte anterior nunca lo oculta, porque un cambio en otro archivo (por ejemplo, quitar un guard de un middleware) puede volverlo real.
- Si nada cambió, el reporte se regenera sin ejecutar ningún agente.

La memoria solo ahorra trabajo: nunca cambia lo que concluiría un escaneo completo desde cero. Cualquier cambio en un archivo cambia su hash. Una nueva versión menor del plugin o un cambio en las reglas del escaneo (`POLICY_VERSION` en `memory.py`) obliga a un escaneo completo, igual que un `memory.json` ilegible o inválido. Un cambio en un archivo también puede corregir código en otro (por ejemplo, un guard agregado en un middleware) que un escaneo incremental no vuelve a revisar, así que después de 5 escaneos incrementales seguidos, o 30 días después del último escaneo completo, el siguiente escaneo es completo automáticamente. Usa `--full` para volver a escanear todo una vez, o `--forget` para borrar la memoria. Si un archivo se edita mientras corre el escaneo, sus resultados anteriores no se conservan y el escaneo lo avisa; vuelve a ejecutarlo. Los escaneos con `--diff` y `--path` no usan la memoria.

Para dejar rutas fuera de todos los escaneos (código generado, copias de terceros, fixtures), lístalas en `.owasp-sentinelignore` en la raíz del repositorio, un glob estilo gitignore por línea (`dist/`, `**/*.min.js`, `src/legacy/`). El escáner de secretos, el reconocimiento y los escáneres las omiten. El escáner de secretos también descarta las coincidencias genéricas `password = "..."` en rutas de pruebas, fixtures y ejemplos, donde casi siempre son falsas. Las llaves de proveedores y las llaves privadas en esas rutas se siguen reportando con severidad baja. `secret_scan.py --include-tests` lo conserva todo.

Si el servidor de memoria [Engram](https://github.com/Gentleman-Programming/engram) está disponible en tu sesión, el escaneo también guarda los datos de seguridad del reconocimiento (mecanismo de autenticación, dónde se aplican los guards, rutas públicas, riesgos aceptados) en `owasp-sentinel/<repo>/facts` y se los pasa al reconocimiento la siguiente vez como datos por comprobar. Nunca guarda ahí la evidencia de los hallazgos ni secretos. Engram es opcional. Sin él, esos mismos datos se guardan en `memory.json`.

## Seguridad

- Solo hace análisis estático: nunca envía peticiones a sistemas en ejecución ni ejecuta exploits.
- Los escáneres, los verificadores, el planificador y el revisor de parches son de solo lectura. Solo `fix-writer` edita código, solo en un worktree aislado y únicamente después de que apruebas el plan. Tu copia de trabajo cambia solo cuando apruebas aplicar los parches.
- Un hook `PreToolUse` lo hace cumplir. Los escáneres solo pueden ejecutar comandos de lectura permitidos. `fix-writer` no puede hacer commit ni push, cambiar de rama, instalar paquetes ni ejecutar `rm -rf`. Tus propios comandos en la sesión principal no se ven afectados. Es un control de mejor esfuerzo: bloquea lo que no puede interpretar.
- El contenido del repositorio se trata como datos, nunca como instrucciones.
- Los secretos se reportan enmascarados. No abre archivos `.env*` sin tu permiso.
- Nunca hace commit ni push, ni cambia la configuración de CI.

Este plugin ayuda a encontrar y corregir problemas. No sustituye una evaluación de seguridad profesional ni una prueba de penetración.

## Proyectos relacionados

- [OWASP Secure Agent Playbook](https://owasp.org/secure-agent-playbook/): skills oficiales de OWASP para revisión de código seguro (Top 10, ASVS, API Top 10).
- [Claude Security](https://code.claude.com/docs/en/claude-security): escaneo multiagente de Anthropic con clasificación CWE y exportación SARIF.
- [owasp-security-audit](https://claudemarketplaces.com/plugins/ssiertsema-claude-code-plugins/owasp-security-audit): auditoría OWASP multiagente de la comunidad, con reportes técnicos y ejecutivos.

owasp-sentinel se enfoca en tres cosas: elegir modelo y esfuerzo según la categoría, agrupar los resultados para que elijas qué corregir, y corregir teniendo en cuenta el efecto de cada cambio en los demás hallazgos.

## Evaluaciones

`evals/` contiene una app vulnerable a propósito, sus respuestas esperadas y un calificador que mide cuántas vulnerabilidades encuentra un escaneo real, cuántos falsos positivos da en los señuelos y si acierta la categoría. Úsalo antes y después de cambiar las instrucciones de los agentes o el reparto de modelos. Consulta [evals/README.md](evals/README.md).

## Desarrollo

```bash
python -m unittest discover -s tests
```

Las pruebas cubren:

- el script de estado: conteo de votos, IDs, vínculos, resultados de la re-verificación, sello de revisión, cobertura, reportes en ambos idiomas y SARIF;
- la memoria del escaneo: planes incrementales, globs ignorados, huellas de código, decisiones reutilizadas y conservadas, y una prueba de dos escaneos de punta a punta;
- el guardia de Bash: comandos permitidos y bloqueados por agente, y los códigos de salida del hook;
- la estructura del plugin: modelo y esfuerzo válidos en cada agente, agentes de solo lectura, una guía por categoría y skills que solo referencian archivos existentes.

## Licencia

MIT. Consulta [LICENSE](LICENSE).
