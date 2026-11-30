# owasp-sentinel

[English](README.md)

Plugin de Claude Code que audita tu código contra el **OWASP Top 10:2025** con agentes en paralelo, cada uno especializado en una categoría. Verifica cada hallazgo, agrupa los resultados por categoría para que elijas qué corregir y corrige considerando cómo cada cambio afecta a los demás hallazgos.

Te responde en **español o inglés**, y puedes cambiar de idioma en cualquier momento.

## Instalación

```text
/plugin marketplace add CesarReyesB/owasp-sentinel
/plugin install owasp-sentinel@owasp-sentinel
```

Requiere Python 3.9 o superior en el `PATH` (solo usa la biblioteca estándar).

## Comandos

| Comando | Qué hace |
| --- | --- |
| `/owasp-sentinel:owasp-scan [A01,A05] [--diff <ref>] [--path <dir>]` | Mapea el repositorio, muestra el plan de costo (modelo y esfuerzo por agente), ejecuta un escáner por categoría en paralelo, verifica los hallazgos y los muestra agrupados por categoría. |
| `/owasp-sentinel:owasp-fix <A01 \| A05-001,A05-003 \| critical>` | Planifica las correcciones con su impacto entre hallazgos, las aplica grupo por grupo con pruebas de regresión y revisa qué resolvió, movió o introdujo cada cambio. |
| `/owasp-sentinel:owasp-report [A01 \| all \| accept <id> <motivo>]` | Muestra los hallazgos actuales, regenera `report.md` y `report.sarif`, y registra los riesgos aceptados. |
| `/owasp-sentinel:owasp-lang <en\|es>` | Define el idioma de la conversación y de los reportes. |

## Cómo funciona

```text
owasp-scan
  findings.py stamp ─► commit, rama y cambios sin commit auditados
  recon-mapper (sonnet/medium) ─► recon.md
  category-scanner × N en paralelo (modelo/esfuerzo por categoría) ─► raw/<cat>.json + cobertura
  finding-verifier × 2 enfoques por lote (+1 si hay empate) ─► votes/
  findings.py tally (2 de 3) + merge ─► findings.json
  findings.py report ─► report.md + report.sarif, agrupados por categoría

owasp-fix
  impact-planner (opus/high) ─► grupos ordenados + efectos previstos
  por cada grupo:
    fix-writer (modelo según complejidad) ─► código + pruebas de regresión
    finding-verifier recheck ─► fixed / resolved-by / moved / introduced
    findings.py update ─► estado y reporte actualizados
```

### Modelo y esfuerzo según la tarea

Cada agente usa el modelo y el esfuerzo que su tarea necesita; el modelo más potente no se usa para todo. Por ejemplo, Opus con esfuerzo alto analiza el control de acceso y el diseño inseguro, que exigen razonar sobre la intención del código entre varios archivos. Haiku lee manifiestos y la salida de las herramientas de auditoría para la cadena de suministro. Sonnet cubre las categorías basadas en patrones. La tabla completa y las reglas de escalamiento están en [`model-routing.md`](plugins/owasp-sentinel/references/model-routing.md). Antes de escanear ves el plan y puedes cambiarlo.

### Verificación por votación

Un hallazgo solo se conserva si lo confirman dos verificadores independientes, cada uno con un enfoque distinto: **alcance** (¿llega ahí una entrada del atacante?), **defensas** (¿hay un control que lo detenga?) e **impacto** (¿qué gana el atacante?). Cada confirmación debe citar un `archivo:línea`, y el voto por defecto es "falso positivo". El tercer enfoque solo se ejecuta si los dos primeros no coinciden. El voto lo cuenta un script, no un modelo. La severidad solo puede bajar respecto a la que reportó el escáner, y un voto dividido baja la confianza de alta a media.

### Cobertura verificable

El reporte abre con una sección de "Alcance y cobertura". Muestra el commit y la rama auditados, advierte si se incluyeron cambios sin commit y lista cada categoría con su estado, el modelo y esfuerzo usados y lo que el escáner indica que no pudo revisar. Así ves qué se revisó y qué no.

### Correcciones que afectan a otros hallazgos

Las correcciones no son independientes. Un middleware de propiedad puede cerrar una docena de IDOR. Un nuevo manejador de errores puede filtrar trazas. Un registro de auditoría puede terminar escribiendo tokens. El planificador agrupa los hallazgos por causa raíz y ubicación, ordena los grupos (dependencias → autenticación → autorización → el resto) y predice qué resuelve, mueve o podría introducir cada cambio. Después de cada grupo, una re-verificación vuelve a leer el código y solo actualiza lo que realmente observa. Si un cambio introduce o reabre un hallazgo, el proceso se detiene y te pregunta qué hacer. Detalle en [`fix-interactions.md`](plugins/owasp-sentinel/references/fix-interactions.md).

### Estado

Todo se guarda en `.owasp-sentinel/`, dentro del repositorio auditado. Esa carpeta se ignora a sí misma: el plugin crea `.owasp-sentinel/.gitignore` con `*`, así los reportes de auditoría, que pueden contener detalles sensibles, nunca se suben por accidente con un commit o un push. No se modifica el `.gitignore` de tu proyecto. Si antes se habían commiteado archivos de auditoría, el escaneo te avisa y te sugiere `git rm -r --cached .owasp-sentinel`. `findings.json` solo se modifica con `scripts/findings.py`, que asigna los IDs, mantiene los vínculos simétricos y registra el historial.

## Seguridad

- Solo hace análisis estático: nunca envía peticiones a sistemas en ejecución ni ejecuta exploits.
- El escáner, el verificador y el planificador son de solo lectura. Solo `fix-writer` edita código, y únicamente después de que apruebas el plan.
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

## Desarrollo

```bash
python -m unittest discover -s tests
```

Las pruebas cubren:

- el script de estado: conteo de votos, IDs, vínculos, resultados de la re-verificación, sello de revisión, cobertura, reportes en ambos idiomas y SARIF;
- el guardia de Bash: comandos permitidos y bloqueados por agente, y los códigos de salida del hook;
- la estructura del plugin: modelo y esfuerzo válidos en cada agente, agentes de solo lectura, una guía por categoría y skills que solo referencian archivos existentes.

## Licencia

MIT. Consulta [LICENSE](LICENSE).
