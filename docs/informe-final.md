# Informe final · Pipeline DevSecOps de CenfoPay

**Estudiante:** Larry Castillo Camacho · **Curso:** CIB-665 Automatización y DevSecOps · **Profesor:** Carlos Cantero Granados
**Repositorio:** https://github.com/larrycastillo-hash/cenfopay-devsecops

## 1. Resumen ejecutivo
Durante cuatro semanas se construyó, sobre la billetera ficticia CenfoPay, un pipeline de GitHub Actions con revisión de código (Semgrep y Bandit), prueba dinámica (OWASP ZAP), análisis de la imagen Docker (Hadolint, Trivy y SBOM), verificación de endurecimiento, búsqueda de secretos en todo el historial (Gitleaks) y una compuerta que aplica una política de umbrales en modo bloquear. Los hallazgos pasaron de **14 035 a 237 (≈ 98 % menos)**; los que quedan son, en su mayoría, CVE del sistema operativo sin arreglo publicado. Las contraseñas salieron del código y se entregan como archivos, desde el environment `laboratorio` de GitHub y desde HashiCorp Vault, con **rotación y revocación demostradas** sin mostrar valores. La corrida final de main (#25) y la corrida manual posterior a rotar un secreto del pipeline (#26) quedaron en verde.

## 2. Arquitectura del pipeline
- Archivo: `.github/workflows/devsecops.yml`; semana activa en `proyecto.yml` (semana 4, Python 3.13).
- Etapas: semana activa → construcción y pruebas (20 pruebas, 9 de seguridad) → SAST (Semgrep con reglas generales y propias + Bandit), contenedor (Hadolint, Trivy SO/librerías/configuración, SBOM CycloneDX) y secretos (Gitleaks, historial completo) → DAST con los secretos del environment `laboratorio` y prueba canario de registros → compuerta de seguridad.
- Disparadores: `pull_request` y `push` a main, `schedule` semanal (lunes 3:17 a.m. de Costa Rica) y `workflow_dispatch`.
- Controles del propio pipeline: `permissions: contents: read`, acciones fijadas por SHA, rama main protegida por el ruleset `proteger-main` con «Compuerta de seguridad» obligatoria.
- Historial por PR: #2 (semana 1), #3 (semana 2), #4 (bitácora), #5 y #6 (semana 3), #7 (semana 4).

## 3. Comparativo antes vs. después
| Medida | Antes | Después |
|---|---:|---:|
| Hallazgos totales | 14 035 | 237 |
| Corregidos | — | 13 853 |
| Nuevos | — | 55 (CVE de Debian 13 sin arreglo y alertas informativas de ZAP; ninguna regresión del código) |
| Persistentes | — | 182 (riesgo residual documentado) |
| Semgrep ERROR | 11 | 0 |
| Trivy SO CRITICAL / HIGH | 235 / 2 603 | 0 / 0 con arreglo |
| Gitleaks | 6 | 0 pendientes |

Detalle completo en `docs/comparativo.md`.

## 4. Imagen y revisión de código
- **Imagen (semana 2):** construcción en dos etapas, base slim fijada por digest, usuario 10001, sin herramientas innecesarias, `HEALTHCHECK`, gunicorn y ejecución endurecida (`read_only`, `cap_drop: ALL`, `no-new-privileges`). 5 fallas priorizadas con CVSS, EPSS y KEV (`docs/inventario-imagen.md`).
- **Semana 3:** Python 3.13 (`python:3.13-slim-trixie@sha256:7249d558…`), imagen de 226 MB y pip eliminado de la imagen final tras bloquear la compuerta por 5 CVE en sus librerías internas.
- **Código:** regla propia `cenfopay-requests-sin-verificacion` (CWE-295, 7/7), correcciones de inyección SQL, comandos, plantillas, YAML, rutas, MD5 y cabeceras, comprobadas con 9 pruebas de seguridad; triage de 11 avisos (6 VP · 3 FP · 2 RA) en `docs/triage-hallazgos.md`.

## 5. Gestión y rotación de secretos
- **INC-001:** Gitleaks encontró 6 credenciales en el historial (commit `e31dd2c` y el commit inicial). Se atendió en el orden revocar → rotar → investigar → limpiar → prevenir (`docs/umbrales-y-riesgo-residual.md`, sección 6).
- **Entrega:** `docker inspect` solo muestra `DB_PASSWORD_FILE` y `SECRET_KEY_FILE`; los valores llegan en `/run/secrets`. En GitHub, 4 secretos en el environment `laboratorio`. En el codespace, la app obtiene sus credenciales de Vault con AppRole.
- **Rotación:** `rotar-secreto.sh` cambió la contraseña de la base de datos; PostgreSQL rechazó la anterior, aceptó la nueva y CenfoPay respondió HTTP 200 sin reiniciar; la SECRET_KEY pasó a la versión 2.
- **Revocación:** `revocar-accesos.sh` revocó la credencial dinámica (el usuario desapareció de PostgreSQL), destruyó el `secret_id` viejo y la versión 1 de la SECRET_KEY.
- **Prevención:** hook pre-commit de Gitleaks (bloqueó un token falso), Gitleaks en el pipeline y prueba canario de registros. Se cambió `DB_PASSWORD` en el environment y la corrida manual #26 pasó.
- **Hallazgos técnicos:** Compose 2.40 no admite secretos desde variables en servicios `read_only` (se entregaron como archivos); la prueba de rotación daba un falso fallo por la regla `trust` de `pg_hba.conf` (se forzó la conexión por la red con `PGHOST=db`).

## 6. Umbrales y riesgos residuales
Política final en modo bloquear: semgrep ERROR 0, zap High 0 y Medium 3, hadolint 0, trivy 0 (solo con corrección), endurecimiento 0, bandit HIGH 0, gitleaks 0 y registros 0. Excepciones: END-02 (falso positivo, vence 31/12/2026) y 8 huellas de Gitleaks atendidas. Ocho riesgos residuales con dueño y fecha en `docs/umbrales-y-riesgo-residual.md`.

## 7. Uso ético de datos y de la IA
Solo se usaron datos y credenciales ficticias del laboratorio, en el codespace y en el repositorio de práctica. Ninguna contraseña se compartió con la IA ni aparece completa en las evidencias. La IA (Claude) se usó como tutor; cada aporte y su verificación están en `docs/bitacora-ia.md` (33 entradas y reflexión final).

## 8. Conclusiones y lecciones aprendidas
1. La compuerta funciona solo si sus números están justificados y bajan con el tiempo (5 → 0 en Semgrep).
2. Ninguna herramienta basta sola: las reglas generales no vieron la inyección SQL y las propias no vieron la inyección de comandos.
3. Las herramientas buscan patrones, no contexto: END-02 y Gitleaks marcaron una llave pública. Silenciar exige justificación, responsable y vencimiento.
4. Corregir de raíz es mejor que aceptar: quitar pip eliminó 5 CVE y redujo la superficie de ataque.
5. Borrar un secreto no lo revoca; el orden correcto es revocar, rotar, investigar, limpiar y prevenir.
6. Hay que verificar también las pruebas: la rotación parecía fallar por la configuración de PostgreSQL, no por Vault.

## Anexos
- Corrida final de main: https://github.com/larrycastillo-hash/cenfopay-devsecops/actions (#25 merge del PR #7 y #26 corrida manual), con 6 artefactos `evidencia-seguridad`.
- Evidencias de rotación y revocación (`reportes/evidencia-rotacion-*.txt`, `reportes/evidencia-revocacion-*.txt`), copiadas en el informe PDF.
- Capturas en el anexo del informe PDF.
