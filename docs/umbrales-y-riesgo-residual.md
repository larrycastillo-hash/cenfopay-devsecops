# Justificación de umbrales de bloqueo y riesgos residuales · CenfoPay

> Este documento acompaña a `security/politica-umbrales.yml`. Cada número de la
> política debe tener aquí su razón. Se evalúa en el criterio 4 de la rúbrica del proyecto.

## 1. Contexto de riesgo de la aplicación
- Tipo de datos que maneja (ficticios en el curso, pero tratados como si fueran reales): datos personales y financieros de una billetera digital: usuarios, contraseñas, cuentas, saldos, movimientos y transferencias.
- Exposición (Internet / red interna / solo laboratorio): solo laboratorio (codespace y máquinas temporales de GitHub Actions). Se analiza como si fuera a publicarse en Internet, porque ese sería su uso real.
- Marco de referencia aplicable (p. ej. PCI-DSS 6.2-6.3, Ley 8968, normativa SUGEF de TI): PCI-DSS v4.0, requisitos 6.2 (desarrollo seguro) y 6.3 (identificar y atender vulnerabilidades); Ley 8968 de Protección de la Persona frente al Tratamiento de sus Datos Personales (Costa Rica); y la normativa de gestión de TI de SUGEF para entidades financieras.

## 2. Umbrales por herramienta (estado final, semana 4)
| Herramienta | Severidad | Umbral | Modo | Por qué este número (impacto, explotabilidad, ruido, costo de bloquear) |
|------------|----------|-------:|------|--------------------------------------------------------------------------|
| semgrep | ERROR | 0 | bloquear | Semana 1: límite de tolerancia 5 (fallas heredadas). Semana 3: el código se corrigió y el límite bajó a 0; desde entonces ninguna falla grave puede entrar. Incluye las reglas propias de CenfoPay y la regla nueva `cenfopay-requests-sin-verificacion` (CWE-295). |
| zap | High | 0 | bloquear | Impacto alto; no hay ninguna. Tolerancia cero. |
| zap | Medium | 3 | bloquear | Límite de tolerancia de la semana 1. Hoy hay 1 alerta Medium (comparativo: 3 → 1); el umbral queda en 3 como techo y solo puede bajar. |
| hadolint | error | 0 | bloquear | El Dockerfile no debe tener errores de construcción insegura (semana 2: 2 → 0). |
| trivy-config | CRITICAL / HIGH | 0 / 0 | bloquear | Configuración insegura de la imagen (semana 2: 2 C + 3 H → 0). |
| trivy-so | CRITICAL / HIGH | 0 / 0 (`solo_con_correccion`) | bloquear | Toda falla del sistema operativo con parche publicado detiene el cambio. Las que no tienen arreglo no detienen (bloquear no reduce el riesgo) y se documentan como riesgo residual (riesgo 4). |
| trivy-dependencias | CRITICAL / HIGH | 0 / 0 (`solo_con_correccion`) | bloquear | Desde la semana 3 detiene. Demostró su valor: bloqueó el PR #5 por 5 CVE en las copias internas de pip, que se eliminaron de la imagen final. |
| endurecimiento | ALTA | 0 | bloquear | Verificación END-01…END-12 sobre el contenedor real. El falso positivo END-02 está registrado como excepción (sección 5). |
| bandit | HIGH | 0 | bloquear | Segundo revisor de Python desde la semana 3. Hoy: 0 HIGH (2 LOW B105, secretos de prueba ya resueltos en la semana 4). |
| gitleaks | SECRETO | 0 | bloquear | Toda contraseña encontrada es crítica. Las 8 huellas del historial se registraron en `.gitleaksignore` **después** de rotar y revocar (INC-001, sección 6). |
| registros | ALTA | 0 | bloquear | Prueba canario: si una contraseña aparece en los registros de la app, el cambio se detiene. |

**Criterios usados:** gravedad, facilidad de aprovechamiento, tasa de falsos positivos de cada regla y costo de detener el trabajo. El límite de tolerancia (ratchet) solo bajó: semgrep ERROR 5 → 0 y zap Medium 10 → 3.

**Trazabilidad:** semana 1 `tolerancia.sh 5 3` (commit `0d53267`); semana 2 PR #3; semana 3 PR #5; semana 4 PR #7. Cada cambio de política quedó en el historial de git y pasó por la compuerta.

## 3. Disparadores
| Evento | Qué corre | Por qué |
|--------|-----------|---------|
| pull_request a main | Todas las etapas activas y la compuerta, check obligatorio del ruleset `proteger-main` | Revisar cada cambio ANTES de integrarlo: si supera un umbral, el PR no se puede fusionar. En los PR, Semgrep revisa solo lo que cambió respecto a main. |
| push a main | Todas las etapas y la compuerta | Confirmar que lo integrado cumple la política y guardar la evidencia (90 días). |
| schedule semanal | El pipeline completo, cada lunes a las 3:17 a.m. de Costa Rica (`cron: "17 9 * * 1"`, UTC) | Detectar CVE nuevos aunque el código no cambie. |
| workflow_dispatch | El pipeline bajo demanda | Volver a ejecutar tras rotar un secreto del environment (guía 8.9) o para una auditoría. Riesgo: el modo auditar solo avisa; se mitiga porque main exige PR con compuerta. |

El pipeline solo tiene permiso de lectura (`contents: read`), usa acciones de terceros fijadas por SHA y los secretos del environment `laboratorio` solo los recibe la tarea DAST que lo declara.

## 4. Riesgos residuales (estado final)
| # | Riesgo | Origen | Por qué no se corrige ahora | Control compensatorio | Dueño | Revisión |
|---|--------|--------|-----------------------------|-----------------------|-------|----------|
| 1 | Sin revisión humana obligatoria (0 aprobaciones) | Ruleset `proteger-main` | Trabajo individual: GitHub no permite aprobar el PR propio | Compuerta obligatoria; lista de excepciones (bypass) vacía | Larry Castillo | Al trabajar en equipo |
| 2 | Ejecución manual en modo auditar | `workflow_dispatch` | Útil para auditorías y para la rotación del pipeline | Main protegida: solo entra código por PR con la compuerta | Larry Castillo | 30/06/2027 |
| 3 | `apt-get` presente en la imagen final (END-05) | Imagen base `python:3.13-slim-trixie` | Quitarlo exige una imagen distroless y cambiar el diagnóstico | Usuario 10001, `read_only`, `cap_drop: ALL`, `no-new-privileges` | Larry Castillo | 30/06/2027 |
| 4 | CVE del sistema operativo sin arreglo publicado | trivy-so: 229 «sin corrección» (Debian 13) | No existe parche; bloquear no reduce el riesgo | `solo_con_correccion` + corrida semanal: en cuanto haya parche, la compuerta lo exige | Larry Castillo | Cada lunes |
| 5 | MD5 para contraseñas heredadas | `auth.py:29-30` (triage fila 6) | Solo reconoce hashes viejos para migrarlos a scrypt en el primer inicio de sesión | Migración automática; silencio documentado (`# nosemgrep`, `# nosec B324`) | Larry Castillo | Cuando no queden hashes MD5 |
| 6 | Vault en modo práctica (en memoria, sin TLS) y cookie sin bandera `Secure` | `compose.vault.yml`, `COOKIE_SEGURA=false` | Es un laboratorio sin TLS | Nada persiste; en producción: Vault con almacenamiento, TLS y desbloqueo | Larry Castillo | Antes de producción |
| 7 | PostgreSQL acepta conexiones locales sin contraseña (`trust` en `pg_hba.conf`) | Imagen oficial de PostgreSQL | Es la configuración por defecto de la imagen de laboratorio | La app entra por la red (`scram-sha-256`); la prueba de rotación se forzó por la red (`PGHOST=db`) | Larry Castillo | Antes de producción |
| 8 | Secretos del pipeline escritos como archivos temporales en el runner | Paso DAST con secretos (`.secrets/compose.ci.yml`) | Compose 2.40 no admite secretos desde variables en servicios `read_only` | `.secrets/` está en `.gitignore`; el runner de GitHub es efímero y se destruye al terminar | Larry Castillo | Al actualizar Compose |

**Riesgos cerrados** (registrados en semanas anteriores): inyección de comandos y deserialización insegura (semana 3, PR #5); cabeceras de seguridad (semana 3); inyección SQL, XSS, SSTI y path traversal (semana 3, reglas propias + 9 pruebas de seguridad); Python 3.9 sin parches (semana 3, Python 3.13); tamaño de imagen END-04 (312 MB → 226 MB); credenciales de QA en el historial (semana 4, INC-001).

## 5. Excepciones aprobadas
| Herramienta | ID | Tipo | Justificación | Responsable | Vence |
|------------|----|------|---------------|-------------|-------|
| endurecimiento | END-02 | falso positivo | `GPG_KEY` es la huella de la llave PÚBLICA OpenPGP con que Python firma su código; el script la marca solo porque el nombre contiene «KEY». Registrada en `security/politica-umbrales.yml`. | Larry Castillo | 31/12/2026 |
| gitleaks | 8 huellas | atendidas (INC-001) + 2 falsos positivos | 6 credenciales del historial ya rotadas/revocadas y 2 `generic-api-key` que son la misma huella pública de `GPG_KEY` citada en `docs/inventario-imagen.md`. Registradas en `.gitleaksignore` con `registrar-huellas.sh`. | Larry Castillo | Revisión en cada auditoría |

**Nota:** la guía (anexo B) espera la excepción `useless-inner-function`. `semana.sh 3` no la registró y Semgrep (`p/python`) sobre el código corregido da 0 hallazgos, así que no se agregó una excepción innecesaria.

## 6. Incidente INC-001 · Credenciales en el historial de git
| Campo | Detalle |
|-------|---------|
| Qué se filtró | Token de integración y contraseña de base de datos de QA (`despliegue/credenciales-qa.env`), `DB_PASSWORD` y `SECRET_KEY` de Flask (`app/Dockerfile:22-23`) y `SECRET_KEY` y token de integración (`app/cenfopay/config.py:10,13`). Todos datos ficticios de laboratorio. |
| Desde cuándo | 12/11/2026: commit `e31dd2c` «Agregar configuración de despliegue a QA» (equipo anterior); `0f36ef8` «Initial commit» (Dockerfile y config.py). El commit `a227082` «Eliminar archivo de credenciales» lo «borró», pero sigue en el historial. |
| Cómo se detectó | Gitleaks sobre todo el historial (`bash scripts/escanear-local.sh secretos`): 8 hallazgos CRITICA (6 reales + 2 falsos positivos). |
| 1. Revocar | `revocar-accesos.sh`: lease dinámico revocado (el usuario desaparece de PostgreSQL), `secret_id` viejo destruido, versión 1 de la SECRET_KEY destruida. En un sistema real: desactivar el token en el proveedor. |
| 2. Rotar | `rotar-secreto.sh`: Vault cambió la contraseña de `cenfopay_app`; PostgreSQL rechazó la anterior, aceptó la nueva y CenfoPay respondió HTTP 200 sin reiniciar. SECRET_KEY nueva en `.env` y en KV v2. |
| 3. Investigar | Repositorio de práctica con datos ficticios: sin evidencia de uso. En producción: revisar registros de acceso de la base de datos y del proveedor del token. |
| 4. Limpiar | `config.py`, `Dockerfile` y `secretos.py` ya no contienen secretos: llegan como archivos (`/run/secrets`), desde el environment `laboratorio` y desde Vault. No se reescribió el historial (no es obligatorio y no reemplaza la revocación). |
| 5. Prevenir | Hook pre-commit de Gitleaks (probado: bloqueó un token falso), etapa Gitleaks en el pipeline (umbral 0) y prueba canario de registros. |
| Registro | 8 huellas en `.gitleaksignore` (hallazgos pendientes: 0). Evidencias: `reportes/evidencia-rotacion-*.txt` y `reportes/evidencia-revocacion-*.txt`. |
