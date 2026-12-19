# soc-python-toolkit

[![CI](https://github.com/noraem2/soc-python-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/noraem2/soc-python-toolkit/actions/workflows/ci.yml)

Herramientas de línea de comandos en Python para el triaje SOC: detectan fuerza bruta SSH en `auth.log`, generan informes, comprueban indicadores de compromiso y consultan agentes de Wazuh.

Se puede probar entero sin conexión, sin claves y sin servidor.

## Módulos

| Comando | Módulo | Qué hace |
|---|---|---|
| `soc-analyze` | `log_analyzer.py` | Detecta fuerza bruta SSH (MITRE ATT&CK [T1110](https://attack.mitre.org/techniques/T1110/)) y la correlaciona con logins correctos. Exporta JSON y Markdown |
| `soc-report` | `report_builder.py` | Convierte el JSON en un informe HTML autónomo |
| `soc-generate` | `log_generator.py` | Genera un `auth.log` sintético con IPs reservadas para documentación |
| `soc-ioc` | `ioc_hash_checker.py` | Calcula SHA-256 y MD5; consulta VirusTotal y AbuseIPDB si hay clave |
| `soc-watchdog` | `daemon_watchdog.py` | Comprueba demonios `systemd` sin usar una shell |
| `soc-wazuh` | `wazuh_api_check.py` | Lista agentes con la API de Wazuh 5.0, o con datos simulados |

## Flujo

```mermaid
flowchart LR
    G[soc-generate] --> L[(auth.log)]
    L --> A[soc-analyze]
    A --> J[JSON]
    A --> M[Markdown]
    J --> R[soc-report]
    R --> H[Informe HTML]
    H --> T{Triaje}
    I[soc-ioc] --> T
    W[soc-wazuh] --> T
    D[soc-watchdog] --> T
```

## Severidades

| Severidad | Condición, por IP |
|---|---|
| `CRITICAL` | Alcanza el umbral de fuerza bruta y después consigue entrar |
| `HIGH` | Alcanza el umbral: 5 fallos en 10 minutos por defecto |
| `MEDIUM` | Al menos 3 fallos, sin alcanzar el umbral |

## Instalación

Requiere Python 3.12 o posterior.

```bash
git clone https://github.com/noraem2/soc-python-toolkit.git
cd soc-python-toolkit
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso sin conexión

```bash
soc-analyze sample_data/auth.log --json informe.json --markdown informe.md
soc-report informe.json -o informe.html
soc-ioc sample_data/auth.log --offline
soc-wazuh --mock --status active
soc-watchdog ssh cron
pytest
```

Con Docker, que se ejecuta con un usuario sin privilegios:

```bash
docker build -t soc-python-toolkit .
docker run --rm --network none soc-python-toolkit
```

`soc-watchdog` necesita `systemd`, así que debe ejecutarse en el equipo y no en el contenedor.

## Salida real

Ejecutado en Ubuntu con Python 3.14.4 sobre los datos sintéticos del repositorio:

```console
$ soc-analyze sample_data/auth.log --year 2026
65 líneas | 44 fallidos | 21 correctos | 19 IPs | 0 no válidas
[CRITICAL] 203.0.113.45    T1110  Login correcto de 'deploy' tras fuerza bruta
[HIGH    ] 198.51.100.23   T1110  Fuerza bruta: 25 fallos en 10 min
[MEDIUM  ] 198.51.100.77   T1110  4 fallos sin llegar al umbral de fuerza bruta

$ soc-watchdog
ssh                  not-found  no instalado
cron                 active     running
docker               not-found  no instalado

$ soc-watchdog "cron;ls"
Error: nombre de servicio no válido: 'cron;ls'

$ soc-wazuh --mock --status active
[SIMULADO] datos de ejemplo, no proceden de un servidor
001   web-01               192.0.2.11       active
002   db-01                192.0.2.12       active
2 agentes
```

Contra la API real de Wazuh 5.0.0, con la IP redactada:

```console
$ soc-wazuh --status active
001   lab-endpoint         [REDACTADA]      active
1 agentes
```

Informes de ejemplo: [Markdown](sample_data/example_report.md), [JSON](sample_data/example_report.json) y [HTML](sample_data/example_report.html) (descárgalo para verlo en el navegador).

## Consultas en línea (opcional)

Copia `.env.example` como `.env` y rellena solo lo que vayas a usar.

```bash
soc-ioc archivo.bin --ip 8.8.8.8
soc-wazuh --status active --status disconnected
```

- A VirusTotal solo se envía el hash, nunca el archivo. Que no conozca un hash no significa que el archivo sea seguro.
- Las IPs privadas o reservadas no se envían a AbuseIPDB.
- El cliente de Wazuh está validado contra un servidor Wazuh 5.0.0 real, en un [laboratorio propio](https://github.com/noraem2/mini-soc-wazuh-docker) con un agente: autenticación JWT y certificado comprobado con su CA. Las pruebas automáticas usan respuestas simuladas.

| Código de salida | Significado |
|---|---|
| `0` | Ejecución correcta. `soc-analyze` también devuelve `0` cuando hay alertas |
| `1` | `soc-ioc` encontró algo malicioso, o `soc-watchdog` un servicio que no está activo |
| `2` | Error de argumentos, de archivo, de configuración o de consulta |

## Playbook de triaje

1. Ejecuta `soc-analyze` y atiende primero las alertas `CRITICAL`.
2. Conserva una copia del log original y anota su SHA-256 con `soc-ioc --offline`.
3. Confirma con el titular de la cuenta si el login fue suyo.
4. Si no lo fue, aísla el equipo y bloquea la IP de origen.
5. Cierra las sesiones de la cuenta y rota contraseña y claves SSH.
6. Busca persistencia: `authorized_keys`, `cron`, usuarios y servicios nuevos.
7. Comprueba en Wazuh si otros agentes han visto la misma IP.
8. Documenta la cronología, las medidas tomadas y la causa, y cierra el caso.

## Seguridad

- Analiza solo logs y sistemas propios o para los que tengas autorización.
- `.env` está excluido de git y de la imagen Docker. No subas claves ni logs reales.
- El texto de los logs lo controla el atacante: se escapa en HTML y Markdown y se limpian los caracteres de control.
- Las conexiones a Wazuh exigen HTTPS y validan el certificado; para una CA propia usa `WAZUH_CA_CERT`.

## Limitaciones

- La detección es por IP: no agrupa ataques distribuidos desde muchas direcciones.
- Varios usuarios tras la misma IP pueden provocar falsos positivos.
- Syslog clásico no guarda el año; se deduce de la fecha actual o se indica con `--year`.

## Licencia

[MIT](LICENSE) © 2026 Nora El Moussaoui
