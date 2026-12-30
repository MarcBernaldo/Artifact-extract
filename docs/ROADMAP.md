# Plan de ruta

Rama `v0.2-evidence-integrity`, sin fusionar con `main`. Los códigos remiten a [AUDITORIA.md](AUDITORIA.md).

**Criterio:** primero lo que hace falta en casi cualquier investigación y está en el triaje de KAPE o UAC; después, los productos concretos. Nada se pierde sin una línea en el manifiesto.

## Hecho

| Versión | Qué |
|---|---|
| 0.2 a 0.4 | Integridad, orden de recogida, VSS como origen, salida que lee Artifact Engine |
| 0.5 | Catálogo YAML |
| 0.6 | macOS y FreeBSD |
| 0.7 | Persistencia y procesos de Linux, acceso remoto y exfiltración, `$J`, captura en vivo de Windows, `/tmp` y demás esenciales |

## Siguiente

**Antes de nada:** el trabajo `linux-real-run` de la CI falla (código 2) al comprobar la recogida `full` como root en Ubuntu. Sin privilegios no se reproduce. Desde el último commit, la anotación de la CI dice qué orden falla.

1. Validar en máquinas reales y comparar con KAPE y UAC ([TESTING.md](TESTING.md)).
2. Integridad de Linux: paquetes modificados, capabilities, ficheros inmutables.
3. Por rol: web y contenedores en Linux; IIS, Exchange, SQL Server, DNS y DHCP en Windows.
4. ESXi, cuando haya un informe de la sonda ([TESTING_ESXI.md](TESTING_ESXI.md)).
5. Más herramientas concretas: RMM, antivirus, nubes.
6. 1.0: firma del script y publicación de versiones.

## Pendiente en Artifact Engine

- Incorporar los perfiles de [`contrib/artifact-engine`](../contrib/artifact-engine).
- Leer la captura en vivo de Windows, el manifiesto y `hash_executables.sha256` (hoy solo MD5 y SHA-1).
- Parsers para los ficheros de acceso remoto.
