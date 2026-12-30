# Auditoría de Artifact-extract

Revisión de `artifact-extract.ps1`, `artifact-extract.sh`, los tests y la documentación en el commit `231eafc` (versión 0.1.0). La salida se contrastó con lo que lee Artifact-Engine en `cea8f77`, y la cobertura, con UAC 3.5.0 (`04c24b9`) y KapeFiles (`62b43d7`).

El plan para resolver todo esto está en [ROADMAP.md](ROADMAP.md), que indica qué versiones están ya hechas. Es una foto de la 0.1: casi todo está ya resuelto.

## 1. Conclusión

La base es buena: manifiesto por acción, degradación controlada, lectura raw de NTFS y un proceso de desarrollo bien pensado. Los problemas graves se concentran en tres puntos.

El primero es que **hay caminos en los que se pierde evidencia sin que nadie se entere**, y uno de ellos termina borrando la carpeta de trabajo. El segundo es que **la recogida de Linux no entra en Artifact-Engine**, aunque el README dice que se ingiere sin modificaciones. El tercero es que **el orden de recogida va al revés**: disco antes que volátil, y un snapshot nuevo antes de leer los históricos.

## 2. Cómo leer los hallazgos

Cada hallazgo indica en qué se apoya:

- **Reproducido**: ejecutado de forma aislada con ficheros sintéticos y, cuando procede, con las funciones reales del script.
- **Código**: se deduce de leer el código. No se ha ejecutado.
- **Por validar**: depende del comportamiento del sistema operativo y hay que confirmarlo en una VM.

No se ha ejecutado el colector completo en ninguna máquina. Tampoco se han ejecutado `tests/Test-NtfsReader.ps1` ni pruebas del script de Linux, así que **ningún hallazgo de Linux está reproducido**, salvo C-01, que se comprobó desde el lado de Artifact-Engine.

Las referencias `ps1:` y `sh:` son líneas de `artifact-extract.ps1` y `artifact-extract.sh`.

## 3. Críticos

### C-01. Artifact-Engine no reconoce la recogida de Linux

**Reproducido** con el detector real y un árbol sintético · `sh:81-90`, `sh:256-332`

El único perfil de Linux de Artifact-Engine exige un fichero `uac.log`. Con el layout actual, el detector responde "no machines detected". Al añadir ese fichero, la máquina aparece.

Hay una segunda capa: los parsers de `live_response/` buscan los nombres exactos de UAC. El script genera `network/connections.txt`, y el parser lee `ss_-tanp.txt`. Lo mismo ocurre con procesos, firewall, servicios, timers, paquetes y sesiones. De las capturas en vivo solo coinciden `last.txt`, `lastb.txt` y `lsmod.txt`.

**Arreglo:** perfil propio en Artifact-Engine que detecte `collection_manifest.ndjson` junto a `[root]/`, y adoptar los nombres de UAC en `live_response/`. No conviene generar un `uac.log` falso, porque atribuiría la adquisición a otra herramienta.

### C-02. El zip de reserva omite los ficheros ocultos y después se borra el original

**Reproducido** · `ps1:1049-1067`

`Compress-Archive` ignora los ficheros ocultos, y la copia conserva ese atributo. `NTUSER.DAT`, `UsrClass.dat` y sus logs son ocultos: no entran en el zip, el resultado se da por bueno y se elimina la carpeta de trabajo.

No afecta solo a sistemas antiguos sin `tar.exe`. En PowerShell 5.1, cualquier aviso de `tar` por stderr lanza una excepción y activa este camino (ver C-03). Además, `Compress-Archive` tiene un límite de 2 GB por fichero, que un `$MFT` puede superar.

**Ampliación:** al implementar el arreglo se comprobó que `tar.exe` se cierra con una violación de acceso ante nombres cirílicos, japoneses o con emoji, y deja un zip corrupto. Con `ñ` o tildes no falla, pero guarda el nombre mal codificado. Un solo fichero así en un perfil activaba este camino, de modo que el fallo era más probable de lo estimado.

**Arreglo:** retirar `tar.exe`, usar solo `System.IO.Compression` y comparar las entradas del archivo con el manifiesto antes de borrar nada.

### C-03. En PowerShell 5.1 el estado de los comandos nativos depende de una carrera

**Reproducido** · `ps1:25`, `ps1:159-186` y todas las llamadas `2>&1 | Out-Null`

Con `$ErrorActionPreference = 'Stop'`, la primera línea que un binario escribe por stderr se convierte en excepción, y PowerShell puede matar el proceso antes de que termine. Se ejecutó tres veces el mismo `wevtutil epl` contra un canal inexistente: dos veces devolvió 15007 (`degraded`) y una, -1 (`error`). PowerShell 7 dio 15007 las tres.

Afecta a `reg`, `wevtutil`, `esentutl` y `tar`. El manifiesto no es reproducible, y un aviso inocuo puede cortar una exportación.

**Arreglo:** una única función `Invoke-Native` que ejecute el proceso, capture stdout y stderr por separado, espere con timeout y decida solo por el código de salida.

### C-04. Un subdirectorio denegado hace desaparecer el árbol entero

**Reproducido** · `ps1:324-328`, usado en `ps1:330-336` y `ps1:598-608`

`EnumerateFiles` con `AllDirectories` lanza una excepción en el primer directorio inaccesible, y el `catch` devuelve una lista vacía. Con dos carpetas y una denegada, devolvió 0 ficheros en lugar de 1. El manifiesto no recoge nada.

Por aquí pasan el historial de los navegadores, la timeline, BITS, el repositorio WMI y los event logs históricos.

**Arreglo:** recorrido propio, directorio a directorio, que registre cada carpeta inaccesible y continúe.

### C-05. En Constrained Language Mode el script muere al arrancar

**Reproducido** en la cabecera del script · `ps1:55-65`

Con WDAC o AppLocker en modo restringido, `[Stopwatch]::StartNew()` está prohibido y la ejecución termina antes de crear el manifiesto. Contradice la promesa de degradar sin abortar, y sucede justo en los entornos mejor protegidos.

**Arreglo:** comprobar `$ExecutionContext.SessionState.LanguageMode` en la primera línea y explicar qué hacer. A medio plazo, firmar el script: si la política lo autoriza, se ejecuta en modo completo.

### C-06. El archivo de Linux puede quedar legible para cualquier usuario

**Código** · `sh:86`, `sh:203`, `sh:348`

No hay `umask`. Con el valor habitual (022), el `.tar.gz` se crea con permisos 644 y contiene `/etc/shadow`. En un servidor compartido, o con el atacante aún dentro con una cuenta sin privilegios, equivale a regalarle los hashes.

En Windows el riesgo es análogo: el zip, con SAM y SECURITY, hereda los permisos de la carpeta de destino.

**Arreglo:** `umask 077` al inicio, y en Windows una ACL explícita para Administradores y SYSTEM.

### C-07. La ejecución por defecto puede no traer ningún log de autenticación

**Código** · `sh:206-212`, `sh:249-252`

El modo por defecto es solo disco con perfil `quick`, que excluye el journal binario. En distribuciones que solo usan journald no existe `auth.log`, así que la recogida sale limpia y sin un solo inicio de sesión SSH. No se emite ningún aviso.

**Arreglo:** recoger el journal siempre, con un límite de tamaño, y registrar en el manifiesto lo que quede fuera.

## 4. Altos

### Orden y adquisición

**A-01. `reg save` se ejecuta antes que VSS** · Código · `ps1:673-685`, `ps1:320`
`reg save` escribe un hive nuevo y compactado, por lo que se pierden las celdas borradas. Como la copia desde el snapshot no sobrescribe, los hives quedan acompañados de `.LOG1/.LOG2` de otro origen. Debe ser al revés: VSS primero y `reg save` como reserva.

**A-02. El disco va antes que lo volátil** · Código · `ps1:1152-1153`, `sh:410-411`
Copiar gigabytes antes de listar procesos y conexiones altera justo lo que se pierde al reiniciar. Además, sin opciones no se recoge nada volátil.

**A-03. `-Vss` lee los históricos al final** · Código, efecto por validar · `ps1:793`, `ps1:866-875`
Antes se ha creado un snapshot y se han escrito datos en `C:`. Si el almacenamiento de shadow copies está al límite, Windows elimina las más antiguas, que son las que se buscan. Hay que inventariarlas y copiarlas primero.

**A-04. Se copian bases SQLite sin su WAL** · Código · `ps1:843-848`
Faltan `places.sqlite-wal`, `ActivitiesCache.db-wal` y `History-journal`. Lo más reciente suele estar ahí, y Artifact-Engine ya sabe aplicarlo si lo recibe.

**A-05. Se copian bases ESE sin sus logs, y SUM desde el volumen vivo** · Código, efecto por validar · `ps1:829-831`, `ps1:847`, `ps1:773`
SRUM, WebCache y BITS van sin sus ficheros de transacciones. Las bases de SUM se copian en vivo mientras el servicio las tiene abiertas. Todo debería salir del snapshot, con la carpeta completa.

**A-06. No se recoge el índice de búsqueda de Windows 11** · Código · `ps1:855`
Solo se busca `Windows.edb`. Windows 11 usa `Windows.db`, que Artifact-Engine admite.

**A-07. Un `$MFT` muy fragmentado no se extrae** · Reproducido en parte · `ps1:413-458`, `ps1:508-512`
No se sigue `$ATTRIBUTE_LIST`. Si los data runs no caben en el registro base, el paso falla. Se declara como error, lo cual es correcto, pero se pierde el artefacto en los servidores grandes y antiguos.

**A-08. Solo existe `C:`** · Código · `ps1:275`, `ps1:549`, `ps1:762`, `ps1:833`
La letra está fija. Se pierden los perfiles movidos a otro volumen, los discos de datos y los sistemas instalados en otra unidad.

### Robustez

**A-09. Un FIFO o un dispositivo pueden bloquear la recogida de Linux** · Código · `sh:158`
`copy_artifact` comprueba con `-e`, no con `-f`. Un FIFO llamado `.bash_history` deja `cp` esperando para siempre, y un enlace a `/dev/zero` llena el disco. Los árboles no están afectados, porque usan `find -type f`.

**A-10. Ningún paso tiene límite de tiempo** · Código · ambos scripts
Un NFS caído, `lsof`, `docker ps` o una consulta WMI bloqueada detienen todo sin sellar.

**A-11. No se comprueba el espacio libre y se escribe en el disco de origen** · Código · `ps1:81-84`, `sh:53-57`
El destino por defecto está junto al script, así que se sobrescribe espacio no asignado. Durante la compresión conviven la carpeta y el archivo.

**A-12. Una interrupción deja la recogida sin sellar** · Código · `sh:374-425`, `ps1:1151-1188`
No hay `trap` en Linux y, en Windows, el sellado no está en un `finally`. Un Ctrl+C o un corte de la sesión SSH dejan una carpeta sin sello. El snapshot propio de Windows sí se elimina en un `finally` (`ps1:861`), pero queda huérfano si alguien mata el proceso, por ejemplo el EDR.

**A-13. Se borra la carpeta sin verificar el archivo** · Código · `ps1:1065-1067`, `sh:364-367`
Basta con que el archivo exista. Falta comprobar que se puede leer y que contiene todas las entradas del manifiesto.

**A-14. `lastlog` puede disparar tamaño y tiempo** · Código, por validar · `sh:211`, `sh:162-166`
Es un fichero disperso. Con UID muy altos, habituales al integrar con un directorio, su tamaño aparente llega a cientos de gigabytes, y el hash lo lee entero.

**A-15. El entorno del host se acepta tal cual** · Código · `sh:73-79` y siguientes
No se fijan `PATH` ni `LC_ALL`, ni se limpian `LD_PRELOAD` y `LD_LIBRARY_PATH`. No resuelve un rootkit, pero cierra la manipulación más barata y evita salidas traducidas.

### Integración y trazabilidad

**A-16. En Windows, la salida volátil no la lee nadie y el host sale con la fecha pegada** · Reproducido (nombre), código (lectura) · `ps1:85`, `ps1:883`
Artifact-Engine solo lee estado vivo en formato Velociraptor. Además extrae el nombre con el patrón `_kape`, así que la máquina se llama `HOST01_windows_20260730T100000Z`. Eso rompe la correlación entre equipos.

**A-17. Se pierden las fechas del origen** · Reproducido · `ps1:247`, `ps1:312`, `sh:162`
La copia conserva la modificación, pero no la creación ni el acceso, y el manifiesto no las anota. En Windows lo compensa el `$MFT`. En Linux no hay bodyfile, así que **no se puede construir una timeline del sistema de ficheros**.

**A-18. `ts_utc` no es el inicio de la acción** · Reproducido · `ps1:120`, `sh:125`
El README lo define como inicio, pero se escribe al final. Un paso de 3 segundos quedó anotado 3 segundos tarde; en un `$MFT` serán minutos.

**A-19. Se ignoran los home fuera de `/home`** · Código · `sh:232`
`www-data`, `postgres` o las cuentas de servicio tienen el suyo en otra ruta, y ahí persiste un compromiso web. Artifact-Engine ya los recorre a partir de `/etc/passwd`.

**A-20. La persistencia de systemd se recoge a medias** · Código · `sh:219-224`
Solo `.service` y `.timer`. Faltan drop-ins (`.conf`), `.socket`, `.path`, unidades de usuario, generadores y los enlaces `.wants`, que indican qué está habilitado.

## 5. Medios y bajos

| ID | Hallazgo | Dónde | Base |
|---|---|---|---|
| M-01 | Sin hash, Windows escribe `""` y Linux `null` | `ps1:127`, `sh:121` | Reproducido |
| M-02 | El README anuncia `-Profile q\|f`, pero solo se aceptan `quick` y `full` | `ps1:17` | Código |
| M-03 | El código de salida es siempre 0; quien automatice no detecta un fallo | `ps1:1199`, `sh:425` | Código |
| M-04 | "Never mutates the source" no es exacto: snapshot, servicio VSS, enlace en `%TEMP%`, atime y escritura en el disco local | README, `ps1:272`, `ps1:559` | Código |
| M-05 | El sello queda junto al archivo, en el host comprometido, y se calcula sobre la copia sin compararla con el origen | `ps1:1062`, `sh:360` | Código |
| M-06 | `metadata.json` no incluye fin, recuento, caso ni operador | `ps1:1121-1145`, `sh:390-408` | Código |
| M-07 | El triaje de autoruns lee el `HKCU` de quien ejecuta, no el de cada usuario | `ps1:953-960` | Código |
| M-08 | ARP y caché DNS solo se recogen en `full`, pese a ser de lo más volátil | `ps1:992-998` | Código |
| M-09 | Sin herramienta de hash en Linux, se sigue sin hashes, sin sello y sin aviso | `sh:75-79` | Código |
| M-10 | Rutas temporales previsibles en el destino; en Windows se acepta una carpeta ya existente | `sh:188`, `sh:210`, `ps1:86` | Código |
| M-11 | Los módulos PAM solo se buscan en `/lib/security`, no en `lib64` ni en rutas multiarch | `sh:227` | Código |
| M-12 | Una copia vacía figura como `ok` en Linux y como `degraded` en Windows; un historial enlazado a `/dev/null` pasa inadvertido | `sh:161-168` | Código |
| M-13 | Los enlaces simbólicos se pierden o se siguen sin anotarlo | `sh:162`, `sh:189` | Código |
| M-14 | Falta `PcaGeneralDb1.txt`, que Artifact-Engine lee | `ps1:737-738` | Código |
| M-15 | Los event logs se reexportan con `wevtutil` en vez de copiarse del snapshot; si no se puede ni exportar ni leer, no siempre queda constancia | `ps1:694-716` | Código |
| M-16 | `schtasks`, `driverquery` y `systeminfo` salen en el idioma del sistema | `ps1:885-924`, `ps1:999` | Código |
| M-17 | En Linux las duraciones tienen resolución de 1 s y no se detectan saltos de reloj | `sh:140-142` | Código |
| M-18 | `Default User` y `All Users` son junctions y pueden duplicar recogida | `ps1:762`, `ps1:833` | Por validar |
| M-19 | La reserva con `esentutl` omite `SAM.LOG2`, `SECURITY.LOG2`, `DEFAULT` y los navegadores | `ps1:800-805` | Código |
| M-20 | El lector NTFS no valida el fixup ni admite clústeres de más de 64 KB | `ps1:384-389`, `ps1:398-410` | Código |
| M-21 | Las rutas largas pueden fallar con la configuración por defecto de Windows | `ps1:308-313` | Por validar |
| M-22 | Un nombre de fichero que no sea UTF-8 válido genera un NDJSON inválido | `sh:102-109` | Código |
| M-23 | Ejecutado por stdin, el hash del script no corresponde al script | `sh:388` | Código |
| M-24 | Capturas que ocultan su propio fallo (`2>/dev/null`, `\|\| true`) figuran como `ok` | `sh:295-330` | Código |
| M-25 | Falta el fichero `LICENSE`; solo se menciona en el README | raíz | Código |
| M-26 | Dos PNG (5,5 MB) sin enlazar; uno afirma "sin rastro" y "no modifica el sistema origen" | raíz | Código |
| M-27 | Un PowerShell de 32 bits en Windows de 64 lee `SysWOW64` en lugar de `System32`, sin avisar | general | Código |
| M-28 | Los ficheros que otro proceso tiene abiertos en exclusiva y se copian en vivo (visto con `RegBack`) se perdían aunque hubiera snapshot. Corregido: se toman del snapshot | `Add-DiskFile` | Reproducido en CI |
| M-29 | `timeout` de busybox devuelve 143 y no 124, así que una orden detenida no constaba como tal; otras versiones se niegan a ejecutar órdenes con nombres que no son UTF-8 y el fichero se perdía. Corregido | `timed` | Reproducido en CI |
| M-30 | El `stat` de busybox no escapa los saltos de línea de un nombre, así que un fichero podía falsificar una línea del bodyfile. Corregido en la 0.4 | `write_bodyfile` | Reproducido en CI |

## 6. Tests y proceso

**T-01. No hay prueba de contrato con Artifact-Engine.** Habría detectado C-01 el primer día. Es la carencia más importante de este bloque.

**T-02. No hay ninguna prueba del script de Linux**, ni siquiera comprobación de sintaxis automática.

**T-03. El arnés de VM no comprueba nada.** `Invoke-VmValidation.ps1` recupera el archivo y lista su tamaño. `DEVELOPMENT.md` exige validar el resumen, los dos sellos y que los artefactos no estén vacíos.

**T-04. No hay integración continua.** Faltan ShellCheck, PSScriptAnalyzer y la verificación de `SHA256SUMS`. Hoy los hashes son correctos, pero se regeneran a mano.

**T-05. Las pruebas de 64 bits no prueban el colector.** Evalúan `[math]::Min` dentro del propio test (`Test-NtfsReader.ps1:151-154`). Si alguien reintroduce el desbordamiento en el script, seguirán en verde.

**T-06. Un comentario del arnés es incorrecto.** Dice que una recogida degradada termina con código distinto de cero (`Invoke-VmValidation.ps1:197`), pero siempre es 0.

## 7. Cobertura que falta

La prioridad combina valor para la investigación y si Artifact-Engine tiene ya un parser. Lo que ya se puede analizar va primero.

### Windows

| Prioridad | Artefacto | Para qué | Parser |
|---|---|---|---|
| 1 | `$Extend\$UsnJrnl:$J` | Cifrado, borrados, preparación de datos | Sí |
| 1 | WMI repository en `quick` | Persistencia sin fichero | Sí |
| 1 | WER en `quick` | Rutas de binarios ya borrados | Sí |
| 1 | `Windows\SYSVOL` y `System32\GroupPolicy` | GPO maliciosas, scripts, credenciales en GPP | Sí |
| 1 | Brave y demás Chromium | Navegación y descargas | Sí (Brave) |
| 1 | AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, Atera, MeshAgent | Acceso remoto | Parcial, por ejecución |
| 1 | `rclone.conf`, logs de MEGAsync, FileZilla y WinSCP | Exfiltración | No |
| 2 | Logs de antivirus y EDR de terceros | Detecciones previas | Sí (inventario y tres lectores) |
| 2 | Transcripciones de PowerShell y perfiles `.ps1` | Comandos y persistencia | No |
| 2 | HTTPERR, logs de Exchange y SQL Server, rutas IIS no estándar | Entrada por web | No |
| 2 | Logs de DNS y DHCP Server | Correlación de red | No |
| 2 | `$Secure:$SDS`, `$Boot`, `$MFTMirr` | Permisos y validación | No |
| 2 | Shims (`AppPatch\Custom`), trabajos programados de PowerShell | Persistencia | No |
| 3 | TabState de Notepad, notificaciones, `CryptnetUrlCache`, `EventTranscript.db` | Actividad de usuario | No |
| 3 | Historiales de shell en WSL | Actividad fuera de Windows | No |
| 3 | `NTDS.dit` | Compromiso de dominio | No; solo con opción explícita |

En la captura en vivo faltan UDP y nombre de proceso por conexión, hash y firma de los binarios en ejecución, named pipes, módulos cargados, suscripciones WMI, sesiones de logon, reglas de firewall, `netsh portproxy`, estado de BitLocker y exclusiones de Defender.

### Linux

| Prioridad | Artefacto | Para qué | Parser |
|---|---|---|---|
| 1 | Bodyfile de todo el sistema | Timeline; hoy no existe | Sí |
| 1 | `/proc/<pid>`: `exe`, `cmdline`, `status`, `maps`, `fd`, `environ` | Identidad del proceso, `memfd`, `LD_PRELOAD` | Sí |
| 1 | Binarios borrados o en `memfd`, recuperados de `/proc/<pid>/exe` | Muestra de malware sin fichero | Sí |
| 1 | Hashes de ejecutables | Comparar con inteligencia | Sí |
| 1 | Persistencia: `at`, anacron, udev, `modules-load.d`, `modprobe.d`, XDG autostart, `apt.conf.d`, NetworkManager, `sshrc`, `~/.ssh/rc`, `/etc/environment` | Persistencia | Sí |
| 1 | `/etc/audit`, `sshd_config.d` | Contexto de auditoría y SSH | Sí |
| 1 | Raíces web y configuración de Apache y Nginx | Webshells y logs en otra ruta | Sí |
| 2 | Contenedores: inspect, diff, top y logs JSON | Compromiso en Docker o Podman | Sí |
| 2 | SUID, capabilities, ficheros ocultos y sin dueño | Escalada y ocultación | Sí |
| 2 | Verificación de paquetes (`dpkg -V`, `rpm -Va`) | Binarios del sistema alterados | Sí |
| 2 | eBPF, estado *tainted* del kernel, procesos ocultos a `ps` | Rootkits | Sí |
| 2 | `utmp`, `shadow-`, `passwd-`, historiales de fish, ash y REPL | Sesiones, cuentas borradas, comandos | Sí, salvo `shadow-` y `passwd-` |
| 2 | cloudflared, ngrok, rclone, AnyDesk, MeshAgent | Túneles y exfiltración | Parcial |
| 3 | Kubernetes, `grub.cfg`, sysctl, `logrotate.d` | Nodos, arranque, manipulación de logs | No |
| 3 | Historiales de agentes de IA y editores | Actividad reciente de usuario | No |

El bodyfile debe generarse **antes** de copiar ficheros. Leerlos puede cambiar su fecha de acceso.

## 8. Hallazgo en Artifact-Engine

**E-01. Los procesos de UAC 3.4.0 y posteriores no se leen, ni las rutas de red de la 3.5.0.** Reproducido con las funciones reales y líneas sintéticas. Cuatro handlers buscan `ps_-axo_pid_user_lstart_args.txt` o `ps_-axo_pid_user_cgroup.txt`. Desde UAC 3.4.0 ningún artefacto genera esos nombres: ahora empiezan por `ps_-eo_user_pid_ppid…`, con otro orden de columnas. Afecta a los comandos de exfiltración, a la identidad y red de procesos y a las reglas Sigma sobre procesos.

`lin_firewall.py` busca además `ip_route_show.txt`, que en UAC 3.5.0 pasó a llamarse `ip_route_show_table_all.txt`.

Es independiente de este proyecto y afecta a los casos que ya se procesan con UAC reciente. Conviene confirmarlo con una recogida real.
