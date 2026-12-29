# Break-glass

Excepción temporal y auditada para fusionar un PR concreto cuando un gate lo bloquea y no hacerlo causa un daño mayor.

> **Estado actual: bloqueado por diseño.** Hacen falta dos personas distintas de quien solicita. CODEOWNERS solo tiene dos cuentas, `Xaviierkasvar` y `fcasti10`, y son de la misma persona, como declara `personas.yaml`. Por eso hoy ninguna solicitud puede reunir una sola aprobación válida. Seguirá así hasta que se incorporen otras dos personas a CODEOWNERS y a `personas.yaml`, con permiso de escritura.

## Qué se puede eximir

| Gate | Eximible |
|---|---|
| `sast`, `sca`, `iac`, `image`, `dast` | Sí, solo los que liste la solicitud |
| `secrets` | **Nunca**. Un secreto publicado se revoca, no se exime |
| `policy`, `sast-lab`, `tests`, `detection`, `build` | No |

## Procedimiento

1. En el PR bloqueado, anota el número y el SHA completo del último commit.
2. Crea una rama desde `main`, copia `plantilla.yaml` a `requests/BG-AAAAMMDD-NN.yaml` y rellénala. La vigencia máxima es de 24 horas.
3. Abre un PR **solo con ese archivo**. Los análisis de código se omiten, porque no cambia código; el de secretos se ejecuta igual.
4. Dos personas de CODEOWNERS lo aprueban. El estado `break-glass/aprobaciones` pasa a verde y se abre un Issue CRITICAL con la auditoría.
5. Fusiona la solicitud.
6. En el PR bloqueado, usa **Re-run all jobs**. *Re-run failed jobs* no sirve: no repite `exenciones`, que es el job que lee la solicitud.
7. Fusiona antes de que caduque. Corrige la causa y cierra el Issue.

## Qué se comprueba

- **Aprobaciones.** Cuentan personas, no cuentas, según `personas.yaml` de `main`. Deben figurar en CODEOWNERS y aprobar el último commit. No cuentan la persona que solicita ni quien aportó commits, aunque usen otra cuenta, ni las aprobaciones retiradas o de un commit anterior. Si un dueño pide cambios, no se autoriza.
- **Identidad.** Si un commit no está vinculado a una cuenta de GitHub, no se sabe quién lo hizo y no se autoriza.
- **Alcance.** PR y commit exactos. Un commit nuevo exige otra solicitud. Una vencida no se renueva sobre el mismo commit: hay que añadir otro.
- **Doble verificación.** Al usar la exención se vuelven a contar las aprobaciones por la API. Fusionar el archivo sin ellas no exime nada.
- **Inmutabilidad.** Una solicitud no se modifica ni se borra: queda en el historial de Git.
- **Caducidad.** Vencida la solicitud, los gates vuelven a bloquear. Una tarea programada marca además en rojo el PR que aún conserve un resultado verde obtenido con ella. Tarda más de lo previsto: ver [Límites](#límites).
- **`main` sigue en rojo.** La exención solo vale en el PR. Tras fusionar, el análisis de `main` falla hasta que se corrija.

## Por qué hay dos workflows

`pull_request_review` ejecuta el workflow tal como lo deja el PR, así que un PR podría cambiar su propio control. Por eso `break-glass-signal.yml`, sin permisos, solo avisa, y `break-glass.yml` evalúa con `workflow_run`, que GitHub toma siempre de `main`. No descarga el código del PR: lee la solicitud por la API y la trata como dato.

El resultado es un estado de commit y no un check de job, porque cada evaluación reemplaza a la anterior sobre el mismo commit.

## Límites

- `personas.yaml` es una declaración: el sistema no puede detectar que dos cuentas son de la misma persona si nadie lo registra.
- Quien tenga permiso de escritura puede publicar un estado con ese nombre desde otro workflow. No le daría una exención, por la doble verificación, pero sí ocultaría el aviso. Lo mitiga la revisión obligatoria de CODEOWNERS en `.github/`, que hoy hace la misma persona con otra cuenta.
- **El bloqueo por caducidad puede tardar horas.** La tarea está programada cada 30 minutos, pero GitHub la retrasa u omite: entre el 28 y el 29 de diciembre de 2026 solo se ejecutó dos veces en unas 23 horas. Hasta entonces, un PR con la exención vencida conserva su verde y se puede fusionar. La solicitud exime un solo commit, y el análisis de `main` lo detecta después. Cerrar el hueco exige un disparador externo a GitHub.
