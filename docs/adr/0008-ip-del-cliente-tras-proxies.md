# ADR-0008: Obtener la IP del cliente contando proxies

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
El límite de autenticación y los registros dependen de la IP del cliente. Detrás de CloudFront y del ALB, la conexión siempre llega desde el ALB: todos los usuarios compartirían un contador y unas decenas de fallos bloquearían el acceso a todos. `X-Forwarded-For` trae la IP real, pero el cliente puede escribir en ella lo que quiera.

## Decisión
`TRUSTED_PROXY_HOPS` indica cuántos proxies de confianza hay delante. La aplicación toma el valor en esa posición **contando desde el final**, que es la parte escrita por nuestra infraestructura. Con `0`, el valor por defecto, ignora la cabecera.

## Alternativas descartadas
- **Primer valor de la cabecera:** es el habitual y lo controla el atacante, que podría cambiarlo en cada intento y evadir el límite.
- **Confiar en cualquier proxy:** equivale a lo anterior.

## Consecuencias
- El número debe coincidir con la topología. Si se añade o retira un proxy, hay que cambiarlo.
- Solo es seguro si nadie llega a la aplicación sin pasar por esos proxies. Lo garantizan los SG y la cabecera secreta entre CloudFront y el ALB.
- Los operadores móviles comparten IP entre muchos usuarios (CGNAT): por eso el límite combina IP y cuenta.
