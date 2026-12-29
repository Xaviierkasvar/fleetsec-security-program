# Resumen para la Dirección

**Incidente INC-FLEETSEC-001 · Confidencial**

## Qué ocurrió

Alguien entró sin autorización en nuestra nube con un usuario y una contraseña válidos. En 22 minutos, una de nuestras cuentas internas pasó a tener permisos totales. Después se descargó un gran volumen de archivos de la carpeta de conductores y salió de la empresa un volumen equivalente.

También hubo un intento de borrar los registros de actividad. **Fue bloqueado**, y gracias a eso podemos reconstruir lo sucedido.

La actividad duró cerca de dos horas. El sistema avisó desde el primer minuto, pero la alerta llegó al equipo de respuesta dos horas después. Dos días antes, un proveedor ya nos había alertado de posibles contraseñas robadas; estamos revisando qué se hizo con ese aviso.

## Qué datos están expuestos

- **Confirmado:** se descargaron 387 archivos de la carpeta de conductores (unos 46 GB).
- **Muy probable:** esos archivos salieron de la empresa. Debemos actuar como si estuvieran en manos de terceros.
- **Aún no sabemos:** cuántas personas están afectadas, qué datos concretos contienen, si incluyen información de pagos y si hubo otra fuga anterior.

Tampoco hemos identificado todavía el primer usuario que utilizó el atacante. **Hasta saberlo, no podemos asegurar que esté fuera.**

## Qué implica legalmente

Son datos personales protegidos por la Ley 1581 de 2012. Debemos informar a la Superintendencia de Industria y Comercio en un máximo de **15 días hábiles** desde que se detectó el incidente y lo conoció el área encargada. Recomendamos no agotar el plazo y contarlo desde la primera alerta.

La ley prevé multas de hasta 2.000 salarios mínimos mensuales y la suspensión de actividades de tratamiento de datos. También recomendamos avisar a las personas afectadas para que puedan protegerse.

## Tres acciones inmediatas

1. **Autorizar el cierre de accesos hoy**, aunque interrumpa algunos servicios durante unas horas.
2. **Convocar ya a Legal y Protección de Datos** para preparar el informe a la Superintendencia y el aviso a los afectados.
3. **Nombrar un responsable único del incidente**, con autoridad para decidir a cualquier hora, y una sola voz para hablar con clientes y prensa.

**Próximo informe:** cuando se confirme el primer usuario comprometido y el número de personas afectadas, o en 24 horas, lo que ocurra antes.
