# ADR 0009 — Despliegue real y desechable en una cuenta de plan gratuito

**Estado:** aceptado · **Fecha:** 2026-12-28 (UTC)

## Contexto

El plan sin cuenta demuestra que el módulo es coherente, no que AWS lo acepte ni que la aplicación funcione sobre él. La cuenta disponible es de plan gratuito: solo admite una región y bloquea GuardDuty, Security Hub, Access Analyzer, Organizations y WAF con CloudFront.

## Decisión

Un segundo entorno, `infra/envs/aws-demo`, usa el mismo módulo con interruptores cuyo valor por defecto es el diseño completo. El balanceador solo acepta direcciones autorizadas, Object Lock dura un día y todo se puede destruir.

## Alternativas descartadas

- **Pasar la cuenta a pago y activar las funciones avanzadas:** es irreversible y elimina el tope de gasto.
- **Un módulo aparte para la demostración:** no probaría el código que se entrega.

## Consecuencias

- Se prueban de verdad red, cifrado, identidad, WAF regional, registro, cómputo y datos. Lo bloqueado por la cuenta sigue validado solo en el plan.
- El despliegue halló dos fallos que las pruebas locales no podían ver: la conexión en frío con identidad IAM y paquetes vulnerables en la imagen.
- El módulo gana interruptores que hay que mantener. `collect-evidence.sh` falla si `envs/demo` deja de tener sus 457 recursos.
