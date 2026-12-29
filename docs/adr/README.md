# Decisiones de arquitectura (ADR)

Estado de todas: **aceptada**, diciembre de 2026.

## ADR-01 · Object Lock COMPLIANCE limitado a 30 días

- **Contexto:** los logs deben ser inmutables, y en modo COMPLIANCE ni la cuenta raíz puede acortar el plazo.
- **Decisión:** 30 días en producción, 1 día en la demo. Una validación de Terraform impide superar los 30.
- **Consecuencia:** un error de configuración no queda bloqueado, ni cobrando, durante años. A cambio, una investigación larga necesita una retención legal adicional, prevista en el playbook.

## ADR-02 · Subredes de aplicación sin salida a internet

- **Contexto:** el breach sacó 49 GB desde una instancia con salida libre.
- **Decisión:** sin NAT. Los servicios de AWS se alcanzan por VPC endpoints.
- **Consecuencia:** la exfiltración directa queda cortada y se ahorra el NAT. Llamar a una API externa exigirá un proxy con lista de destinos. No cubre la fuga por DNS.

## ADR-03 · Bucket aparte para Config y logs de acceso

- **Contexto:** AWS Config no entrega en un bucket con retención por defecto de Object Lock. `plan` y Checkov pasaban en verde; falló al desplegar la demo.
- **Decisión:** bucket `access` sin Object Lock y con SSE-S3 para Config, ALB y accesos de S3.
- **Consecuencia:** esos registros no son inmutables. CloudTrail, el más importante, sí. `check_plan.py` evita que el error vuelva.

## ADR-04 · Geo-restricción y límite de tasa solo en CloudFront

- **Contexto:** detrás de CloudFront, el ALB no ve la IP real y `X-Forwarded-For` es falsificable.
- **Decisión:** esas dos reglas viven en el borde. El ALB repite las demás y su SG solo acepta a CloudFront.
- **Consecuencia:** el límite se aplica a la IP real. Depende de que nadie abra el ALB directamente.

## ADR-05 · SQLite y límite de intentos en memoria

- **Contexto:** la API existe para demostrar remediaciones, no para operar una flota.
- **Decisión:** SQLite temporal y contadores en memoria, con un solo proceso.
- **Consecuencia:** se levanta sin dependencias. No escala a varias réplicas: producción usaría el RDS del módulo y un contador compartido, como Redis.

## ADR-06 · Producción en `plan`, demo aparte y pequeña

- **Contexto:** el módulo completo incluye Multi-AZ, CMK y servicios en 17 regiones. Aplicarlo solo para la prueba cuesta y deja recursos difíciles de borrar.
- **Decisión:** el módulo se valida con `plan`, y `terraform/demo` despliega una versión reducida en una cuenta real.
- **Consecuencia:** lo verificado en AWS es la demo, no el módulo completo. La diferencia se declara en cada documento.

## ADR-07 · Reglas de GuardDuty por tipo además de severidad

- **Contexto:** `ConsoleLoginSuccess.B`, la primera señal del breach, es *Medium*. Avisar solo desde HIGH, como pide el enunciado, la habría ignorado.
- **Decisión:** avisar de HIGH o superior **y** de todo `UnauthorizedAccess:IAMUser/*`.
- **Consecuencia:** algo más de ruido, a cambio de detectar el acceso inicial.

## ADR-08 · Ramas por ambiente y despliegue por OIDC

- **Contexto:** el pipeline validaba, pero el despliegue era manual y nada obligaba a que lo desplegado hubiera pasado los controles. El repositorio es público.
- **Decisión:** `dev` avisa, `staging` bloquea y despliega, `main` se une a mano. GitHub obtiene un permiso temporal por OIDC y el servidor descarga la versión por su cuenta.
- **Consecuencia:** no hay claves guardadas y comprometer el pipeline no da control sobre la infraestructura. A cambio, el despliegue tarda hasta un minuto más y sigue siendo posible publicar una imagen con ese rol: el siguiente paso es firmarlas.

## ADR-09 · API Gateway en lugar de CloudFront para publicar la demo

- **Contexto:** AWS no habilitó CloudFront en esta cuenta nueva (`Your account must be verified`), tampoco tras abrir un caso de soporte. Los balanceadores también están bloqueados (`OperationNotPermitted`). Sin ellos, la demo no tenía URL pública.
- **Decisión:** API Gateway regional con el mismo WAF, una función Lambda dentro de la VPC que reenvía al servidor privado. El módulo de producción conserva CloudFront.
- **Consecuencia:** hay HTTPS sin dominio propio, el servidor sigue sin IP pública y la VPC ya no necesita internet gateway. La IP del cliente la fija API Gateway, así que no se puede falsificar. A cambio, se pierde la red de borde, hay una pieza más de código y el tramo interno va por HTTP dentro de la VPC.
