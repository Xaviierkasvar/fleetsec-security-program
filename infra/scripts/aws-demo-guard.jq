# Lista de motivos para NO aplicar un plan de envs/aws-demo. Vacía = apto.
# Entrada: terraform show -json. Lo usan aws-demo.sh y test-aws-demo.sh.

def creados: [.resource_changes[] | select(.mode == "managed" and .change.after != null)];
# Un data source o un proveedor de otra región llamaría a API que la cuenta niega.
def lecturas:
  (.resource_changes[] | select(.mode == "data") | "\(.address): lee la cuenta durante el plan"),
  (.configuration.provider_config // {} | to_entries[] | select(.value.alias) | "\(.key): proveedor con alias");

def fallo($cond; $texto): if $cond then "\(.address): \($texto)" else empty end;

[
  lecturas,
  (creados[]
  | .type as $t | .change.after as $a | (.change.after_unknown // {}) as $u

  # Lo que la cuenta bloquea
  | fallo($t | test("^aws_(guardduty|securityhub|accessanalyzer|organizations|cloudfront|iam_group|iam_user)"); "servicio o recurso no admitido en la cuenta"),
    fallo($a.scope? == "CLOUDFRONT"; "WAF de CloudFront no admitido"),
    fallo(($a | has("region")) and $u.region != true and $a.region != "us-east-2"; "región distinta de us-east-2"),

  # Identificación, para poder localizar y borrar
    fallo(($a | has("tags_all")) and $u.tags_all != true
          and (($a.tags_all.Project? != "FleetSec") or ($a.tags_all.Environment? != "aws-demo")); "sin etiquetas Project y Environment"),

  # Entrada restringida
    fallo($t == "aws_vpc_security_group_ingress_rule" and ($a.cidr_ipv4 != null or $a.cidr_ipv6 != null); "regla de entrada con CIDR"),
    fallo($t == "aws_ec2_managed_prefix_list"
          and any($a.entry[]; (.cidr | split("/")[1] | tonumber) < 24); "cliente autorizado más amplio que /24"),
    fallo($t == "aws_wafv2_web_acl" and ($a | tostring | test("X-Forwarded-For|FORWARDED_IP")); "el WAF confía en X-Forwarded-For"),
    fallo($t == "aws_db_instance" and $a.publicly_accessible != false; "RDS público"),
    fallo($t == "aws_elasticache_replication_group" and ($a.multi_az_enabled | not); "Valkey sin Multi-AZ"),

  # Destruible
    fallo($t == "aws_db_instance" and ($a.deletion_protection != false or $a.skip_final_snapshot != true); "RDS no se puede borrar sin dejar snapshot"),
    fallo($t == "aws_lb" and $a.enable_deletion_protection != false; "ALB protegido contra borrado"),
    fallo($t == "aws_s3_bucket" and $a.force_destroy != true; "bucket no vaciable"),
    fallo($t == "aws_ecr_repository" and $a.force_delete != true; "ECR no vaciable"),
    fallo($t == "aws_secretsmanager_secret" and $a.recovery_window_in_days != 0; "secreto con ventana de recuperación"),
    fallo($t == "aws_kms_key" and $a.deletion_window_in_days != 7; "CMK con más de 7 días de espera"),
    fallo($t == "aws_s3_bucket_object_lock_configuration" and $a.rule[0].default_retention[0].days != 1; "Object Lock distinto de 1 día"))
]
