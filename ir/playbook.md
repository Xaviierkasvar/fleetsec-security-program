# Playbook de contención: credenciales AWS comprometidas y exfiltración

Incidente de referencia: `INC-FLEETSEC-001`. Se activa en T+02:00 con el atacante **todavía dentro y con permisos de administrador**.

Los bloques de este documento son los que se ejecutan en el ensayo: `ir/scripts/rehearse.sh` los extrae de aquí y los corre contra un AWS simulado. El resultado está en [evidence/playbook-rehearsal.txt](evidence/playbook-rehearsal.txt). Los marcados `SIN ENSAYO` usan operaciones que el simulador no ofrece: solo se valida que el comando y sus parámetros existen en AWS CLI. El simulador tampoco evalúa los permisos IAM, SCP, SG ni NACL: el ensayo prueba que los comandos funcionan y dejan la configuración esperada, no su efecto de bloqueo. La SCP del paso 0 se comprueba aparte con `ir/scripts/check_scp.py`, que evalúa su texto; no sustituye la prueba de efecto en AWS.

## Por qué este orden

1. **La identidad inicial es desconocida.** El acceso por consola ocurrió en T+00:00 y `CreateLoginProfile` sobre `svc-monitoring` en T+00:15. Esa llamada falla si el usuario ya tiene contraseña, así que se infiere, con confianza alta, que quien entró en T+00:00 fue **otro usuario**. La línea de tiempo no dice quién ejecutó `CreateLoginProfile` ni `AttachUserPolicy`; lo aclara `userIdentity` en CloudTrail. Mientras tanto se actúa como si hubiera al menos dos identidades comprometidas: contener solo `svc-monitoring` puede dejar al atacante dentro.
2. **Un administrador deshace la contención.** Por eso el paso 0 congela IAM y los controles de la contención con una SCP desde la cuenta de administración de la organización, fuera del alcance del atacante. Si no se puede, los pasos 1 a 3 se lanzan seguidos sobre todas las identidades y se repiten sus verificaciones: nada impide que un administrador sin identificar los revierta.
3. **Desactivar una clave no invalida las sesiones temporales ya emitidas.** El paso 3 es independiente y obligatorio.
4. **Primero se corta el acceso y luego se preserva**, porque puede haber un canal activo. La transferencia grande terminó hacia T+01:48, pero la alerta de exfiltración por DNS es de T+01:50. Aislar no destruye evidencia: la instancia sigue encendida. No se apaga ni termina nada antes del paso 5.

| Paso | Acción | Responsable | Aprueba |
|---|---|---|---|
| 0 | Identificar, congelar IAM | Seguridad | CISO o CTO |
| 1 | Revocar credenciales | Seguridad | Líder del incidente |
| 2 | Desactivar usuario | Seguridad | Líder del incidente |
| 3 | Revocar sesiones | Seguridad | Líder del incidente |
| 4 | Aislar red y EC2 | Plataforma | Líder del incidente |
| 5 | Preservar evidencia | Seguridad (forense) | Líder del incidente |
| 6 | Retirar la imagen maliciosa de ECS | Plataforma | Líder del incidente |
| 7 | Cerrar bucket y CMK a las identidades comprometidas | Seguridad / Datos | Dueño del dato |

Al ser el equipo pequeño, una persona puede cubrir varios roles, salvo **quien ejecuta y quien aprueba**.

## Preparación

Requisitos: AWS CLI v2, `jq`, estación limpia y un **rol de respuesta** al que el atacante no haya tenido acceso, asumido con MFA. Nunca se usa una credencial de la cuenta afectada que pudiera estar comprometida.

```bash
# [P] Variables. Revisar una por una antes de continuar.
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
export INCIDENT=INC-FLEETSEC-001
export T0="${T0:?inicio del incidente en UTC, por ejemplo 2026-01-31T00:00:00Z}"
# La búsqueda empieza 48 h antes de T0: el aviso de credenciales es anterior al incidente.
export HUNT_START="${HUNT_START:-$(jq -rn --arg t "$T0" '$t | fromdate - 172800 | todate')}"
export IR_ROLE_ARN="${IR_ROLE_ARN:?ARN del rol de respuesta}"
export ORG_TARGET_ID="${ORG_TARGET_ID:?ID de la cuenta afectada en la organización}"
export EVIDENCE_BUCKET="${EVIDENCE_BUCKET:?bucket de evidencia, idealmente en otra cuenta}"
export TRAIL_BUCKET="${TRAIL_BUCKET:?bucket donde CloudTrail entrega}"
export TRAIL_PREFIX="${TRAIL_PREFIX-cloudtrail}"   # S3KeyPrefix del trail; vacío si no tiene
export TRAIL_ORG_ID="${TRAIL_ORG_ID:-}"               # solo si es un trail de organización: o-xxxxxxxxxx
export ATTACKER_IP=185.220.101.22
export SUSPECT_HOST_IP=10.0.2.45
export FINDING_INSTANCE=i-0abc1234def56789
export DATA_BUCKET=fleetpay-prod-drivers
export CMK_ALIAS=alias/prod-data-key
export COMPROMISED_USERS="svc-monitoring"   # se amplía en el paso 0
export WORK="${WORK:-$PWD/$INCIDENT}"; mkdir -p "$WORK"; chmod 700 "$WORK"
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
aws sts get-caller-identity | tee "$WORK/caller.json"
```

`cloudtrail` es el prefijo que usa el módulo de Terraform. Confirmarlo con `aws cloudtrail describe-trails --query 'trailList[].[Name,S3BucketName,S3KeyPrefix]'`. En un trail de organización, la ruta incluye además `TRAIL_ORG_ID`.

`IR_ROLE_ARN` es el ARN del **rol** (`arn:aws:iam::<cuenta>:role/<nombre>`), no el de la sesión (`arn:aws:sts::…`). Revisar también su política de confianza: la SCP lo exime, así que solo deben poder asumirlo los responsables de la respuesta.

## Paso 0. Identificar la identidad inicial y congelar IAM

**Objetivo:** saber qué identidades usó el atacante e impedir que cree otras.

**El congelamiento (0.4) no depende de la búsqueda.** Si hay dos personas, una lo lanza de inmediato mientras la otra ejecuta 0.1 a 0.3. Si hay una sola, 0.4 va primero.

### 0.1 Identidad del hallazgo inicial y actividad desde la IP

El hallazgo `ConsoleLoginSuccess.B` se refiere a un **usuario IAM** e incluye su nombre: es la vía más rápida para conocer la identidad inicial.

```bash
# [0.1] SIN ENSAYO: usuario IAM del hallazgo de T+00:00
DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty list-findings --detector-id "$DET" --query 'FindingIds' --output text \
  --finding-criteria '{"Criterion":{"type":{"Eq":["UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B"]}}}' \
  | xargs -n 50 | while read -r LOTE; do
    if [ -n "$LOTE" ]; then aws guardduty get-findings --detector-id "$DET" --finding-ids $LOTE \
      --query 'Findings[].[CreatedAt,Resource.AccessKeyDetails.UserName,Resource.AccessKeyDetails.PrincipalId]' --output text; fi
  done | tee "$WORK/initial-identity.tsv"
```

`get-findings` admite 50 ID por llamada: por eso se envían en lotes, aquí y en 5.4.

`lookup-events` cubre solo eventos de gestión, por región y hasta 90 días. Se busca desde `HUNT_START`, 48 horas antes de T0. Los inicios de sesión pueden registrarse en otra región: se recorren todas las habilitadas.

```bash
# [0.1a] SIN ENSAYO: descargar los eventos de gestión de todas las regiones
for R in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws cloudtrail lookup-events --region "$R" --start-time "$HUNT_START" --output json \
    --query 'Events[].CloudTrailEvent' | jq -c '.[] | fromjson'
done > "$WORK/cloudtrail-events.jsonl"
```

```bash
# [0.1b] Filtrar la actividad desde la IP del atacante
jq -r --arg ip "$ATTACKER_IP" 'select(.sourceIPAddress == $ip)
  | [.eventTime, .awsRegion, .eventName, .userIdentity.type, .userIdentity.arn, (.errorCode // "OK")] | @tsv' \
  "$WORK/cloudtrail-events.jsonl" | sort | tee "$WORK/attacker-activity.tsv"
```

### 0.2 Credenciales y entidades creadas desde HUNT_START

```bash
# [0.2] Persistencia: qué se creó o modificó en IAM desde HUNT_START
jq -r 'select(.eventSource == "iam.amazonaws.com" and .readOnly == false)
  | [.eventTime, .eventName, .userIdentity.arn, (.requestParameters | tostring)] | @tsv' \
  "$WORK/cloudtrail-events.jsonl" | sort | tee "$WORK/iam-changes.tsv"
aws iam list-users --query "Users[?CreateDate>='$HUNT_START'].[UserName,CreateDate]" --output text | tee "$WORK/new-users.txt"
aws iam list-roles --query "Roles[?CreateDate>='$HUNT_START'].[RoleName,CreateDate]" --output text | tee "$WORK/new-roles.txt"
```

**Decisión:** añadir a `COMPROMISED_USERS` el usuario del hallazgo y cada usuario IAM que aparezca en 0.1 o 0.2, y a `COMPROMISED_ROLES` cada rol asumido. **Si la identidad inicial no aparece, no se declara contenido el incidente.** Si es root: cambiar contraseña, eliminar claves y renovar MFA desde la consola; ni las políticas IAM ni el paso 2 afectan a root. La SCP de 0.4 también frena a root en IAM: si ya está puesta, eliminar sus credenciales desde la cuenta de administración con la gestión centralizada de acceso root.

```bash
# [0.3] Ampliar el alcance con lo hallado
export COMPROMISED_USERS="$( { echo svc-monitoring; cut -f2 "$WORK/initial-identity.tsv" | sed '/^None$/d'; cut -f5 "$WORK/attacker-activity.tsv" \
  | sed -n 's|^arn:aws:iam::[0-9]*:user/\(.*/\)\{0,1\}||p'; } | sort -u | tr '\n' ' ')"
export COMPROMISED_ROLES="$(cut -f5 "$WORK/attacker-activity.tsv" \
  | sed -n 's|^arn:aws:sts::[0-9]*:assumed-role/\([^/]*\)/.*|\1|p' | sort -u | tr '\n' ' ')"
echo "Usuarios: $COMPROMISED_USERS"; echo "Roles: ${COMPROMISED_ROLES:-ninguno}"
```

### 0.4 Congelar IAM y la contención con una SCP

Se ejecuta con credenciales de la **cuenta de administración**. Las SCP no se aplican a esa cuenta: si el incidente está en ella, este paso no protege.

La SCP cubre dos cosas: **deshacer los pasos 1 a 7** y **crear acceso nuevo**. Por eso incluye retirar políticas (`Detach*`, `Delete*`), salir de la organización y silenciar la detección, no solo crear.

```bash
# [0.4] SCP que bloquea persistencia, reversión de la contención y anti-forense, excepto al rol de respuesta
jq -nc --arg role "$IR_ROLE_ARN" --arg trail "arn:aws:s3:::$TRAIL_BUCKET" --arg evidence "arn:aws:s3:::$EVIDENCE_BUCKET" '
  {ArnNotLike:{"aws:PrincipalArn":$role}} as $exceptIR | {Version:"2012-10-17",Statement:[
  {Sid:"FreezeIdentity",Effect:"Deny",Resource:"*",Condition:$exceptIR,Action:[
    "iam:Accept*","iam:Add*","iam:Associate*","iam:Attach*","iam:ChangePassword","iam:Create*","iam:Deactivate*","iam:Delete*",
    "iam:Detach*","iam:Disable*","iam:Disassociate*","iam:Enable*","iam:Pass*","iam:Put*","iam:Reject*","iam:Remove*","iam:Reset*",
    "iam:Resync*","iam:Send*","iam:Set*","iam:Tag*","iam:Untag*","iam:Update*","iam:Upload*",
    "sts:GetFederationToken","rolesanywhere:Create*","rolesanywhere:Enable*","rolesanywhere:Import*","rolesanywhere:Put*","rolesanywhere:Update*",
    "sso:Create*","sso:Attach*","sso:Put*","sso:Update*",
    "organizations:LeaveOrganization","organizations:Delete*","organizations:Detach*","organizations:Disable*","organizations:Update*",
    "account:CloseAccount","account:EnableRegion","account:StartPrimaryEmailUpdate"]},
  {Sid:"FreezeCompute",Effect:"Deny",Resource:"*",Condition:$exceptIR,Action:[
    "ec2:RunInstances","ec2:StartInstances","ec2:StopInstances","ec2:RebootInstances","ec2:TerminateInstances","ec2:CreateFleet","ec2:RequestSpot*",
    "ec2:CreateLaunchTemplate*","ec2:ModifyLaunchTemplate","ec2:ModifyInstanceAttribute","ec2:ModifyInstanceMetadataOptions",
    "ec2:CreateReplaceRootVolumeTask","ec2:AssociateIamInstanceProfile","ec2:ReplaceIamInstanceProfileAssociation",
    "ec2:ModifyNetworkInterfaceAttribute","ec2:AttachNetworkInterface","ec2:AuthorizeSecurityGroup*","ec2:ModifySecurityGroupRules",
    "ec2:*NetworkAcl","ec2:*NetworkAclEntry","ec2:ReplaceNetworkAclAssociation",
    "ec2:DeleteSnapshot","ec2:DeleteVolume","ec2:DetachVolume","ec2:ModifySnapshot*","ec2:UnlockSnapshot","ec2:ModifyImageAttribute",
    "rds:ModifyDB*SnapshotAttribute","ec2:DeleteFlowLogs","ec2-instance-connect:Send*",
    "autoscaling:AttachInstances","autoscaling:Create*","autoscaling:UpdateAutoScalingGroup",
    "ssm:SendCommand","ssm:StartSession","ssm:ResumeSession","ssm:StartAutomationExecution","ssm:CreateAssociation*","ssm:UpdateAssociation",
    "ssm:StartAssociationsOnce","ssm:RegisterTaskWithMaintenanceWindow","ssm:UpdateMaintenanceWindow*","ssm:UpdateDocument*",
    "codebuild:StartBuild*","codebuild:UpdateProject","ecs:DeleteTaskDefinitions",
    "ecs:Register*TaskDefinition","ecs:RunTask","ecs:StartTask","ecs:Create*","ecs:UpdateService*","ecs:UpdateDaemon","ecs:ExecuteCommand",
    "ecr:PutImage","ecr:SetRepositoryPolicy","lambda:Create*","lambda:UpdateFunction*","lambda:Add*Permission",
    "route53resolver:AssociateFirewall*","route53resolver:CreateFirewall*","route53resolver:DeleteFirewall*",
    "route53resolver:DisassociateFirewall*","route53resolver:ImportFirewall*","route53resolver:UpdateFirewall*"]},
  {Sid:"FreezeDataAndDetection",Effect:"Deny",Resource:"*",Condition:$exceptIR,Action:[
    "s3:DeleteBucket","s3:Delete*Policy","s3:Put*Policy","s3:PutBucketAcl","s3:PutObjectAcl","s3:Put*PublicAccessBlock","s3:PutBucketObjectLockConfiguration",
    "s3:PutLifecycleConfiguration","s3:PutReplicationConfiguration","s3:PutEncryptionConfiguration","s3:PutBucketVersioning",
    "s3:BypassGovernanceRetention","s3:CreateAccess*",
    "kms:PutKeyPolicy","kms:ScheduleKeyDeletion","kms:DisableKey*","kms:DeleteImportedKeyMaterial","kms:DeleteAlias","kms:UpdateAlias","kms:ReplicateKey",
    "cloudtrail:Delete*","cloudtrail:Put*","cloudtrail:Stop*","cloudtrail:Update*",
    "guardduty:ArchiveFindings","guardduty:Create*","guardduty:Delete*","guardduty:Disassociate*","guardduty:Stop*","guardduty:Update*",
    "config:Delete*","config:Stop*","config:PutConfigurationRecorder","config:PutDeliveryChannel","config:PutRetentionConfiguration",
    "securityhub:BatchDisable*","securityhub:BatchUpdateFindings","securityhub:CreateAutomationRule*","securityhub:Disable*","securityhub:Disassociate*","access-analyzer:Delete*",
    "logs:DeleteLogGroup","logs:DeleteLogStream","logs:DeleteMetricFilter","logs:DeleteSubscriptionFilter","logs:PutMetricFilter","logs:PutRetentionPolicy",
    "cloudwatch:DeleteAlarms","cloudwatch:DisableAlarmActions","cloudwatch:PutMetricAlarm","cloudwatch:PutAlarmMuteRule","cloudwatch:SetAlarmState",
    "events:DeleteRule","events:DisableRule","events:PutRule","events:PutTargets","events:RemoveTargets",
    "sns:DeleteTopic","sns:SetTopicAttributes","sns:SetSubscriptionAttributes","sns:Unsubscribe"]},
  {Sid:"FreezeGrants",Effect:"Deny",Resource:"*",Action:"kms:CreateGrant",
    Condition:($exceptIR + {BoolIfExists:{"kms:GrantIsForAWSResource":"false"}})},
  {Sid:"ProtectEvidence",Effect:"Deny",Condition:$exceptIR,Action:["s3:Delete*","s3:Put*"],
    Resource:[$trail,$trail+"/*",$evidence,$evidence+"/*"]}]}' > "$WORK/scp-freeze.json"
SESSION_ROLE=$(jq -r '.Arn | select(contains(":assumed-role/")) | split("/")[1]' "$WORK/caller.json")
if [[ ! "$IR_ROLE_ARN" =~ ^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$ ]] || [ "$SESSION_ROLE" != "${IR_ROLE_ARN##*/}" ] \
  || [ "$(jq -r .Account "$WORK/caller.json")" != "$(cut -d: -f5 <<<"$IR_ROLE_ARN")" ]; then
  echo "IR_ROLE_ARN no es el rol que ejecuta la respuesta ($SESSION_ROLE): la SCP lo bloquearía"; false
elif [ "$(wc -m < "$WORK/scp-freeze.json")" -gt 10240 ]; then
  echo "La SCP supera 10.240 caracteres"; false
else
  SCP_ID=$(aws organizations create-policy --type SERVICE_CONTROL_POLICY --name "$INCIDENT-freeze" \
    --description "Congelamiento temporal por incidente" --content "file://$WORK/scp-freeze.json" \
    --query Policy.PolicySummary.Id --output text)
  echo "$SCP_ID" > "$WORK/scp-id"
  aws organizations attach-policy --policy-id "$SCP_ID" --target-id "$ORG_TARGET_ID"
fi
```

AWS admite 10.240 caracteres por SCP y 10 SCP asociadas a cada cuenta ([cuotas](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html), consultadas el 2026-12-29). Si la cuenta ya tiene 10, asociarla a su OU, sabiendo que afectará a las demás cuentas de esa OU.

**Verificación**

```bash
# [0.v] La SCP está asociada a la cuenta y su contenido es el generado
aws organizations list-policies-for-target --target-id "$ORG_TARGET_ID" --filter SERVICE_CONTROL_POLICY \
  --query "Policies[?Name=='$INCIDENT-freeze'].Id" --output text | grep -qxF "$(cat "$WORK/scp-id")"
aws organizations describe-policy --policy-id "$(cat "$WORK/scp-id")" --query Policy.Content --output text | jq -S . > "$WORK/scp-attached.json"
jq -S . "$WORK/scp-freeze.json" | cmp - "$WORK/scp-attached.json"
```

Que esté asociada no prueba que bloquee. Probar el efecto desde un rol de administrador **de prueba**, distinto del de respuesta, sobre un usuario que no existe:

- `aws iam detach-user-policy --user-name canario-inexistente --policy-arn arn:aws:iam::aws:policy/AWSDenyAll` debe devolver `AccessDenied` por una política de control de servicio. Si devuelve `NoSuchEntity`, la SCP no está actuando.
- La misma llamada con el rol de respuesta debe devolver `NoSuchEntity`.

La propagación no es inmediata: repetir hasta obtener ambos resultados antes de confiar en los pasos 1 a 3.

**Riesgo:** detiene despliegues y administración: IAM, instancias, SSM, tareas ECS lanzadas por canalizaciones o programadas, imágenes de ECR, compilaciones de CodeBuild, Lambda, cargas a S3 que fijan una ACL y alarmas. Los usuarios tampoco pueden cambiar su contraseña ni su MFA. Avisar a Plataforma antes. Las SCP no afectan a los roles vinculados a servicios: el autoescalado y los servicios ECS ya desplegados siguen funcionando.

**Lo que no cubre:** no corta las lecturas ni la descarga de datos, no impide asumir roles que ya existen, no detiene código que ya corre en servicios con un rol asignado y no afecta a la cuenta de administración ni a identidades de otras cuentas. Un administrador sin identificar sigue pudiendo leer hasta que pase por los pasos 1 a 3.

**Rollback:** es el último de todos. Retirarla antes devuelve al atacante la capacidad de deshacer la contención. Si un despliegue urgente no puede esperar, lo ejecuta el rol de respuesta.

```bash
# [0.r] Retirar el congelamiento y comprobar que ya no está asociado
aws organizations detach-policy --policy-id "$(cat "$WORK/scp-id")" --target-id "$ORG_TARGET_ID"
test -z "$(aws organizations list-policies-for-target --target-id "$ORG_TARGET_ID" --filter SERVICE_CONTROL_POLICY \
  --query "Policies[?Name=='$INCIDENT-freeze'].Id" --output text)"
aws organizations delete-policy --policy-id "$(cat "$WORK/scp-id")"
```

## Paso 1. Revocar credenciales

**Objetivo:** inutilizar claves y contraseña. Las claves se **desactivan, no se eliminan**: su ID y último uso son evidencia.

```bash
# [1] Desactivar claves y eliminar el acceso a consola
for U in $COMPROMISED_USERS; do
  aws iam list-access-keys --user-name "$U" | tee "$WORK/keys-$U.json" \
    | jq -r '.AccessKeyMetadata[] | select(.Status == "Active") | .AccessKeyId' | while read -r K; do
      aws iam get-access-key-last-used --access-key-id "$K" > "$WORK/key-last-used-$K.json"
      aws iam update-access-key --user-name "$U" --access-key-id "$K" --status Inactive
    done
  if aws iam get-login-profile --user-name "$U" > "$WORK/login-profile-$U.json" 2>/dev/null; then
    aws iam delete-login-profile --user-name "$U"
  fi
done
```

**Verificación**

```bash
# [1.v] Sin claves activas ni contraseña
for U in $COMPROMISED_USERS; do
  test -z "$(aws iam list-access-keys --user-name "$U" --query "AccessKeyMetadata[?Status=='Active'].AccessKeyId" --output text)"
  if aws iam get-login-profile --user-name "$U" > /dev/null 2>&1; then echo "$U conserva acceso a consola"; false; fi
done
```

**Riesgo:** se detiene la monitorización que use `svc-monitoring`. Confirmar cobertura alternativa.
**Rollback:** reactivar solo claves que se demuestre que no se filtraron; lo normal es emitir credenciales nuevas. La contraseña eliminada no se puede recuperar.

```bash
# [1.r] Reactivar las claves que estaban activas
for U in $COMPROMISED_USERS; do
  jq -r '.AccessKeyMetadata[] | select(.Status == "Active") | .AccessKeyId' "$WORK/keys-$U.json" | while read -r K; do
    aws iam update-access-key --user-name "$U" --access-key-id "$K" --status Active
  done
done
```

## Paso 2. Desactivar el usuario IAM

**Objetivo:** denegar toda acción. IAM no tiene un estado «deshabilitado»: se consigue con una denegación explícita, que prevalece sobre `AdministratorAccess` y se aplica también a las sesiones de consola ya abiertas de ese usuario.

```bash
# [2] Denegar todo y retirar los privilegios añadidos
for U in $COMPROMISED_USERS; do
  aws iam list-attached-user-policies --user-name "$U" > "$WORK/attached-$U.json"
  aws iam list-groups-for-user --user-name "$U" > "$WORK/groups-$U.json"
  aws iam attach-user-policy --user-name "$U" --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
done
aws iam detach-user-policy --user-name svc-monitoring --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

**Verificación**

```bash
# [2.v] AWSDenyAll presente en todos y AdministratorAccess ausente en svc-monitoring
for U in $COMPROMISED_USERS; do
  aws iam list-attached-user-policies --user-name "$U" --query 'AttachedPolicies[].PolicyName' --output text | grep -qw AWSDenyAll
done
test "$(aws iam list-attached-user-policies --user-name svc-monitoring \
  --query "length(AttachedPolicies[?PolicyName=='AdministratorAccess'])")" = 0
```

**Riesgo:** IAM tiene consistencia eventual; repetir la verificación y vigilar CloudTrail unos minutos.
**Rollback:** no se restaura `AdministratorAccess`, que lo puso el atacante.

```bash
# [2.r] Levantar la denegación
for U in $COMPROMISED_USERS; do
  aws iam detach-user-policy --user-name "$U" --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
done
```

## Paso 3. Revocar sesiones

**Objetivo:** invalidar credenciales temporales emitidas antes de ahora. Una sesión de rol no hereda la denegación del usuario que la creó: cada rol asumido necesita la suya.

```bash
# [3] Denegar tokens emitidos antes de este momento
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jq -n --arg now "$NOW" '{Version:"2012-10-17",Statement:[{Sid:"RevokeOlderSessions",Effect:"Deny",Action:"*",Resource:"*",
  Condition:{DateLessThan:{"aws:TokenIssueTime":$now}}}]}' > "$WORK/revoke-sessions.json"
for U in $COMPROMISED_USERS; do
  aws iam put-user-policy --user-name "$U" --policy-name "$INCIDENT-revoke-sessions" --policy-document "file://$WORK/revoke-sessions.json"
done
for R in $COMPROMISED_ROLES; do
  aws iam put-role-policy --role-name "$R" --policy-name "$INCIDENT-revoke-sessions" --policy-document "file://$WORK/revoke-sessions.json"
done
```

**Verificación:** la política existe y, en CloudTrail, las llamadas desde la IP del atacante pasan a `AccessDenied`.

```bash
# [3.v] Política de revocación aplicada
for U in $COMPROMISED_USERS; do aws iam get-user-policy --user-name "$U" --policy-name "$INCIDENT-revoke-sessions" > /dev/null; done
for R in $COMPROMISED_ROLES; do aws iam get-role-policy --role-name "$R" --policy-name "$INCIDENT-revoke-sessions" > /dev/null; done
```

**Riesgo:** en roles de servicio, las cargas legítimas fallan hasta renovar su token. En un rol de instancia, un atacante con acceso al host obtiene un token **nuevo**: ahí la revocación no basta sin el paso 4.
**Rollback**

```bash
# [3.r] Retirar la revocación
for U in $COMPROMISED_USERS; do aws iam delete-user-policy --user-name "$U" --policy-name "$INCIDENT-revoke-sessions"; done
for R in $COMPROMISED_ROLES; do aws iam delete-role-policy --role-name "$R" --policy-name "$INCIDENT-revoke-sessions"; done
```

## Paso 4. Aislar EC2

**Objetivo:** cortar la salida de datos sin apagar. Hay dos pistas de host y **no consta que sean el mismo**: la IP 10.0.2.45 y la instancia del hallazgo DNS. Se resuelven ambas.

**Precondición:** si se va a capturar memoria con SSM, hacerlo antes, o permitir en el SG de cuarentena la salida a los endpoints privados de SSM.

```bash
# [4.1] Resolver la IP interna a instancia y guardar el estado previo
HOST_INSTANCE=$(aws ec2 describe-network-interfaces --filters "Name=addresses.private-ip-address,Values=$SUSPECT_HOST_IP" \
  --query 'NetworkInterfaces[0].Attachment.InstanceId' --output text)
export TARGETS="$(printf '%s\n' "$FINDING_INSTANCE" "$HOST_INSTANCE" | grep '^i-' | sort -u | tr '\n' ' ')"
echo "IP $SUSPECT_HOST_IP -> $HOST_INSTANCE. Objetivos: $TARGETS"
for I in $TARGETS; do
  aws ec2 describe-instances --instance-ids "$I" > "$WORK/instance-$I.json"
  aws ec2 describe-network-interfaces --filters "Name=attachment.instance-id,Values=$I" > "$WORK/enis-$I.json"
done
```

Si 10.0.2.45 devuelve `None`, la interfaz es de una tarea ECS o Lambda: ver su descripción y continuar en el paso 6.

```bash
# [4.2] Sacar la instancia de su Auto Scaling Group para que no la reemplace ni la termine
for I in $TARGETS; do
  ASG=$(aws autoscaling describe-auto-scaling-instances --instance-ids "$I" --query 'AutoScalingInstances[0].AutoScalingGroupName' --output text)
  if [ "$ASG" != "None" ]; then
    echo "$ASG" > "$WORK/asg-$I"
    aws autoscaling detach-instances --instance-ids "$I" --auto-scaling-group-name "$ASG" --no-should-decrement-desired-capacity
  fi
done
```

```bash
# [4.3] SG de cuarentena sin entrada ni salida, aplicado a cada interfaz
for I in $TARGETS; do
  VPC=$(jq -r '.Reservations[0].Instances[0].VpcId' "$WORK/instance-$I.json")
  SG=$(aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$VPC" "Name=group-name,Values=$INCIDENT-quarantine" \
    --query 'SecurityGroups[0].GroupId' --output text)
  if [ "$SG" = "None" ]; then
    SG=$(aws ec2 create-security-group --group-name "$INCIDENT-quarantine" --description "Cuarentena $INCIDENT" --vpc-id "$VPC" --query GroupId --output text)
    aws ec2 revoke-security-group-egress --group-id "$SG" --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]' > /dev/null
  fi
  jq -r '.NetworkInterfaces[].NetworkInterfaceId' "$WORK/enis-$I.json" | while read -r ENI; do
    aws ec2 modify-network-interface-attribute --network-interface-id "$ENI" --groups "$SG"
  done
  aws ec2 create-tags --resources "$I" --tags "Key=Incident,Value=$INCIDENT" "Key=Status,Value=quarantined"
done
```

**El SG no basta.** Las conexiones ya establecidas pueden seguir vivas por el seguimiento de estado (connection tracking). La NACL no guarda estado y las corta:

```bash
# [4.4] Bloquear la IP del atacante en la NACL de cada subred afectada
for I in $TARGETS; do
  SUBNET=$(jq -r '.Reservations[0].Instances[0].SubnetId' "$WORK/instance-$I.json")
  aws ec2 describe-network-acls --filters "Name=association.subnet-id,Values=$SUBNET" --query 'NetworkAcls[0].NetworkAclId' --output text
done | sort -u > "$WORK/nacls"
while read -r ACL; do
  aws ec2 describe-network-acls --network-acl-ids "$ACL" > "$WORK/nacl-$ACL.json"
  for DIR in --egress --ingress; do
    aws ec2 create-network-acl-entry --network-acl-id "$ACL" "$DIR" --rule-number 1 --protocol=-1 --rule-action deny --cidr-block "$ATTACKER_IP/32"
  done
done < "$WORK/nacls"
```

Esto bloquea una IP, no a un atacante que cambie de nodo Tor. El corte general lo da el SG para conexiones nuevas.

**DNS, el canal que queda abierto.** Ni los SG ni las NACL filtran las consultas al resolver de AWS, y el hallazgo es de exfiltración por DNS. Se bloquea el dominio que indica GuardDuty con DNS Firewall:

```bash
# [4.5] SIN ENSAYO: DNS Firewall para el dominio del hallazgo
VPC=$(jq -r '.Reservations[0].Instances[0].VpcId' "$WORK/instance-$FINDING_INSTANCE.json")
DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
FIDS=$(aws guardduty list-findings --detector-id "$DET" --no-paginate --max-results 50 --finding-criteria '{"Criterion":{"type":{"Eq":["Trojan:EC2/DNSDataExfiltration"]}}}' --query 'FindingIds' --output text)
EXFIL_DOMAIN=$(aws guardduty get-findings --detector-id "$DET" --finding-ids $FIDS --query 'Findings[0].Service.Action.DnsRequestAction.Domain' --output text)
DL=$(aws route53resolver create-firewall-domain-list --name "$INCIDENT-exfil" --query FirewallDomainList.Id --output text)
aws route53resolver update-firewall-domains --firewall-domain-list-id "$DL" --operation ADD --domains "$EXFIL_DOMAIN" "*.$EXFIL_DOMAIN"
RG=$(aws route53resolver create-firewall-rule-group --name "$INCIDENT-exfil" --query FirewallRuleGroup.Id --output text)
aws route53resolver create-firewall-rule --firewall-rule-group-id "$RG" --firewall-domain-list-id "$DL" --name block-exfil --priority 1 --action BLOCK --block-response NXDOMAIN
aws route53resolver associate-firewall-rule-group --firewall-rule-group-id "$RG" --vpc-id "$VPC" --priority 101 --name "$INCIDENT-exfil" \
  --query FirewallRuleGroupAssociation.Id --output text > "$WORK/dnsfw-association"
```

**Verificación:** además del bloque, comprobar en Flow Logs que cesan los `ACCEPT` hacia la IP.

```bash
# [4.v] Todas las interfaces solo tienen el SG de cuarentena y la NACL deniega la IP
for I in $TARGETS; do
  test "$(aws ec2 describe-network-interfaces --filters "Name=attachment.instance-id,Values=$I" \
    --query 'NetworkInterfaces[].Groups[].GroupName' --output text | tr '\t' '\n' | sort -u)" = "$INCIDENT-quarantine"
done
while read -r ACL; do
  test "$(aws ec2 describe-network-acls --network-acl-ids "$ACL" \
    --query "length(NetworkAcls[0].Entries[?CidrBlock=='$ATTACKER_IP/32' && RuleAction=='deny'])")" = 2
done < "$WORK/nacls"
```

**Riesgo:** el servicio del host cae. La regla 1 de la NACL afecta a toda la subred, pero solo hacia esa IP. Si ya existe una regla 1, usar otro número inferior a las de permiso.
**Rollback**

```bash
# [4.r] Restaurar SG originales, NACL y pertenencia al ASG
for I in $TARGETS; do
  jq -r '.NetworkInterfaces[] | [.NetworkInterfaceId, ([.Groups[].GroupId] | join(" "))] | @tsv' "$WORK/enis-$I.json" \
    | while IFS=$'\t' read -r ENI GROUPS_; do aws ec2 modify-network-interface-attribute --network-interface-id "$ENI" --groups $GROUPS_; done
  if [ -f "$WORK/asg-$I" ]; then
    aws autoscaling attach-instances --instance-ids "$I" --auto-scaling-group-name "$(cat "$WORK/asg-$I")"
  fi
done
while read -r ACL; do
  for DIR in --egress --ingress; do aws ec2 delete-network-acl-entry --network-acl-id "$ACL" "$DIR" --rule-number 1; done
done < "$WORK/nacls"
```

```bash
# [4.5r] SIN ENSAYO: retirar DNS Firewall
aws route53resolver disassociate-firewall-rule-group --firewall-rule-group-association-id "$(cat "$WORK/dnsfw-association")"
```

Una instancia comprometida **no vuelve a producción**: el rollback solo aplica si se confirma un falso positivo.

## Paso 5. Preservar evidencia

**Objetivo:** copias íntegras e inmutables. La retención COMPLIANCE no la puede acortar nadie, ni root: fijar el plazo con Legal antes de ejecutar.

```bash
# [5.1] Bucket WORM: Object Lock COMPLIANCE, cifrado y sin acceso público
aws s3api create-bucket --bucket "$EVIDENCE_BUCKET" --object-lock-enabled-for-bucket > /dev/null
aws s3api put-public-access-block --bucket "$EVIDENCE_BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$EVIDENCE_BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]}'
aws s3api put-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --object-lock-configuration \
  '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}'
```

Fuera de `us-east-1`, `create-bucket` exige `--create-bucket-configuration LocationConstraint=<región>`.

```bash
# [5.2] Snapshot de todos los volúmenes de cada instancia
for I in $TARGETS; do
  aws ec2 create-snapshots --instance-specification "InstanceId=$I" --description "$INCIDENT $I" \
    --tag-specifications "ResourceType=snapshot,Tags=[{Key=Incident,Value=$INCIDENT},{Key=SourceInstance,Value=$I}]" \
    | tee "$WORK/snapshots-$I.json" | jq -r '.Snapshots[] | [.SnapshotId, .VolumeId] | @tsv'
done
```

```bash
# [5.3] Copiar CloudTrail con sus digests, sellar lo recolectado con SHA-256 y subirlo
aws s3 sync "s3://$TRAIL_BUCKET/${TRAIL_PREFIX:+$TRAIL_PREFIX/}AWSLogs/${TRAIL_ORG_ID:+$TRAIL_ORG_ID/}$ACCOUNT_ID/" "$WORK/cloudtrail/" --only-show-errors
(cd "$WORK" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256)
aws s3 cp "$WORK" "s3://$EVIDENCE_BUCKET/$INCIDENT/" --recursive --only-show-errors
```

```bash
# [5.4] SIN ENSAYO: hallazgos de GuardDuty e integridad de CloudTrail
DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty list-findings --detector-id "$DET" --query FindingIds --output text | xargs -n 50 | while read -r LOTE; do
  if [ -n "$LOTE" ]; then aws guardduty get-findings --detector-id "$DET" --finding-ids $LOTE --output json; fi
done | jq -s '{Findings: map(.Findings[])}' > "$WORK/guardduty.json"
aws cloudtrail validate-logs --trail-arn "$(aws cloudtrail describe-trails --query 'trailList[0].TrailARN' --output text)" --start-time "$HUNT_START" --verbose
```

Repetir [5.3] tras [5.4]. Exportar igual los Flow Logs. Registrar en la cadena de custodia: quién, cuándo (UTC), qué comando, hash y ubicación.

**Verificación**

```bash
# [5.v] Snapshots completados, retención activa, registros de CloudTrail presentes y contenido íntegro
for I in $TARGETS; do
  aws ec2 wait snapshot-completed --snapshot-ids $(jq -r '.Snapshots[].SnapshotId' "$WORK/snapshots-$I.json")
done
test "$(aws s3api get-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --query ObjectLockConfiguration.Rule.DefaultRetention.Mode --output text)" = COMPLIANCE
aws s3 cp "s3://$EVIDENCE_BUCKET/$INCIDENT/MANIFEST.sha256" - > "$WORK.manifest"
if ! grep -q '  \./cloudtrail/CloudTrail/.' "$WORK.manifest"; then
  echo "Sin registros de CloudTrail en la evidencia: revisar TRAIL_BUCKET y TRAIL_PREFIX"; false
fi
(cd "$WORK" && sha256sum --quiet -c "$WORK.manifest")
```

**Riesgo:** el bucket contiene datos personales y credenciales; acceso solo para el equipo forense. Si el volumen usa una CMK, conservarla: sin ella el snapshot es ilegible.
**Rollback:** los objetos bajo COMPLIANCE **no se pueden borrar** hasta vencer el plazo. Es el propósito, no un defecto. Solo son reversibles los snapshots, y únicamente con autorización de Legal:

```bash
# [5.r] Eliminar snapshots (requiere autorización escrita de Legal)
for I in $TARGETS; do
  for S in $(jq -r '.Snapshots[].SnapshotId' "$WORK/snapshots-$I.json"); do aws ec2 delete-snapshot --snapshot-id "$S"; done
done
```

## Paso 6. Retirar la imagen maliciosa de ECS

**Objetivo:** que ninguna tarea use `docker.io/attacker/exfil`. Registrar una definición no la ejecuta: hay que comprobar si llegó a correr. No descargar la imagen en equipos corporativos.

```bash
# [6] Localizar, guardar, detener y dar de baja
for TD in $(aws ecs list-task-definitions --query 'taskDefinitionArns[]' --output text); do
  aws ecs describe-task-definition --task-definition "$TD" --query taskDefinition --output json \
    | jq -r 'select(any(.containerDefinitions[]; .image | contains("attacker/exfil"))) | .taskDefinitionArn'
done > "$WORK/malicious-taskdefs"
cat "$WORK/malicious-taskdefs"
while read -r TD; do
  aws ecs describe-task-definition --task-definition "$TD" > "$WORK/taskdef-$(basename "$TD" | tr ':' '-').json"
  for C in $(aws ecs list-clusters --query 'clusterArns[]' --output text); do
    for T in $(aws ecs list-tasks --cluster "$C" --query 'taskArns[]' --output text); do
      if [ "$(aws ecs describe-tasks --cluster "$C" --tasks "$T" --query 'tasks[0].taskDefinitionArn' --output text)" = "$TD" ]; then
        aws ecs describe-tasks --cluster "$C" --tasks "$T" > "$WORK/task-$(basename "$T").json"
        aws ecs stop-task --cluster "$C" --task "$T" --reason "$INCIDENT" > /dev/null
      fi
    done
  done
  aws ecs deregister-task-definition --task-definition "$TD" > /dev/null
done < "$WORK/malicious-taskdefs"
```

**Verificación:** repetir la búsqueda sobre servicios; si alguno apunta a la definición maliciosa, volver a la revisión anterior con `aws ecs update-service --cluster <c> --service <s> --task-definition <familia:revisión-anterior>`, o ECS seguirá relanzando tareas.

```bash
# [6.v] La definición maliciosa está inactiva
while read -r TD; do
  test "$(aws ecs describe-task-definition --task-definition "$TD" --query taskDefinition.status --output text)" = INACTIVE
done < "$WORK/malicious-taskdefs"
```

**Riesgo:** detener la tarea destruye su almacenamiento efímero. Si está activa y es alcanzable, decidir antes si se captura.
**Rollback:** no procede restaurarla. Si fuera un falso positivo, volver a registrarla desde el JSON guardado.

## Paso 7. Cerrar el bucket y la CMK

**Objetivo:** segunda barrera sobre los datos. **No se desactiva la CMK**: dejaría inoperante producción. `put-bucket-policy` y `put-key-policy` reemplazan la política entera, así que se añade la denegación a la existente.

```bash
# [7] Añadir denegación explícita para las identidades comprometidas
PRINCIPALS=$( { for U in $COMPROMISED_USERS; do echo "arn:aws:iam::$ACCOUNT_ID:user/$U"; done
  for R in $COMPROMISED_ROLES; do echo "arn:aws:iam::$ACCOUNT_ID:role/$R"; done; } | jq -R . | jq -sc .)
aws s3api get-bucket-policy --bucket "$DATA_BUCKET" --query Policy --output text > "$WORK/bucket-policy.json" 2>/dev/null \
  || echo '{"Version":"2012-10-17","Statement":[]}' > "$WORK/bucket-policy.json"
jq --argjson p "$PRINCIPALS" --arg b "arn:aws:s3:::$DATA_BUCKET" '.Statement += [{Sid:"IncidentDeny",Effect:"Deny",Principal:"*",
  Action:"s3:*",Resource:[$b,$b+"/*"],Condition:{ArnEquals:{"aws:PrincipalArn":$p}}}]' "$WORK/bucket-policy.json" > "$WORK/bucket-policy-new.json"
aws s3api put-bucket-policy --bucket "$DATA_BUCKET" --policy "file://$WORK/bucket-policy-new.json"
KEY_ID=$(aws kms describe-key --key-id "$CMK_ALIAS" --query KeyMetadata.KeyId --output text)
aws kms get-key-policy --key-id "$KEY_ID" --policy-name default --query Policy --output text > "$WORK/key-policy.json"
jq --argjson p "$PRINCIPALS" '.Statement += [{Sid:"IncidentDeny",Effect:"Deny",Principal:"*",
  Action:["kms:Decrypt","kms:GenerateDataKey*","kms:CreateGrant","kms:ReEncrypt*"],Resource:"*",
  Condition:{ArnEquals:{"aws:PrincipalArn":$p}}}]' "$WORK/key-policy.json" > "$WORK/key-policy-new.json"
aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy "file://$WORK/key-policy-new.json"
```

Las 12 llamadas a `kms:Decrypt` indican qué se descifró: revisar `requestParameters.encryptionContext` y los `grants` creados.

**Verificación**

```bash
# [7.v] La denegación está en ambas políticas
aws s3api get-bucket-policy --bucket "$DATA_BUCKET" --query Policy --output text | grep -q IncidentDeny
aws kms get-key-policy --key-id "$KEY_ID" --policy-name default --query Policy --output text | grep -q IncidentDeny
```

**Riesgo:** una política de bucket mal formada puede bloquear a todos. Se conserva la original.
**Rollback**

```bash
# [7.r] Restaurar las políticas originales
if [ "$(jq '.Statement | length' "$WORK/bucket-policy.json")" = 0 ]; then
  aws s3api delete-bucket-policy --bucket "$DATA_BUCKET"
else
  aws s3api put-bucket-policy --bucket "$DATA_BUCKET" --policy "file://$WORK/bucket-policy.json"
fi
aws kms put-key-policy --key-id "$KEY_ID" --policy-name default --policy "file://$WORK/key-policy.json"
```

## Criterios para declarar contenido el incidente

- [ ] La identidad usada en T+00:00 está identificada y pasó por los pasos 1 a 3.
- [ ] Sin llamadas exitosas desde la IP del atacante ni desde las identidades afectadas, en ninguna región.
- [ ] Sin tráfico `ACCEPT` hacia la IP ni nuevos hallazgos de exfiltración DNS.
- [ ] Todo usuario, rol, clave, política de confianza, Lambda y regla de EventBridge creados desde `HUNT_START` tienen dueño legítimo.
- [ ] Evidencia en el bucket WORM con su manifiesto verificado.
- [ ] Rotadas las credenciales accesibles desde los hosts y secretos afectados.
- [ ] Revisado el periodo entre `HUNT_START` y T0. Si hay actividad del atacante en él, adelantar `HUNT_START` y repetir el paso 0.

Los rollbacks se ejecutan en orden inverso (7 a 0) y solo tras cumplir esta lista.
