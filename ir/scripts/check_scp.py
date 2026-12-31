#!/usr/bin/env python3
"""Comprueba el texto de la SCP de congelamiento del playbook (paso 0.4).

Evalúa solo lo que esa SCP usa: Deny, comodines, ArnNotLike y BoolIfExists. Falla ante cualquier otro
elemento en vez de ignorarlo. No sustituye la prueba de efecto en AWS.

Uso: check_scp.py <scp.json> <playbook.md> <arn-rol-respuesta> <bucket-trail> <bucket-evidencia>
"""
import json
import re
import sys
from pathlib import Path

MAX_CHARS = 10240  # Cuota de AWS Organizations para una SCP

# Lo que haría un administrador sin identificar. Los rollback del playbook se añaden solos.
ATTACK = {
    "paso 1: recuperar credenciales": """iam:CreateAccessKey iam:UpdateAccessKey iam:DeleteAccessKey iam:CreateLoginProfile
        iam:UpdateLoginProfile iam:ChangePassword iam:DeactivateMFADevice iam:EnableMFADevice iam:CreateVirtualMFADevice
        iam:CreateServiceSpecificCredential iam:ResetServiceSpecificCredential iam:UploadSSHPublicKey iam:UploadSigningCertificate""",
    "paso 2: levantar la denegación": """iam:DetachUserPolicy iam:DetachRolePolicy iam:DetachGroupPolicy iam:AttachUserPolicy
        iam:AttachRolePolicy iam:AttachGroupPolicy iam:DeleteUser iam:AddUserToGroup iam:RemoveUserFromGroup iam:PutGroupPolicy
        iam:DeleteGroupPolicy iam:CreatePolicyVersion iam:DeletePolicyVersion iam:SetDefaultPolicyVersion iam:DeletePolicy
        iam:PutUserPermissionsBoundary iam:DeleteUserPermissionsBoundary iam:PutRolePermissionsBoundary iam:DeleteRolePermissionsBoundary""",
    "paso 3: recuperar sesiones": """iam:DeleteUserPolicy iam:DeleteRolePolicy iam:PutUserPolicy iam:PutRolePolicy iam:DeleteRole
        iam:UpdateAssumeRolePolicy sts:GetFederationToken""",
    "acceso nuevo": """iam:CreateUser iam:CreateRole iam:PassRole iam:TagUser iam:TagRole iam:UntagRole iam:CreateSAMLProvider iam:UpdateSAMLProvider
        iam:CreateOpenIDConnectProvider iam:AddClientIDToOpenIDConnectProvider iam:UpdateOpenIDConnectProviderThumbprint
        iam:AddRoleToInstanceProfile iam:UpdateAccountPasswordPolicy iam:DeleteAccountPasswordPolicy rolesanywhere:CreateTrustAnchor
        rolesanywhere:CreateProfile rolesanywhere:UpdateTrustAnchor sso:CreateInstance sso:CreateAccountAssignment
        lambda:UpdateFunctionCode lambda:AddPermission lambda:CreateFunctionUrlConfig
        ssm:SendCommand ssm:StartSession ssm:StartAutomationExecution ssm:ResumeSession
        ssm:CreateAssociation ssm:CreateAssociationBatch ssm:UpdateAssociation ssm:StartAssociationsOnce
        ssm:RegisterTaskWithMaintenanceWindow ssm:UpdateMaintenanceWindowTask ssm:UpdateDocument
        codebuild:StartBuild codebuild:StartBuildBatch codebuild:UpdateProject
        s3:PutObjectAcl ecs:DeleteTaskDefinitions securityhub:CreateAutomationRule securityhub:BatchUpdateFindings
        ec2-instance-connect:SendSSHPublicKey ecs:ExecuteCommand
        ec2:RunInstances ec2:StartInstances ec2:CreateFleet ec2:RequestSpotInstances ec2:RequestSpotFleet ec2:CreateLaunchTemplateVersion
        ec2:ModifyLaunchTemplate autoscaling:CreateAutoScalingGroup autoscaling:UpdateAutoScalingGroup
        ec2:AssociateIamInstanceProfile ec2:ReplaceIamInstanceProfileAssociation ec2:ModifyInstanceMetadataOptions
        events:PutRule events:PutTargets""",
    "salir de la SCP": """organizations:LeaveOrganization organizations:DetachPolicy organizations:DeletePolicy organizations:UpdatePolicy
        account:CloseAccount account:EnableRegion""",
    "paso 4: romper el aislamiento": """ec2:ModifyNetworkInterfaceAttribute ec2:ModifyInstanceAttribute ec2:AttachNetworkInterface
        ec2:AuthorizeSecurityGroupEgress ec2:AuthorizeSecurityGroupIngress ec2:ModifySecurityGroupRules ec2:CreateNetworkAclEntry
        ec2:ReplaceNetworkAclEntry ec2:DeleteNetworkAclEntry ec2:ReplaceNetworkAclAssociation ec2:TerminateInstances ec2:StopInstances
        ec2:RebootInstances ec2:CreateReplaceRootVolumeTask autoscaling:AttachInstances route53resolver:DisassociateFirewallRuleGroup
        route53resolver:AssociateFirewallRuleGroup route53resolver:UpdateFirewallRule route53resolver:DeleteFirewallRule
        route53resolver:CreateFirewallRule route53resolver:UpdateFirewallDomains route53resolver:ImportFirewallDomains""",
    "paso 5: destruir o filtrar evidencia": """ec2:DeleteSnapshot ec2:DeleteVolume ec2:DetachVolume ec2:ModifySnapshotAttribute
        ec2:ModifySnapshotTier ec2:UnlockSnapshot ec2:ModifyImageAttribute rds:ModifyDBSnapshotAttribute rds:ModifyDBClusterSnapshotAttribute
        ec2:DeleteFlowLogs s3:DeleteBucket s3:BypassGovernanceRetention s3:PutBucketObjectLockConfiguration s3:PutLifecycleConfiguration
        s3:PutBucketVersioning s3:PutReplicationConfiguration s3:PutEncryptionConfiguration logs:DeleteLogGroup logs:DeleteLogStream
        logs:PutRetentionPolicy""",
    "paso 6: reactivar la imagen": """ecs:RegisterTaskDefinition ecs:RegisterDaemonTaskDefinition ecs:RunTask ecs:StartTask ecs:CreateService
        ecs:UpdateService ecr:PutImage ecr:SetRepositoryPolicy""",
    "paso 7: reabrir bucket y CMK": """s3:PutBucketPolicy s3:DeleteBucketPolicy s3:PutBucketAcl s3:PutBucketPublicAccessBlock
        s3:PutAccountPublicAccessBlock s3:PutAccessPointPolicy s3:CreateAccessGrant kms:PutKeyPolicy kms:CreateGrant kms:ScheduleKeyDeletion
        kms:DisableKey kms:DisableKeyRotation kms:DeleteImportedKeyMaterial kms:UpdateAlias kms:DeleteAlias kms:ReplicateKey""",
    "cegar la detección": """cloudtrail:DeleteTrail cloudtrail:StopLogging cloudtrail:UpdateTrail cloudtrail:PutEventSelectors
        guardduty:DeleteDetector guardduty:UpdateDetector guardduty:CreateFilter guardduty:CreateIPSet guardduty:ArchiveFindings
        guardduty:DisassociateFromAdministratorAccount guardduty:StopMonitoringMembers config:StopConfigurationRecorder
        config:PutConfigurationRecorder config:DeleteConfigurationRecorder config:DeleteDeliveryChannel securityhub:DisableSecurityHub
        securityhub:BatchDisableStandards access-analyzer:DeleteAnalyzer logs:DeleteMetricFilter logs:DeleteSubscriptionFilter
        cloudwatch:DeleteAlarms cloudwatch:DisableAlarmActions cloudwatch:PutAlarmMuteRule events:DeleteRule events:DisableRule
        events:RemoveTargets sns:DeleteTopic sns:Unsubscribe sns:SetTopicAttributes""",
}
# Lo que las cargas en marcha y la investigación necesitan: no debe quedar denegado.
LEGITIMATE = """iam:GetUser iam:ListUsers iam:SimulatePrincipalPolicy iam:GenerateCredentialReport sts:AssumeRole sts:GetCallerIdentity
    s3:GetObject s3:PutObject s3:DeleteObject kms:Decrypt kms:GenerateDataKey logs:PutLogEvents logs:CreateLogStream
    cloudwatch:PutMetricData events:PutEvents sns:Publish ec2:DescribeInstances ec2:CreateNetworkInterface ecs:SubmitTaskStateChange
    ecs:RegisterContainerInstance ecs:UpdateTaskProtection ssm:GetParameters secretsmanager:GetSecretValue config:PutEvaluations
    lambda:InvokeFunction ecr:BatchGetImage cloudtrail:LookupEvents guardduty:GetFindings"""


def like(pattern, value, flags=0):
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value, flags | re.S) is not None


def as_list(value):
    return value if isinstance(value, list) else [value]


def condition_met(condition, context):
    for operator, keys in condition.items():
        for key, expected in keys.items():
            actual = context.get(key)
            if operator == "ArnNotLike":
                met = actual is None or not any(like(e, actual) for e in as_list(expected))
            elif operator == "BoolIfExists":
                met = actual is None or actual in as_list(expected)
            else:
                sys.exit(f"Operador no contemplado: {operator}")
            if not met:
                return False
    return True


def denied(policy, principal, action, resource="arn:aws:any:::recurso", **extra):
    context = {"aws:PrincipalArn": principal, **extra}
    for s in policy["Statement"]:
        if s["Effect"] != "Deny" or set(s) - {"Sid", "Effect", "Action", "Resource", "Condition"}:
            sys.exit(f"Sentencia no contemplada: {s.get('Sid')}")
        if (any(like(a, action, re.I) for a in as_list(s["Action"]))
                and any(like(r, resource) for r in as_list(s["Resource"]))
                and condition_met(s.get("Condition", {}), context)):
            return True
    return False


def playbook_actions(text, rollback):
    """Llamadas que modifican algo en los bloques de los pasos 1 a 7, como acciones IAM."""
    actions = set()
    for tag, code in re.findall(r"```bash\n# \[([\w.]+)\][^\n]*\n(.*?)```", text, re.S):
        if tag[0] not in "1234567" or tag.endswith("r") != rollback:
            continue
        for service, command in re.findall(r"\baws ([a-z0-9-]+) ([a-z0-9-]+)", code):
            if service == "s3" or re.match(r"(get|list|describe|wait|validate)\b", command):
                continue
            actions.add(f"{ {'s3api': 's3'}.get(service, service) }:{''.join(w.capitalize() for w in command.split('-'))}")
    return actions


def main():
    scp, playbook, role, trail, evidence = sys.argv[1:]
    raw, text = Path(scp).read_text().strip(), Path(playbook).read_text()
    policy = json.loads(raw)
    compact = json.dumps(policy, separators=(",", ":"))
    account = role.split(":")[4]
    principals = {name: f"arn:aws:iam::{account}:{name}" for name in ("user/admin-sin-identificar", "role/admin-sin-identificar", "root")}
    undo, forward = playbook_actions(text, True), playbook_actions(text, False)
    if not undo or not forward:
        sys.exit("No se extrajeron acciones del playbook")
    groups = {"rollback del playbook": sorted(undo), **{k: v.split() for k, v in ATTACK.items()}}
    evidence_calls = [(a, f"arn:aws:s3:::{b}/objeto") for b in (trail, evidence) for a in ("s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObject")]

    errors = []
    if len(compact) > MAX_CHARS:
        errors.append(f"tamaño {len(compact)} > {MAX_CHARS}")
    for group, actions in groups.items():
        for name, arn in principals.items():
            errors += [f"{group}: {name} puede {a}" for a in actions if not denied(policy, arn, a)]
    for name, arn in principals.items():
        errors += [f"evidencia: {name} puede {a} en {r}" for a, r in evidence_calls if not denied(policy, arn, a, r)]
        errors += [f"daño colateral: {name} no puede {a}" for a in LEGITIMATE.split() if denied(policy, arn, a)]
        if denied(policy, arn, "kms:CreateGrant", **{"kms:GrantIsForAWSResource": "true"}):
            errors.append("daño colateral: los servicios de AWS no pueden crear grants")
    everything = {a for v in groups.values() for a in v} | forward
    errors += [f"rol de respuesta bloqueado: {a}" for a in sorted(everything) if denied(policy, role, a)]
    errors += [f"rol de respuesta bloqueado: {a} en {r}" for a, r in evidence_calls if denied(policy, role, a, r)]
    if errors:
        print("\n".join(sorted(set(errors))))
        sys.exit(1)
    print(f"{len({a for v in groups.values() for a in v})} acciones del atacante denegadas, {len(undo)} de ellas de los rollback; "
          f"{len(everything)} permitidas al rol de respuesta; {len(LEGITIMATE.split())} legítimas sin afectar; "
          f"{len(compact)} de {MAX_CHARS} caracteres")


if __name__ == "__main__":
    main()
