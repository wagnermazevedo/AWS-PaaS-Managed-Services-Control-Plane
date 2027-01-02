#!/usr/bin/env python3
"""[04] ALERTAS: o alarme da nave. Sobe (ou tira) a stack ps-control-plane-alerts.

  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 deploy --email-file ~/alerta-email.txt
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 status
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 delete

O que a stack cria (alerts/paas-alerts.yaml): um tópico SNS e três regras do EventBridge que avisam
na hora quando alguém mexe nas roles, nos projetos do CodeBuild ou nas URLs das funções do lab
(inclusive quando a tentativa é bloqueada). O 03_paas_drift.py --check --notify publica no mesmo tópico.

O e-mail vem de um arquivo (--email-file), nunca da linha de comando: assim ele não aparece na tela
nem no histórico. Crie o arquivo FORA da gravação. A AWS manda um e-mail de confirmação: clique em
"Confirm subscription" antes de gravar.

As regras do EventBridge dependem de um trail do CloudTrail ligado (o da organização serve):
o status avisa se não encontrar nenhum.
"""

import argparse
import os

import _bootstrap  # noqa: F401
from botocore.exceptions import ClientError

from lib import mask
from lib.aws import client, session
from lib.io import repo_path
from lib.scope import LAB_PREFIXES

STACK = "ps-control-plane-alerts"
TEMPLATE = repo_path("alerts", "paas-alerts.yaml")
TOPIC = "ps-control-plane-alerts"


def _code(err):
    return err.response.get("Error", {}).get("Code", "")


def describe(cfn):
    try:
        return cfn.describe_stacks(StackName=STACK)["Stacks"][0]
    except ClientError as err:
        if "does not exist" in str(err):
            return None
        raise


def read_email(path):
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        raise SystemExit(f"[ERRO] {path} não existe. Crie fora da gravação: echo 'voce@exemplo.com' > {path}")
    with open(path, encoding="utf-8") as f:
        email = f.read().strip()
    if "@" not in email or " " in email:
        raise SystemExit(f"[ERRO] {path} não tem um e-mail válido (uma linha só)")
    return email


def trail_ok(ct):
    try:
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as err:
        return None, f"não consegui ler os trails ({_code(err)})"
    if not trails:
        return False, "nenhum trail do CloudTrail: sem trail, as regras do EventBridge não recebem as chamadas de API"
    org = any(t.get("IsOrganizationTrail") for t in trails)
    return True, f"{len(trails)} trail(s) visível(is){' (inclui o da organização)' if org else ''}"


def deploy(c, email):
    with open(TEMPLATE, encoding="utf-8") as f:
        body = f.read()
    params = [{"ParameterKey": "AlertEmail", "ParameterValue": email or ""}]
    tags = [{"Key": "ps-lab", "Value": "true"}, {"Key": "ManagedBy", "Value": "aws-paas-managed-services-control-plane"}]
    cfn = c["cloudformation"]
    if describe(cfn):
        try:
            cfn.update_stack(StackName=STACK, TemplateBody=body, Parameters=params, Tags=tags)
            cfn.get_waiter("stack_update_complete").wait(StackName=STACK)
            print(f"[OK] Stack {STACK} atualizada")
        except ClientError as err:
            if "No updates are to be performed" not in str(err):
                raise
            print(f"[OK] Stack {STACK} já estava assim")
    else:
        cfn.create_stack(StackName=STACK, TemplateBody=body, Parameters=params, Tags=tags)
        cfn.get_waiter("stack_create_complete").wait(StackName=STACK)
        print(f"[OK] Stack {STACK} criada: tópico {TOPIC} e 3 regras do EventBridge")
    if email:
        print("[INFO] Confira a caixa de entrada e clique em 'Confirm subscription' (fora da gravação)")
    ok, msg = trail_ok(c["cloudtrail"])
    print(("[OK] " if ok else "[WARN] ") + f"CloudTrail: {msg}")


def status(c):
    stack = describe(c["cloudformation"])
    print(f"Stack {STACK}: {stack['StackStatus'] if stack else 'não existe'}")
    if not stack:
        return
    rules = c["events"].list_rules(NamePrefix="ps-control-plane-").get("Rules", [])
    for r in rules:
        print(f"  regra {r['Name']:<38} {r.get('State')}")
    arn = next((o["OutputValue"] for o in stack.get("Outputs") or [] if o["OutputKey"] == "TopicArn"), None)
    if arn:
        subs = c["sns"].list_subscriptions_by_topic(TopicArn=arn).get("Subscriptions", [])
        confirmed = sum(1 for s in subs if s.get("SubscriptionArn", "").startswith("arn:"))
        print(f"  tópico {TOPIC}: {len(subs)} assinatura(s), {confirmed} confirmada(s)")   # o e-mail nunca é impresso
    ok, msg = trail_ok(c["cloudtrail"])
    print(("  [OK] " if ok else "  [WARN] ") + f"CloudTrail: {msg}")


def delete(c):
    cfn = c["cloudformation"]
    if not describe(cfn):
        print(f"[OK] Stack {STACK} não existia")
        return
    cfn.delete_stack(StackName=STACK)
    cfn.get_waiter("stack_delete_complete").wait(StackName=STACK)
    print(f"[OK] Stack {STACK} apagada (tópico, assinatura e regras)")


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)
    parser = argparse.ArgumentParser(description="Alertas do AWS PaaS & Managed Services Control Plane")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    parser.add_argument("action", choices=["deploy", "status", "delete"])
    parser.add_argument("--email-file", default=None, help="Arquivo com o e-mail que recebe os alertas (ex.: ~/alerta-email.txt)")
    args = parser.parse_args()
    if args.region != "us-east-1":
        print("[WARN] Eventos do IAM só chegam ao EventBridge em us-east-1: a regra das roles não vai disparar nesta região")
    sess = session(args.profile, args.region)
    c = {svc: client(sess, svc) for svc in ("cloudformation", "events", "sns", "cloudtrail")}
    if args.action == "deploy":
        deploy(c, read_email(args.email_file) if args.email_file else None)
    elif args.action == "status":
        status(c)
    else:
        delete(c)


if __name__ == "__main__":
    main()
