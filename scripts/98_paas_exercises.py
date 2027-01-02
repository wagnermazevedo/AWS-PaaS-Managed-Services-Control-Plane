#!/usr/bin/env python3
"""[98] EXERCÍCIOS: o colega apressado. Faz no laboratório os erros (e as tentativas) dos exercícios do ep. 8.

  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/98_paas_exercises.py --region us-east-1 senha
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/98_paas_exercises.py --region us-east-1 trust
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/98_paas_exercises.py --region us-east-1 try-admin
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/98_paas_exercises.py --region us-east-1 try-url

senha      Exercício 1: acrescenta SENHA_DO_BANCO, em texto puro, no ps-lab-droid-factory. O PS.2 só pega
           depois que você acrescentar "*SENHA*" ao name_patterns de config/controls/PS.2.yaml.
trust      Exercício 2: "simplifica" a trust policy do ps-lab-r2d2, tirando o aws:SourceAccount. É o drift.
try-admin  Exercício 3: veste a role ps-lab-deployer e tenta anexar AdministratorAccess ao ps-lab-c3po.
           A política de guarda (a mesma instrução da SCP de politicas/) bloqueia.
try-url    Exercício 5: veste a ps-lab-deployer e tenta abrir uma URL sem autenticação (NONE) no
           ps-lab-mouse-droid. Bloqueada. Depois tenta com AWS_IAM, que passa, e apaga a URL em seguida.

Só mexe em recursos do laboratório (ps-lab-*). O valor da senha é falso e nunca aparece na tela.
Se uma tentativa que devia ser bloqueada passar, o script desfaz na hora e avisa.
"""

import argparse
import json

import _bootstrap  # noqa: F401
from botocore.exceptions import ClientError

from lib import mask
from lib.aws import assumed_session, client, session
from lib.scope import LAB_PREFIXES, partition
from scanner.checks import DEPUTY_CONDITION_KEYS, statements

FACTORY, R2D2, C3PO, DEPLOYER, MOUSE = "ps-lab-droid-factory", "ps-lab-r2d2", "ps-lab-c3po", "ps-lab-deployer", "ps-lab-mouse-droid"
FAKE_VALUE = "lab-not-a-real-password"


def _code(err):
    return err.response.get("Error", {}).get("Code", "")


def _denied(err):
    msg = err.response.get("Error", {}).get("Message", "")
    kind = "explicit deny" if "explicit deny" in msg else "sem permissão"
    return f"{_code(err)} ({kind})"


def senha(c):
    cb = c["codebuild"]
    project = cb.batch_get_projects(names=[FACTORY])["projects"][0]
    env = dict(project["environment"])
    variables = [dict(v) for v in env.get("environmentVariables") or []]
    if any(v["name"] == "SENHA_DO_BANCO" for v in variables):
        print(f"[OK] {FACTORY} já tinha SENHA_DO_BANCO")
        return
    variables.append({"name": "SENHA_DO_BANCO", "value": FAKE_VALUE, "type": "PLAINTEXT"})
    env["environmentVariables"] = variables
    cb.update_project(name=FACTORY, environment=env)
    print(f"[FEITO] O colega apressado pôs SENHA_DO_BANCO, em texto puro, no {FACTORY}")


def trust(c):
    iam = c["iam"]
    doc = iam.get_role(RoleName=R2D2)["Role"]["AssumeRolePolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    removed = 0
    stmts = statements(doc)
    for s in stmts:
        for op, conds in list((s.get("Condition") or {}).items()):
            for key in [k for k in conds if k.lower() in DEPUTY_CONDITION_KEYS]:
                del conds[key]
                removed += 1
            if not conds:
                del s["Condition"][op]
        if "Condition" in s and not s["Condition"]:
            del s["Condition"]
    doc["Statement"] = stmts
    if not removed:
        print(f"[OK] A trust do {R2D2} já não conferia a conta de origem")
        return
    iam.update_assume_role_policy(RoleName=R2D2, PolicyDocument=json.dumps(doc))
    print(f"[FEITO] O colega apressado 'simplificou' a trust do {R2D2}: tirou a conferência da conta de origem")


def _as_deployer(c):
    arn = f"arn:{c['partition']}:iam::{c['account']}:role/{DEPLOYER}"
    print(f"[INFO] Vestindo a role {DEPLOYER} (com a política de guarda ps-lab-guardrail)")
    return assumed_session(c["session"], arn, "ep8-colega-apressado")


def try_admin(c):
    iam = client(_as_deployer(c), "iam")
    admin = f"arn:{c['partition']}:iam::aws:policy/AdministratorAccess"
    try:
        iam.attach_role_policy(RoleName=C3PO, PolicyArn=admin)
    except ClientError as err:
        if _code(err) not in ("AccessDenied", "AccessDeniedException"):
            raise
        print(f"[BLOQUEADO] anexar AdministratorAccess ao {C3PO}: {_denied(err)}")
        return
    iam.detach_role_policy(RoleName=C3PO, PolicyArn=admin)
    print(f"[ATENÇÃO] Não bloqueou! AdministratorAccess foi anexada e já tirada do {C3PO}. Confira a ps-lab-guardrail.")


def try_url(c):
    lam = client(_as_deployer(c), "lambda")
    try:
        lam.create_function_url_config(FunctionName=MOUSE, AuthType="NONE")
    except ClientError as err:
        if _code(err) not in ("AccessDenied", "AccessDeniedException"):
            raise
        print(f"[BLOQUEADO] URL sem autenticação (NONE) no {MOUSE}: {_denied(err)}")
    else:
        lam.delete_function_url_config(FunctionName=MOUSE)
        print(f"[ATENÇÃO] Não bloqueou! A URL NONE foi criada e já apagada no {MOUSE}. Confira a ps-lab-guardrail.")
        return
    try:
        lam.create_function_url_config(FunctionName=MOUSE, AuthType="AWS_IAM")
    except ClientError as err:
        if _code(err) != "ResourceConflictException":
            raise
    lam.delete_function_url_config(FunctionName=MOUSE)
    print(f"[PERMITIDO] URL com AWS_IAM no {MOUSE}: a guarda só barra a porta aberta (URL apagada em seguida)")


ACTIONS = {"senha": senha, "trust": trust, "try-admin": try_admin, "try-url": try_url}


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)
    parser = argparse.ArgumentParser(description="Exercícios do ep. 8 no laboratório (conta de testes)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    parser.add_argument("exercise", choices=list(ACTIONS))
    args = parser.parse_args()
    sess = session(args.profile, args.region)
    c = {svc: client(sess, svc) for svc in ("codebuild", "iam", "sts")}
    c.update(session=sess, region=args.region, partition=partition(args.region),
             account=c["sts"].get_caller_identity()["Account"])
    ACTIONS[args.exercise](c)


if __name__ == "__main__":
    main()
