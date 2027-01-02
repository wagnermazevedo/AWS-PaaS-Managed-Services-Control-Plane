#!/usr/bin/env python3
"""[03] DRIFT: guarda o estado aprovado e avisa quando ele muda.

  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region us-east-1 --baseline
  python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region us-east-1 --check --notify

--baseline  faz o scan (somente leitura) e grava o resultado de cada controle em outputs/drift_baseline.yaml.
            Rode depois do apply: é a foto do "estava certo".
--check     faz o scan de novo e compara com a foto. Mostra:
              DRIFT         estava PASS e agora está FAIL (alguém mexeu, ou a regra ficou mais esperta)
              NOVO          recurso que não existia na foto e já nasce FAIL
              EXCECAO       exceção com o pacote de tags incompleto ou vencido (não vale mais)
              CORRIGIDO     estava FAIL e agora está PASS
--notify    com --check, publica o resumo no tópico SNS ps-control-plane-alerts (criado pelo 04_paas_alerts.py).

Quem corrige continua sendo o ciclo scan, plan e remediate: o drift só acende a luz.
Este script não altera nenhum recurso. A mensagem do alerta leva só nomes, nunca valores.
"""

import argparse
import os
from datetime import datetime, timezone

import _bootstrap  # noqa: F401
from botocore.exceptions import ClientError

from lib import API_VERSION, mask
from lib.aws import SERVICES, client, session
from lib.io import DEFAULT_OUTPUTS, load_yaml, markdown_table, new_run_dir, repo_path, utc_timestamp, write_json, write_text, write_yaml
from lib.rules import RulesError, load_rules
from lib.scope import LAB_PREFIXES, learn_resource_names, partition
from scanner.checks import evaluate

BASELINE = "drift_baseline.yaml"
TOPIC = "ps-control-plane-alerts"
FIELDS = ["change", "control", "resource", "before", "now", "detail"]


def key_of(item):
    res = item.get("resource") or {}
    return f"{item['control']}|{res.get('name') or res.get('id') or '-'}"


def snapshot(clients, rules_doc, ctx):
    _, items = evaluate(clients, rules_doc, ctx)
    learn_resource_names(i.get("resource") for i in items)
    out = {}
    for item in items:
        state = item.get("verified_state") or {}
        exc = item.get("exception") or {}
        out[key_of(item)] = {"status": item["status"], "reason": state.get("reason", ""),
                             "exceptionProblems": exc.get("problems") or [] if exc else []}
    return out


def compare(base, now):
    changes = []
    for key, cur in sorted(now.items()):
        control, resource = key.split("|", 1)
        old = base.get(key)
        row = {"control": control, "resource": resource, "now": f"{cur['status']} {cur['reason']}".strip(),
               "before": f"{old['status']} {old['reason']}".strip() if old else "-", "detail": ""}
        if cur["exceptionProblems"]:
            changes.append(dict(row, change="EXCECAO", detail="; ".join(cur["exceptionProblems"])))
        if cur["status"] != "FAIL" and not (old and old["status"] == "FAIL" and cur["status"] == "PASS"):
            continue
        if cur["status"] == "PASS":
            changes.append(dict(row, change="CORRIGIDO"))
        elif old is None:
            changes.append(dict(row, change="NOVO"))
        elif old["status"] != "FAIL":
            changes.append(dict(row, change="DRIFT"))
    order = {"DRIFT": 0, "NOVO": 1, "EXCECAO": 2, "CORRIGIDO": 3}
    return sorted(changes, key=lambda c: (order[c["change"]], len(c["control"]), c["control"], c["resource"]))


def notify(clients, ctx, changes):
    alerts = [c for c in changes if c["change"] != "CORRIGIDO"]
    if not alerts:
        return "[INFO] Nada para avisar: nenhum drift"
    arn = f"arn:{ctx['partition']}:sns:{ctx['region']}:{ctx['account']}:{TOPIC}"
    lines = [f"{c['change']}: {c['control']} em {c['resource']} ({c['before']} -> {c['now']}) {c['detail']}".strip() for c in alerts]
    try:
        clients["sns"].publish(TopicArn=arn, Subject=f"[PaaS Control Plane] {len(alerts)} mudança(s) desde a linha de base",
                               Message="\n".join(lines) + "\n\nQuem corrige é o ciclo: 00 scan, 01 plan, 02 remediate.")
    except ClientError as err:
        code = err.response.get("Error", {}).get("Code", "")
        if code in ("NotFound", "NotFoundException", "AuthorizationError"):
            return f"[WARN] Alerta não enviado ({code}): crie o tópico com o 04_paas_alerts.py deploy"
        raise
    return f"[OK] Alerta enviado para o tópico {TOPIC} ({len(alerts)} item(ns))"


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)
    parser = argparse.ArgumentParser(description="AWS PaaS & Managed Services Drift (não altera recursos)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--baseline", action="store_true", help="Grava a foto do estado aprovado")
    mode.add_argument("--check", action="store_true", help="Compara o estado de agora com a foto")
    parser.add_argument("--notify", action="store_true", help="Com --check: publica o resumo no SNS")
    parser.add_argument("--rules", default=repo_path("config", "paas_map.yaml"))
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUTS)
    args = parser.parse_args()

    try:
        rules_doc = load_rules(args.rules)
    except (RulesError, FileNotFoundError) as err:
        raise SystemExit(f"[ERRO] Mapa de PaaS inválido: {err}")
    sess = session(args.profile, args.region)
    clients = {svc: client(sess, svc) for svc in SERVICES}
    account = clients["sts"].get_caller_identity().get("Account")
    ctx = {"region": args.region, "partition": partition(args.region), "account": account}
    path = os.path.join(args.output_dir, BASELINE)
    now = snapshot(clients, rules_doc, ctx)

    if args.baseline:
        write_yaml(path, {"apiVersion": API_VERSION, "kind": "PaasDriftBaseline",
                          "metadata": {"createdAt": utc_timestamp(), "region": args.region, "callerAccountId": account},
                          "spec": {"items": now}})
        fails = sum(1 for v in now.values() if v["status"] == "FAIL")
        print(f"[OK] Linha de base gravada: {len(now)} item(ns), {fails} FAIL já conhecido(s) (os manuais e as exceções)")
        print("     Próximo passo, depois de qualquer mudança:")
        print(f"     python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region {args.region} --check --notify")
        return

    if not os.path.exists(path):
        raise SystemExit("[ERRO] Sem linha de base. Rode antes com --baseline (depois do apply).")
    base_doc = load_yaml(path)
    meta = base_doc.get("metadata") or {}
    if meta.get("region") != args.region or meta.get("callerAccountId") not in (None, account):
        raise SystemExit("[ERRO] A linha de base é de outra conta ou região. Rode --baseline aqui.")
    changes = compare((base_doc.get("spec") or {}).get("items") or {}, now)

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"[OK] Drift check · linha de base de {meta.get('createdAt')} · agora {stamp}")
    print(f" - Itens avaliados: {len(now)} · mudanças: {len(changes)}")
    if changes:
        print(f"   {'MUDANÇA':<10} {'CONTROLE':<8} {'RECURSO':<24} {'ANTES':<28} AGORA")
        for c in changes:
            extra = f"  ({c['detail']})" if c["detail"] else ""
            print(f"   {c['change']:<10} {c['control']:<8} {c['resource']:<24} {c['before']:<28} {c['now']}{extra}")
    else:
        print("   Nenhuma mudança desde a linha de base.")
    out_dir = new_run_dir(args.output_dir, utc_timestamp())
    write_json(os.path.join(out_dir, "paas_drift_report.json"),
               {"apiVersion": API_VERSION, "kind": "PaasDriftReport", "metadata": {"baseline": meta, "region": args.region},
                "spec": {"changes": changes}})
    write_text(os.path.join(out_dir, "summary.md"), f"# PaaS & Managed Services Drift · {stamp}\n\n" + markdown_table(changes, FIELDS))
    if args.notify:
        print(notify(clients, ctx, changes))


if __name__ == "__main__":
    main()
