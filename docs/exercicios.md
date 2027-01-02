# Exercícios do episódio 8: detectar, e depois impedir ou avisar

Cinco exercícios, todos no mesmo laboratório e numa **conta de testes**. Cada um junta as duas metades do trabalho: **detectar** o problema e **impedir** que ele volte (ou, quando impedir não dá, **avisar** na hora).

Antes de começar, rode o ciclo uma vez e tire a foto do estado aprovado:

```bash
cd ~
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/99_paas_lab_setup.py --region us-east-1 --yes
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/00_paas_scan.py --region us-east-1
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/01_paas_plan.py
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/02_paas_remediate.py --region us-east-1 --mode apply
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region us-east-1 --baseline
```

E, se quiser receber os alertas por e-mail, suba o alarme da nave. O e-mail fica num arquivo, nunca na linha de comando:

```bash
cd ~
echo 'voce@exemplo.com' > ~/alerta-email.txt
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 deploy --email-file ~/alerta-email.txt
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 status
```

Confirme a assinatura no e-mail que a AWS manda. As regras do EventBridge precisam de um **trail do CloudTrail** ligado (o da organização serve); o `status` avisa se não achar nenhum.

O script `98_paas_exercises.py` faz o papel do **colega apressado**: ele comete, no laboratório, os erros de cada exercício.

| # | Exercício | Detectar | Impedir ou avisar |
|---|---|---|---|
| 1 | O droide que não fala português | `SENHA_DO_BANCO` em texto puro; o PS.2 só pega depois de aprender `*SENHA*` | Alerta na hora (EventBridge) e no `03 --check` |
| 2 | O droide trocou de chefe | Drift na trust do `ps-lab-r2d2` (PS.7) | Alerta na hora e no `03 --check`; o ciclo põe a condição de volta |
| 3 | Nenhum droide nasce com a chave mestra | PS.6: `ps-lab-r2d2` com `AdministratorAccess` | SCP que impede anexar admin a service role |
| 4 | Licença para modo privilegiado | PS.1: projeto privilegiado | Exceção só vale com o pacote de tags completo; faltou, alerta |
| 5 | A porta aberta para a galáxia | PS.8: `ps-lab-holonet` com URL `AuthType NONE` | SCP que impede criar URL que não seja `AWS_IAM` |

---

## 1. O droide que não fala português

**O problema.** O PS.2 reconhece segredo pelo nome da variável: `*PASSWORD*`, `*SECRET*`, `*TOKEN*`… Mas o seu time escreve em português. `SENHA_DO_BANCO` passa batido.

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
python3 $R/scripts/98_paas_exercises.py --region us-east-1 senha
python3 $R/scripts/03_paas_drift.py --region us-east-1 --check
```

Nenhuma mudança: a regra ainda não sabe português. Ensine a regra (é só um padrão a mais no arquivo do controle) e confira de novo:

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
sed -i 's/name_patterns: \[/name_patterns: ["*SENHA*", /' $R/config/controls/PS.2.yaml
grep name_patterns $R/config/controls/PS.2.yaml
python3 $R/scripts/03_paas_drift.py --region us-east-1 --check --notify
```

Agora aparece `DRIFT PS.2 ps-lab-droid-factory`, e o alerta vai para o e-mail (só o nome da variável, nunca o valor). Quem corrige é o ciclo de sempre: `00`, `01` e `02 --mode apply` mandam a `SENHA_DO_BANCO` para o Parameter Store.

**Avisar na hora.** Com o `04_paas_alerts.py deploy`, o `senha` já dispara um e-mail no momento do `UpdateProject`: "projeto alterado, confira se entrou segredo em texto puro". O alerta leva só o nome do projeto. Nunca mande o evento inteiro: o `requestParameters` do CodeBuild pode trazer o valor das variáveis.

**Para ir além:** acrescente `*CHAVE*` e `*TOKEN_*`, e pense no que mais o seu time escreve em português.

## 2. O droide trocou de chefe

**O problema.** O PS.7 pôs `aws:SourceAccount` na trust do R2-D2. Semanas depois, alguém "simplifica" a trust e tira a condição. É **drift**: estava certo, e deixou de estar.

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
python3 $R/scripts/98_paas_exercises.py --region us-east-1 trust
python3 $R/scripts/03_paas_drift.py --region us-east-1 --check --notify
```

Aparece `DRIFT PS.7 ps-lab-r2d2 PASS OK -> FAIL CONFUSED_DEPUTY_RISK`. Com os alertas ligados, o e-mail do `UpdateAssumeRolePolicy` chegou antes mesmo do `--check`. Para pôr a condição de volta:

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
python3 $R/scripts/00_paas_scan.py --region us-east-1 && python3 $R/scripts/01_paas_plan.py && python3 $R/scripts/02_paas_remediate.py --region us-east-1 --mode apply
python3 $R/scripts/03_paas_drift.py --region us-east-1 --check
```

**Para ir além:** agende o `03 --check --notify` (EventBridge Scheduler com uma task do ECS Fargate, por exemplo) para rodar todo dia.

## 3. Nenhum droide nasce com a chave mestra

**O problema.** O PS.6 acha a service role com `AdministratorAccess`, mas é MANUAL: tirar o admin pode parar o pipeline. O que dá para fazer já é **impedir que a próxima nasça assim**.

A prevenção é a SCP [`politicas/scp-sem-admin-em-service-role.json`](../politicas/scp-sem-admin-em-service-role.json): ninguém anexa `AdministratorAccess` a uma service role. SCP é aplicada pela conta management. Para ver o efeito na conta-membro do lab, a role `ps-lab-deployer` tem a política de guarda `ps-lab-guardrail`, com a mesma instrução:

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
python3 $R/scripts/98_paas_exercises.py --region us-east-1 try-admin
```

Resposta: `[BLOQUEADO] ... AccessDenied (explicit deny)`. Se passar, o script desfaz na hora e avisa.

**Para ir além:** o PS.6 também acha `Allow *` em `*` numa política inline, e a SCP não pega `iam:PutRolePolicy`. Como você fecharia esse buraco?

## 4. Licença para modo privilegiado

**O problema.** O K-2SO roda em modo privilegiado com exceção e dono. Mas uma exceção sem prazo vira permanente.

**O pacote de tags.** No `config/paas_map.yaml`, a exceção só vale com `exception-owner` **e** `exception-expires` (AAAA-MM-DD, no futuro). Tire uma tag, ou ponha uma data vencida, e veja a exceção virar MANUAL no plano e `EXCECAO` no `03 --check --notify`:

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
aws codebuild batch-get-projects --names ps-lab-k2so --region us-east-1 --query "projects[0].tags" --output table
python3 $R/scripts/03_paas_drift.py --region us-east-1 --check --notify
```

**Para ir além:** crie uma regra do AWS Config `REQUIRED_TAGS` com escopo na tag `ps-exception`, e uma regra do EventBridge em "Config Rules Compliance Change" com `NON_COMPLIANT`. É o mesmo padrão do episódio 7.

## 5. A porta aberta para a galáxia

**O problema.** Uma URL de função Lambda com `AuthType NONE`: qualquer um com o endereço chama a função, que roda com a role dela. O **PS.8** detecta (MANUAL: um webhook de verdade vira exceção com o pacote de tags). No lab, a `ps-lab-holonet` tem essa URL, mas não é chamável de verdade: não tem permissão pública de invocação e a concorrência reservada é 0.

O passo a passo de como o PS.8 foi escrito está em [desafio-ps8.md](desafio-ps8.md).

**Impedir que nasça.** A SCP [`politicas/scp-lambda-url-somente-iam.json`](../politicas/scp-lambda-url-somente-iam.json) usa a condição `lambda:FunctionUrlAuthType`: criar ou alterar uma URL que não seja `AWS_IAM` é negado. No lab, a mesma instrução está na `ps-lab-guardrail`:

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
python3 $R/scripts/98_paas_exercises.py --region us-east-1 try-url
```

Resposta: `[BLOQUEADO]` para `NONE` e `[PERMITIDO]` para `AWS_IAM` (a URL é apagada em seguida). A guarda barra só a porta aberta.

---

## No final

```bash
cd ~
R=~/AWS-PaaS-Managed-Services-Control-Plane
git -C $R checkout config/controls/PS.2.yaml
python3 $R/scripts/99_paas_lab_setup.py --region us-east-1 --destroy
rm -f ~/alerta-email.txt
```

O `--destroy` apaga também a stack de alertas (tópico, assinatura e regras).
