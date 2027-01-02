# Políticas de prevenção (SCPs prontas)

Detectar é metade do trabalho. A outra metade é impedir que o problema volte a nascer.
Estes dois arquivos são SCPs (Service Control Policies) prontas para a sua organização:

| Arquivo | Exercício | O que impede |
|---|---|---|
| `scp-sem-admin-em-service-role.json` | 3 · Nenhum droide nasce com a chave mestra | Anexar `AdministratorAccess` a uma service role (`/service-role/*`, e as roles do lab, `ps-lab-*`) |
| `scp-lambda-url-somente-iam.json` | 5 · A porta aberta para a galáxia | Criar ou alterar uma URL de função Lambda que não use `AWS_IAM` (condição `lambda:FunctionUrlAuthType`) |

## Onde aplicar

Uma SCP é criada e anexada na **conta management** da organização (AWS Organizations → Policies → Service control policies), numa OU ou numa conta. Ela vale para todas as identidades das contas-membro, inclusive administradores. Ela não vale para a própria conta management.

Troque `ps-lab-*` pelo padrão de nome (ou pelo path) das service roles da sua empresa. Se algum time precisa mesmo anexar admin (uma role de break-glass, por exemplo), acrescente uma condição `ArnNotLike` em `aws:PrincipalArn` com a identidade desse time.

## E no laboratório, sem mexer na organização?

Os labs da série rodam numa conta-membro de testes. Para ver o bloqueio sem tocar na management, o `scripts/99_paas_lab_setup.py` cria a role `ps-lab-deployer` com a política de guarda `ps-lab-guardrail`, que tem **as mesmas instruções** destes arquivos (um teste offline confere que elas são iguais). O `scripts/98_paas_exercises.py try-admin` e o `try-url` assumem essa role e tentam o que a SCP impediria: a resposta é `AccessDenied` com "explicit deny".

A diferença: a política de guarda vale só para quem a tem. A SCP vale para a conta inteira.
