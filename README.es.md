# AWS PaaS & Managed Services Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <b>Español</b> •
  <a href="README.md">Português / English</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topología del PaaS & Managed Services Control Plane" width="900">
</p>

---

## 🌎 Español

En el episodio anterior cerramos la red. Pero, adentro, los servicios administrados de AWS trabajan por ti: CodeBuild compila, SageMaker entrena, RDS guarda. Y cada uno actúa **con una role tuya**.

**AWS entrega la base segura. Tú la optimizas.** La configuración que eliges para tus proyectos, notebooks, bases de datos y service roles es tu parte del modelo de responsabilidad compartida, y es justamente lo que este módulo revisa: una contraseña en texto plano en una variable de CodeBuild, una service role con AdministratorAccess "porque el pipeline no corría", una base de datos con dirección pública.

"Estos no son los droides que buscas." En realidad, son exactamente ellos.

> **Todo droide trabaja para alguien. Descubre para quién, y con qué llave.**

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta guía en español cubre las **instrucciones de uso**. Permisos, cómo agregar un control y la estructura completa están en el [README principal](README.md) (portugués e inglés).
>
> ⚠️ **Ejecútalo en una cuenta de pruebas.** El laboratorio crea proyectos y roles inseguros a propósito, todos con la etiqueta `ps-lab=true`.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### Los controles de este episodio

| Control | Qué verifica | Decisión | Acción |
|---|---|---|---|
| PS.1 | Proyecto de CodeBuild en modo privilegiado | MANUAL | Runbook: excepción con responsable para quien construye imágenes, o un builder sin daemon |
| PS.2 | Variable PLAINTEXT con cara de secreto | AUTO | Guarda el valor como SecureString en `/ps-control-plane/<proyecto>/<VARIABLE>`, da `ssm:GetParameters` solo en esa ruta a la service role y cambia la variable a `PARAMETER_STORE` |
| PS.3 | Proyecto de CodeBuild sin log de build | AUTO | Crea `/aws/codebuild/<proyecto>` con retención, da permiso de escritura a la role y activa el log |
| PS.4 | Notebook de SageMaker con root o internet directa | MANUAL | Runbook: hay que detener el notebook y, para la internet, usar una VPC |
| PS.5 | Base de datos RDS con acceso público | AUTO | `PubliclyAccessible=false`, aplicado al instante |
| PS.6 | Service role con `AdministratorAccess` o Allow `*` en `*` | MANUAL | Runbook: política mínima a partir del último acceso por servicio |
| PS.7 | Trust policy que deja que un servicio asuma la role sin `aws:SourceAccount` ni `aws:SourceArn` | AUTO | Agrega `aws:SourceAccount = <esta cuenta>` |
| PS.8 | Función Lambda con URL `AuthType NONE` (sin autenticación) | MANUAL | Runbook: `AWS_IAM` o excepción con el paquete de etiquetas; para impedirlo, la SCP de `politicas/` |

**Confused deputy en una frase.** Cuando la trust policy dice solo "CodeBuild puede asumir", no dice el CodeBuild **de quién**. Con `aws:SourceAccount` igual a tu cuenta, solo un proyecto tuyo puede usar la role.

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Lista proyectos de CodeBuild, notebooks de SageMaker, bases de datos RDS y service roles, separa los del alcance y evalúa cada control. **Ningún valor de variable de entorno sale de la cuenta:** el scan guarda solo el nombre.
2. **Plan, que solo decide.** Cruza cada ítem con `config/paas_map.yaml` y los archivos de `config/controls/`: `AUTO`, `MANUAL`, `EXCEPTION` o `NO_ACTION`, con la vista previa del antes y el después.
3. **Remediate, que actúa con cuidado.** Dry-run por defecto. En el apply lee cada recurso en vivo otra vez, verifica alcance y excepción, corrige y verifica de nuevo (`VERIFIED`).

> **La regla de oro:** nada se borra. El módulo nunca borra proyectos, notebooks, bases de datos ni roles, y el valor de un secreto nunca aparece en pantalla ni en ningún archivo.

Las travas de seguridad del módulo: solo actúa sobre recursos con la etiqueta `ps-lab=true`; `ps-exception` (el motivo) más `exception-owner` (el responsable) quedan como `EXCEPTION`, y sin responsable vuelven a `MANUAL`; y si las etiquetas cambian entre el plan y el apply, el remediate rechaza (`REFUSED`) sin tocar nada.

### Manos a la obra en AWS CloudShell

Todos los comandos se ejecutan desde tu `$HOME`, en una **cuenta de pruebas**, en `us-east-1`.

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-PaaS-Managed-Services-Control-Plane.git
pip3 install --user -r ~/AWS-PaaS-Managed-Services-Control-Plane/requirements.txt
```

**2. Monta el laboratorio**

```bash
cd ~
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/99_paas_lab_setup.py --region us-east-1
```

Escribe `LAB` para confirmar. El 99 crea el stack `ps-control-plane-lab` (`lab_insecure/paas-lab.yaml`):

| Recurso | El problema | Control |
|---|---|---|
| Proyecto `ps-lab-droid-factory` | Modo privilegiado, `DB_PASSWORD` en texto plano y sin log de build | PS.1, PS.2 y PS.3 |
| Proyecto `ps-lab-bb8` | Ninguno: es el droide que hace todo bien | — |
| Proyecto `ps-lab-k2so` | Privilegiado, con `ps-exception` y `exception-owner=platform-team` | EXCEPTION |
| Role `ps-lab-r2d2` | Service role con `AdministratorAccess` y trust sin `aws:SourceAccount` | PS.6 y PS.7 |
| Role `ps-lab-c3po` | Ninguno: política mínima y trust con `aws:SourceAccount` | — |
| Función `ps-lab-holonet` | URL sin autenticación (`AuthType NONE`). No se puede invocar: sin permiso público y con concurrencia reservada 0 | PS.8 |
| Función `ps-lab-mouse-droid` | Ninguno: sin URL. Es el objetivo del ejercicio 5 | — |
| Role `ps-lab-deployer` | La identidad de despliegue del lab, con la política de guarda `ps-lab-guardrail` (las mismas instrucciones de las SCP de `politicas/`) | Ejercicios 3 y 5 |

Las dos roles nacen con el boundary `ps-lab-boundary`, para que el lab no sea un riesgo real, y la contraseña del lab es falsa. PS.4 y PS.5 quedan fuera del lab (SageMaker y RDS cobran por hora) y se cubren en las pruebas offline. Para solo ver el estado, usa `--list`.

**3. Scan, plan y remediate**

```bash
cd ~
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/00_paas_scan.py --region us-east-1
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/01_paas_plan.py
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/02_paas_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/02_paas_remediate.py --region us-east-1 --mode apply
```

En el apply: la `DB_PASSWORD` de la fábrica de droides va a Parameter Store y la variable pasa a apuntar a él, se activa el log de build, `ps-lab-c3po` recibe solo el permiso para leer ese parámetro y escribir en ese grupo, y la trust de R2-D2 pasa a exigir `aws:SourceAccount`. Todo `VERIFIED`. El modo privilegiado y el admin de R2-D2 quedan para el responsable.

**4. Revisa en la consola**

CodeBuild → `ps-lab-droid-factory` → **Edit** → **Environment**: la `DB_PASSWORD` ahora es de tipo **Parameter**. En Systems Manager → **Parameter Store**, el `/ps-control-plane/ps-lab-droid-factory/DB_PASSWORD` como SecureString. No hagas clic en **Show** durante la grabación.

**5. Los ejercicios: detectar, y después impedir o avisar**

Toma la foto del estado aprobado justo después del apply:

```bash
cd ~
echo 'tu@ejemplo.com' > ~/alerta-email.txt
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/04_paas_alerts.py --region us-east-1 deploy --email-file ~/alerta-email.txt
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region us-east-1 --baseline
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/98_paas_exercises.py --region us-east-1 trust
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/03_paas_drift.py --region us-east-1 --check --notify
```

- `03_paas_drift.py`: `--baseline` guarda la foto; `--check` compara y muestra `DRIFT`, `NOVO` (nuevo), `EXCECAO` (excepción) y `CORRIGIDO` (corregido); `--notify` envía el resumen al tópico SNS `ps-control-plane-alerts`. No modifica nada: quien corrige es el ciclo scan, plan y remediate.
- `04_paas_alerts.py`: crea el tópico y tres reglas de EventBridge que avisan al instante cuando alguien cambia las roles, los proyectos o las URL del lab (también los intentos bloqueados). Necesita un trail de CloudTrail activo. El correo se lee de un archivo y nunca aparece en pantalla.
- `98_paas_exercises.py`: el compañero apurado. `senha`, `trust`, `try-admin` y `try-url` cometen en el lab los errores de cada ejercicio.
- `politicas/`: las SCP listas para tu organización (se aplican desde la cuenta management).

**6. La evidencia y el desmontaje**

```bash
cd ~
cat "$(ls -td ~/AWS-PaaS-Managed-Services-Control-Plane/outputs/2*/ | head -1)summary.md"
python3 ~/AWS-PaaS-Managed-Services-Control-Plane/scripts/99_paas_lab_setup.py --region us-east-1 --destroy
```

El `--destroy` borra el stack de alertas, quita la política inline del módulo de las roles del lab (y cualquier política que un ejercicio haya dejado adjunta a `ps-lab-c3po`), borra el stack y borra los parámetros `/ps-control-plane/…` y los grupos de log que creó el remediate, solo los que tienen la etiqueta `ManagedBy`.

### Con el orquestador del template

```bash
cd ~
bash ~/AWS-PaaS-Managed-Services-Control-Plane/test-control-plane.sh AWS-PaaS-Managed-Services-Control-Plane
```

### Modo grabación

Viene **activado por defecto**: en la terminal, en el `summary.md` y en los CSV, el número de cuenta, ARNs y nombres fuera del laboratorio se enmascaran. Los nombres del laboratorio (`ps-lab-…` y `ps-control-plane…`) siguen legibles. YAML y JSON quedan con los valores reales: no los abras durante la grabación. Para ver todo real, agrega `--no-mask` (o `SCP_MASK=0`). Nunca hagas commit de `outputs/.mask-key`.

### Cuánto cuesta

- **Laboratorio:** cero. Un proyecto de CodeBuild detenido, funciones Lambda que nadie invoca, roles y políticas de IAM no cobran.
- **Alertas:** prácticamente cero. Los eventos de servicios de AWS en EventBridge no cobran y los primeros mil correos de SNS al mes son gratuitos.
- **Parameter Store:** el parámetro Standard es gratuito.
- **SageMaker y RDS:** el módulo solo lee. Si creas un notebook o una base de datos para probar PS.4 y PS.5, cobran por hora: bórralos el mismo día.

### Pruebas

```bash
cd ~
python3 -m unittest discover -s ~/AWS-PaaS-Managed-Services-Control-Plane/tests -v
```

Las pruebas se ejecutan en una cuenta simulada, sin AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Ejercicios

Cinco ejercicios, cada uno con las dos mitades del trabajo: detectar, y después impedir o avisar. El paso a paso, con todos los comandos, está en [docs/exercicios.md](docs/exercicios.md) (en portugués).

1. **El droide que no habla portugués:** `SENHA_DO_BANCO` en texto plano pasa desapercibida hasta que le enseñas `*SENHA*` al PS.2. Alerta al instante y en el drift.
2. **El droide cambió de jefe:** alguien quita el `aws:SourceAccount` de la trust de R2-D2. El drift avisa y el ciclo lo vuelve a poner.
3. **Ningún droide nace con la llave maestra:** una SCP impide adjuntar `AdministratorAccess` a una service role.
4. **Licencia para modo privilegiado:** la excepción solo vale con el paquete de etiquetas completo (`exception-owner` y `exception-expires` en el futuro). Si falta, alerta.
5. **La puerta abierta a la galaxia:** el PS.8 encuentra la URL sin autenticación, y una SCP impide que la próxima nazca así.

¿Quieres escribir un control nuevo? [docs/desafio-ps8.md](docs/desafio-ps8.md) muestra cómo se escribió el PS.8. Envía un pull request y, al final, `--destroy`.
