"""Criação de sessões e clientes AWS."""

import os
from typing import Optional

import boto3
from botocore.config import Config

_RETRY = Config(retries={"max_attempts": 10, "mode": "adaptive"})

# Serviços que o scan e o remediate usam. Controle novo que fala com outro serviço? Adicione aqui.
SERVICES = ("codebuild", "sagemaker", "rds", "iam", "ssm", "logs", "sts", "lambda", "sns")


def session(profile: Optional[str] = None, region: Optional[str] = None) -> boto3.Session:
    profile = profile or os.getenv("AWS_PROFILE") or None
    region = region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
    return boto3.Session(profile_name=profile, region_name=region)


def client(sess: boto3.Session, service: str):
    return sess.client(service, config=_RETRY)


def assumed_session(sess: boto3.Session, role_arn: str, name: str) -> boto3.Session:
    """Sessão temporária com outra role (usada pelo 98 para "vestir" a role de deploy do lab)."""
    creds = client(sess, "sts").assume_role(RoleArn=role_arn, RoleSessionName=name, DurationSeconds=900)["Credentials"]
    return boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=sess.region_name)
