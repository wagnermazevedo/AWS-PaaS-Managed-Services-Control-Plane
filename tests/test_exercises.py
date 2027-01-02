"""Testes offline dos exercícios do ep. 8: PS.8, pacote de tags, drift com alerta (03), alertas (04),
o colega apressado (98) e as políticas de prevenção (politicas/ igual à guarda do lab)."""

import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import maskstate  # noqa: E402
import yaml  # noqa: E402
from fakes import ACCOUNT, C3PO, FACTORY, HOLONET, K2SO, MOUSE, PROD_FN, R2D2, SECRET_VALUE, World  # noqa: E402
from lib.io import load_yaml, write_yaml  # noqa: E402
from lib.scope import exception_of  # noqa: E402
from test_control_plane import Runner, find, one, rules_with  # noqa: E402


def run_script(world, script, *args):
    screen = io.StringIO()
    with maskstate.isolated(), mock.patch.object(sys, "stdout", screen), mock.patch.object(sys, "stderr", screen), \
         mock.patch("lib.aws.client", side_effect=world.client), mock.patch("lib.aws.session", return_value=None), \
         mock.patch("lib.aws.assumed_session", side_effect=lambda *a: setattr(world, "guardrail", True)), \
         mock.patch.object(sys, "argv", [script, "--region", "us-east-1", *args]):
        try:
            runpy.run_path(os.path.join(REPO, "scripts", script), run_name="__main__")
        except SystemExit as exc:
            if exc.code not in (0, None):
                raise AssertionError((exc.code, screen.getvalue()))
    return screen.getvalue()


class PS8(unittest.TestCase):
    def test_public_url_fails_and_is_manual(self):
        runner = Runner(World())
        scan_path, scan = runner.scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "PS.8", HOLONET)["verified_state"]["reason"], "PUBLIC_FUNCTION_URL")
        self.assertEqual(one(items, "PS.8", MOUSE)["status"], "PASS")
        self.assertEqual(find(items, "PS.8", PROD_FN), [])                    # produção fica fora do escopo
        self.assertNotIn("lambda-url", json.dumps(scan))                        # o endereço da URL nunca é guardado
        _, plan = runner.plan(scan_path)
        self.assertEqual(one(plan["spec"]["items"], "PS.8", HOLONET)["decision"]["type"], "MANUAL")


class TagPackage(unittest.TestCase):
    CFG = {"tag_key": "ps-exception", "owner_tag_key": "exception-owner",
           "required_tags": ["exception-owner", "exception-expires"], "expires_tag_key": "exception-expires"}

    def test_package(self):
        from datetime import date
        today = date(2027, 1, 2)
        ok = {"ps-exception": "x", "exception-owner": "a", "exception-expires": "2027-06-30"}
        self.assertEqual(exception_of(ok, self.CFG, today)["problems"], [])
        self.assertEqual(exception_of({"ps-exception": "x", "exception-owner": "a"}, self.CFG, today)["problems"],
                         ["falta a tag exception-expires"])
        self.assertIn("venceu", exception_of(dict(ok, **{"exception-expires": "2026-12-31"}), self.CFG, today)["problems"][0])
        self.assertIn("inválida", exception_of(dict(ok, **{"exception-expires": "amanhã"}), self.CFG, today)["problems"][0])
        self.assertIsNone(exception_of({"Environment": "lab"}, self.CFG, today))

    def test_incomplete_exception_goes_back_to_manual(self):
        world = World()
        world.projects[K2SO]["tags"] = [t for t in world.projects[K2SO]["tags"] if t["key"] != "exception-expires"]
        runner = Runner(world)
        scan_path, _ = runner.scan()
        _, plan = runner.plan(scan_path)
        k2so = one(plan["spec"]["items"], "PS.1", K2SO)
        self.assertEqual(k2so["decision"]["type"], "MANUAL")
        self.assertIn("exception-expires", k2so["decision"]["reason"])


class Drift(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.runner = Runner(self.world)
        self.runner.cycle("apply")
        self.out = os.path.join(self.runner.tmp, "drift")
        run_script(self.world, "03_paas_drift.py", "--baseline", "--output-dir", self.out)
        self.world.calls.clear()

    def check(self, *extra, rules=None):
        args = ["--check", "--output-dir", self.out, *extra]
        if rules:
            args += ["--rules", rules]
        return run_script(self.world, "03_paas_drift.py", *args)

    def test_nothing_changed(self):
        screen = self.check("--notify")
        self.assertIn("Nenhuma mudança", screen)
        self.assertEqual(self.world.published, [])
        self.assertEqual(self.world.writes(), [])

    def test_exercise_2_trust_drift_alerts_and_cycle_fixes(self):
        run_script(self.world, "98_paas_exercises.py", "trust")
        self.assertNotIn("Condition", self.world.roles[R2D2]["trust"]["Statement"][0])
        screen = self.check("--notify")
        self.assertRegex(screen, r"DRIFT\s+PS\.7\s+ps-lab-r2d2")
        self.assertEqual(len(self.world.published), 1)
        self.assertIn("PS.7 em ps-lab-r2d2", self.world.published[0]["Message"])
        self.assertNotIn(ACCOUNT, screen)
        self.runner.cycle("apply")   # quem corrige é o ciclo
        self.assertIn("aws:SourceAccount", json.dumps(self.world.roles[R2D2]["trust"]))
        self.assertRegex(self.check(), r"Nenhuma mudança")

    def test_exercise_1_new_secret_name_only_after_rule_learns_it(self):
        run_script(self.world, "98_paas_exercises.py", "senha")
        self.assertIn("Nenhuma mudança", self.check())                 # PS.2 ainda não conhece SENHA
        rules = rules_with(tempfile.mkdtemp())
        path = os.path.join(os.path.dirname(rules), "controls", "PS.2.yaml")
        doc = load_yaml(path)
        doc["params"]["name_patterns"].insert(0, "*SENHA*")
        write_yaml(path, doc)
        screen = self.check("--notify", rules=rules)
        self.assertRegex(screen, r"DRIFT\s+PS\.2\s+ps-lab-droid-factory")
        self.assertNotIn(SECRET_VALUE, screen + json.dumps(self.world.published))
        Runner(self.world, rules=rules).cycle("apply")
        var = next(v for v in self.world.projects[FACTORY]["environment"]["environmentVariables"] if v["name"] == "SENHA_DO_BANCO")
        self.assertEqual(var["type"], "PARAMETER_STORE")

    def test_incomplete_exception_alerts(self):
        self.world.projects[K2SO]["tags"] = [t for t in self.world.projects[K2SO]["tags"] if t["key"] != "exception-expires"]
        screen = self.check("--notify")
        self.assertRegex(screen, r"EXCECAO\s+PS\.1\s+ps-lab-k2so")
        self.assertTrue(self.world.published)

    def test_missing_topic_only_warns(self):
        self.world.topic = False
        run_script(self.world, "98_paas_exercises.py", "trust")
        self.assertIn("[WARN] Alerta não enviado", self.check("--notify"))


class Prevention(unittest.TestCase):
    def test_try_admin_is_blocked(self):
        world = World()
        screen = run_script(world, "98_paas_exercises.py", "try-admin")
        self.assertIn("[BLOQUEADO]", screen)
        self.assertIn("explicit deny", screen)
        self.assertEqual(world.roles[C3PO]["attached"], [])

    def test_try_admin_not_blocked_is_undone(self):
        world = World()
        # sem a guarda: a role anexa, e o script desfaz na hora
        with maskstate.isolated(), mock.patch("lib.aws.client", side_effect=world.client), \
             mock.patch("lib.aws.session", return_value=None), mock.patch("lib.aws.assumed_session", return_value=None), \
             mock.patch.object(sys, "argv", ["98", "--region", "us-east-1", "try-admin"]), \
             mock.patch.object(sys, "stdout", io.StringIO()) as out:
            runpy.run_path(os.path.join(REPO, "scripts", "98_paas_exercises.py"), run_name="__main__")
            screen = out.getvalue()
        self.assertIn("[ATENÇÃO]", screen)
        self.assertEqual(world.roles[C3PO]["attached"], [])

    def test_try_url_blocks_none_allows_iam_and_cleans_up(self):
        world = World()
        screen = run_script(world, "98_paas_exercises.py", "try-url")
        self.assertIn("[BLOQUEADO]", screen)
        self.assertIn("[PERMITIDO]", screen)
        self.assertEqual(world.functions[MOUSE]["urls"], [])

    def test_lab_guardrail_is_the_same_as_the_scps(self):
        class Loader(yaml.SafeLoader):
            pass
        for tag in ("!Ref", "!Sub", "!GetAtt"):
            Loader.add_multi_constructor(tag, lambda loader, suffix, node: None)
            Loader.add_constructor(tag, lambda loader, node: None)
        with open(os.path.join(REPO, "lab_insecure", "paas-lab.yaml"), encoding="utf-8") as f:
            tpl = yaml.load(f, Loader=Loader)
        guard = tpl["Resources"]["Guardrail"]["Properties"]["PolicyDocument"]["Statement"]
        scps = []
        for name in ("scp-sem-admin-em-service-role.json", "scp-lambda-url-somente-iam.json"):
            with open(os.path.join(REPO, "politicas", name), encoding="utf-8") as f:
                scps += json.load(f)["Statement"]
        norm = lambda s: json.loads(json.dumps(s, sort_keys=True))  # noqa: E731
        self.assertEqual([norm(s) for s in guard], [norm(s) for s in scps])
        with open(os.path.join(REPO, "lab_insecure", "paas-lab.yaml"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"ManagedPolicyArns:\n\s+- !Ref Guardrail")   # a deployer carrega a guarda


class Alerts(unittest.TestCase):
    def test_template_never_sends_request_parameters_whole(self):
        with open(os.path.join(REPO, "alerts", "paas-alerts.yaml"), encoding="utf-8") as f:
            body = f.read()
        self.assertNotIn("$.detail.requestParameters\"", body)
        self.assertNotIn("KmsMasterKeyId", body)          # com alias/aws/sns o EventBridge não publica
        self.assertIn("aws:SourceAccount", body)          # o tópico só aceita eventos desta conta

    def test_email_comes_from_file(self):
        from recorder import Recorder
        cfn = Recorder("cloudformation", errors={"describe_stacks": __import__("botocore").exceptions.ClientError(
            {"Error": {"Code": "ValidationError", "Message": "Stack with id x does not exist"}}, "DescribeStacks")})
        ct = Recorder("cloudtrail", responses={"describe_trails": {"trailList": [{"Name": "org", "IsOrganizationTrail": True}]}})
        tmp = tempfile.mkdtemp()
        email_file = os.path.join(tmp, "alerta-email.txt")
        with open(email_file, "w") as f:
            f.write("alguem@example.com\n")
        screen = io.StringIO()
        with maskstate.isolated(), mock.patch.object(sys, "stdout", screen), \
             mock.patch("lib.aws.client", side_effect=lambda s, svc: {"cloudformation": cfn, "cloudtrail": ct}.get(svc, Recorder(svc))), \
             mock.patch("lib.aws.session", return_value=None), \
             mock.patch.object(sys, "argv", ["04", "--region", "us-east-1", "deploy", "--email-file", email_file]):
            runpy.run_path(os.path.join(REPO, "scripts", "04_paas_alerts.py"), run_name="__main__")
        create = [p for s, n, p in cfn.calls if n == "create_stack"][0]
        self.assertEqual(create["Parameters"][0]["ParameterValue"], "alguem@example.com")
        self.assertNotIn("alguem@example.com", screen.getvalue())
        self.assertIn("organização", screen.getvalue())


class LabDestroyWithExercises(unittest.TestCase):
    def test_destroy_detaches_what_an_exercise_left(self):
        from test_lab_setup import Lab
        world = World()
        world.roles[C3PO]["attached"].append("arn:aws:iam::aws:policy/ReadOnlyAccess")
        lab = Lab(world, stack_exists=True)
        lab.run("--destroy")
        self.assertEqual(world.roles[C3PO]["attached"], [])
        self.assertIn("arn:aws:iam::aws:policy/AdministratorAccess", world.roles[R2D2]["attached"])   # essa é da stack


if __name__ == "__main__":
    unittest.main()
