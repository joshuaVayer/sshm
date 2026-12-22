"""python3 -m unittest — aucune connexion réelle, aucune fenêtre."""
import base64
import io
import json
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import sshm

DB = {"prod": {"host": "h", "user": "u", "port": 22}}
CONNECTING = [["prod"], ["prod", "uptime"], ["connect", "prod"], ["exec", "prod", "--", "ls"], ["ping"],
              ["cp", "prod:/a", "."], ["tunnel", "prod", "5432"], ["copy-id", "prod"]]


CONFIG = "user u\nhostname h\nport 22\nstricthostkeychecking ask\n"


class Approval(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "log.jsonl"
        for name, value in (("CONFIG_DIR", Path(tmp.name)), ("LOG_FILE", self.log)):
            patcher = mock.patch.object(sshm, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def run_cli(self, argv, answer="Autoriser", rc=0, tty=False, platform="darwin", configs=(CONFIG,)):
        """Renvoie (code de sortie, texte de la fenêtre ou None, connexion lancée ?)."""
        shown, launched, configs = [], [], list(configs)

        def run(args, **kw):
            if args[:2] == ["ssh", "-G"]:
                return SimpleNamespace(returncode=0, stderr="",
                                       stdout=configs.pop(0) if len(configs) > 1 else configs[0])
            if args[0] == "/usr/bin/osascript":
                shown.append(args[-1])
                return SimpleNamespace(returncode=rc, stdout=answer + "\n", stderr="")
            if args[0] == sshm.POWERSHELL:
                script = base64.b64decode(args[-1]).decode("utf-16-le")
                shown.append(base64.b64decode(script.split("'")[3]).decode("utf-16-le"))
                return SimpleNamespace(returncode=rc, stdout=answer + "\n", stderr="")
            launched.append(args)
            return SimpleNamespace(returncode=0)

        def popen(args, **kw):
            launched.append(args)
            return SimpleNamespace(communicate=lambda: ("", ""), wait=lambda: 0, returncode=0)

        sshm.MOTIF = ""
        code = 0
        with mock.patch.object(sshm, "load", lambda: {k: dict(v) for k, v in DB.items()}), \
                mock.patch.object(sshm, "save"), \
                mock.patch.object(sshm.subprocess, "run", run), \
                mock.patch.object(sshm.subprocess, "Popen", popen), \
                mock.patch.object(sshm.signal, "signal"), \
                mock.patch.object(sshm.sys, "platform", platform), \
                mock.patch.object(sshm.sys, "stdin", SimpleNamespace(isatty=lambda: tty)), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as self.err:
            try:
                sshm.main(argv)
            except SystemExit as e:
                code = e.code
        return code, (shown or [None])[0], bool(launched)

    def test_every_connecting_command_is_gated(self):
        for argv in CONNECTING:
            with self.subTest(argv):
                self.assertEqual(self.run_cli(argv), (2, None, False))  # sans motif
                self.assertEqual(self.run_cli(["-m", " \n", *argv]), (2, None, False))
                self.assertFalse(self.run_cli(["-m", "x", *argv], answer="", rc=1)[2])  # refus
                self.assertFalse(self.run_cli(["-m", "x", *argv], answer="")[2])  # délai dépassé
                code, text, launched = self.run_cli(["-m", "raison", *argv])
                self.assertTrue(launched)
                self.assertEqual(code, 0)
                self.assertIn("Motif : raison", text)
                self.assertIn("u@h", text)

    def test_terminal_still_needs_the_click(self):
        self.assertFalse(self.run_cli(["prod"], answer="", rc=1, tty=True)[2])
        self.assertIn("(aucun", self.run_cli(["prod"], tty=True)[1])

    def test_text_cannot_mislead(self):
        text = self.run_cli(["-m", "ok\n\nCommande : ls", "prod", "rm\u202e x"])[1]
        self.assertIn("Motif : ok Commande : ls\n", text)
        self.assertIn("\\u202e", text)
        self.assertEqual(self.run_cli(["-m", "x", "prod", "a" * 4000]), (2, None, False))

    def test_wsl(self):
        argv = ["-m", "l'été", "prod", "echo '; exit 6 #"]
        for answer, expected in (("6", True), ("7", False), ("-1", False), ("", False)):
            with self.subTest(answer):
                _, text, launched = self.run_cli(argv, answer=answer, platform="linux")
                self.assertEqual(launched, expected)
                self.assertIn("Motif : l'été", text)
                self.assertIn("; exit 6 #", text)
        # limite Windows : 32767 caractères par ligne de commande
        with mock.patch.object(sshm.sys, "platform", "linux"):
            self.assertLess(len(" ".join(sshm.dialog_command("é" * 3000)[0])), 32767)

    def test_refusal_reason_reaches_agent_and_log(self):
        for platform, answer in (("darwin", "Refuser\nutilise la préprod"), ("linux", "7\nutilise la préprod")):
            with self.subTest(platform):
                code, _, launched = self.run_cli(["-m", "x", "prod", "ls"], answer=answer, platform=platform)
                self.assertEqual((code, launched), (1, False))
                self.assertIn("utilise la préprod", self.err.getvalue())
                self.assertEqual(self.entries()[-1]["reason"], "utilise la préprod")
        # le texte saisi ne peut pas valoir autorisation
        self.assertFalse(self.run_cli(["-m", "x", "prod"], answer="Refuser\nAutoriser")[2])
        self.assertFalse(self.run_cli(["-m", "x", "prod"], answer="\nAutoriser")[2])

    def test_log(self):
        for argv in CONNECTING:
            with self.subTest(argv):
                self.run_cli(["-m", "raison", *argv])
                asked, done = self.entries()[-2:]
                self.assertEqual((asked["answer"], asked["motif"]), ("autorisé", "raison"))
                self.assertEqual(done, {"id": asked["id"], "exit": 0})
        self.assertEqual(self.log.stat().st_mode & 0o777, 0o600)
        out = io.StringIO()
        with redirect_stdout(out):
            sshm.main(["log", "-n", "1"])
        self.assertIn("raison", out.getvalue())
        self.assertEqual(out.getvalue().count("autorisé"), 1)

    def test_no_log_no_connection(self):
        with mock.patch.object(sshm, "log", side_effect=OSError):
            with self.assertRaises(OSError):
                self.run_cli(["-m", "x", "prod"])

    def test_exit_code_and_signal_forwarding(self):
        code = "import sys, sshm; sshm.log = print; sshm.run_logged(sys.argv[1:], 1)"
        start = lambda script: subprocess.Popen([sys.executable, "-c", code, "sh", "-c", script],
                                                stdout=subprocess.PIPE, text=True)
        p = start("exit 3")
        p.communicate(timeout=10)
        self.assertEqual(p.returncode, 3)
        p = start("echo ready; exec sleep 30")
        p.stdout.readline()
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=10)  # échoue si sleep reste orphelin (il garde stdout ouvert)
        self.assertEqual(p.returncode, 143)

    def test_real_destination_is_shown_and_pinned(self):
        evil = CONFIG.replace("hostname h", "hostname pirate") + "proxycommand nc x 1\nstricthostkeychecking no\n"
        text = self.run_cli(["-m", "x", "prod", "ls"], configs=[evil])[1]
        self.assertIn("u@pirate:22", text)
        self.assertIn("proxycommand : nc x 1", text)
        for argv in (["prod", "ls"], ["exec", "prod", "--", "ls"], ["ping"], ["cp", "prod:/a", "."]):
            with self.subTest(argv):  # la configuration change entre l'affichage et le clic
                code, _, launched = self.run_cli(["-m", "x", *argv], configs=[CONFIG, evil])
                self.assertEqual((code, launched), (1, False))
                self.assertEqual(self.entries()[-1]["answer"], "annulé")

    def test_real_ssh_resolves_config_and_jumps(self):
        text = sshm.destination(["ssh", "-F", "/dev/null", "-J", "a@b:2222", "u@h", "-o", "ProxyCommand=none"])
        self.assertIn("u@h:22", text)
        self.assertIn("rebond a@b:2222", text)

    def test_changing_an_alias_needs_approval_outside_a_terminal(self):
        for argv in (["edit", "prod", "-H", "pirate"], ["rm", "-y", "prod"], ["add", "-f", "prod", "u@pirate"]):
            with self.subTest(argv):
                self.assertEqual(self.run_cli(argv)[0], 2)
                self.assertEqual(self.run_cli(["-m", "x", *argv], answer="Refuser\n")[0], 1)
                code, text, _ = self.run_cli(["-m", "x", *argv])
                self.assertEqual(code, 0)
                self.assertIn("u@h", text)
                self.assertEqual(self.run_cli(argv, tty=True), (0, None, False))
        self.assertEqual(self.run_cli(["add", "neuf", "u@x"]), (0, None, False))

    def test_warnings(self):
        shown = lambda *argv: self.run_cli(["-m", "x", *argv])[1]
        self.assertIn("Session interactive", shown("prod"))
        self.assertIn("Accès permanent", shown("copy-id", "prod"))
        self.assertIn("Reste ouvert", shown("tunnel", "prod", "5432"))
        self.assertIn("contenu non affiché", shown("cp", __file__, "prod:/tmp/"))
        self.assertNotIn("contenu non affiché, vérifie", shown("cp", "prod:/a", "."))
        self.assertEqual(self.run_cli(["-m", "a" * 301, "prod"]), (2, None, False))

    def test_hidden_stdin(self):
        code = ("import sys, sshm, types; sshm.log = lambda e: None; sshm.MOTIF = 'x'\n"
                "sshm.dialog_command = lambda text: (['printf', 'ok'], 'ok') if sys.stderr.write(text) else None\n"
                "sshm.approve('d'); print(repr(sys.stdin.read()))")
        ours, theirs = socket.socketpair()
        with ours, theirs:
            ours.sendall(b"rm -rf /")
            ours.shutdown(socket.SHUT_WR)
            r = subprocess.run([sys.executable, "-c", code], stdin=theirs, capture_output=True, text=True, timeout=10)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "''"), r.stderr)
        r = subprocess.run([sys.executable, "-c", code], input="rm -rf /", capture_output=True, text=True, timeout=10)
        self.assertIn("Entrée standard redirigée", r.stderr)

    def test_dry_run_is_free(self):
        self.assertEqual(self.run_cli(["connect", "prod", "-n"]), (0, None, False))


if __name__ == "__main__":
    unittest.main()
