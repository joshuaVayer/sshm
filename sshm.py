#!/usr/bin/env python3
"""sshm — gestionnaire de connexions SSH en ligne de commande.

Stocke les hôtes dans ~/.config/sshm/hosts.json (aucun mot de passe stocké :
utilise tes clés SSH / ssh-agent).
"""

import argparse
import base64
import curses
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

VERSION = "1.2.0"
CONFIG_DIR = Path(os.environ.get("SSHM_HOME", Path.home() / ".config" / "sshm"))
DB_FILE = CONFIG_DIR / "hosts.json"
LOG_FILE = CONFIG_DIR / "log.jsonl"
SSH_CONFIG = Path.home() / ".ssh" / "config"

FIELDS = ["host", "user", "port", "key", "jump", "tags", "options", "description"]

# ── Couleurs ─────────────────────────────────────────────────────────────────
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


def bold(t): return c(t, "1")
def dim(t): return c(t, "2")
def green(t): return c(t, "32")
def red(t): return c(t, "31")
def cyan(t): return c(t, "36")
def yellow(t): return c(t, "33")


def die(msg, code=1):
    print(red(f"✗ {msg}"), file=sys.stderr)
    sys.exit(code)


def ok(msg):
    print(green(f"✓ {msg}"))


# ── Stockage ─────────────────────────────────────────────────────────────────
def load():
    if not DB_FILE.exists():
        return {}
    try:
        return json.loads(DB_FILE.read_text())
    except json.JSONDecodeError as e:
        die(f"{DB_FILE} est corrompu : {e}")


def save(db):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = DB_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, indent=2, ensure_ascii=False, sort_keys=True))
    os.chmod(tmp, 0o600)
    tmp.replace(DB_FILE)


def get_host(db, name):
    if name in db:
        return db[name]
    # correspondance par préfixe unique
    matches = [n for n in db if n.startswith(name)]
    if len(matches) == 1:
        return db[matches[0]]
    if len(matches) > 1:
        die(f"'{name}' est ambigu : {', '.join(sorted(matches))}")
    die(f"Hôte inconnu : '{name}'. Voir `sshm ls`.")


def resolve_name(db, name):
    if name in db:
        return name
    matches = [n for n in db if n.startswith(name)]
    return matches[0] if len(matches) == 1 else name


def sorted_hosts(db, tag=None):
    items = [(n, h) for n, h in db.items() if not tag or tag in h.get("tags", [])]
    # les plus récemment utilisés d'abord, puis ordre alphabétique
    return sorted(items, key=lambda x: (-x[1].get("last_used", 0), x[0]))


def target(h):
    return f"{h['user']}@{h['host']}" if h.get("user") else h["host"]


def resolve_jump(jump, db=None):
    """Traduit les alias sshm utilisés comme rebond en user@hôte:port."""
    if not jump:
        return jump
    db = load() if db is None else db
    hops = []
    for hop in jump.split(","):
        if hop in db:
            j = db[hop]
            hop = target(j) + (f":{j['port']}" if j.get("port", 22) != 22 else "")
        hops.append(hop)
    return ",".join(hops)


def build_ssh_args(h, extra=None):
    args = ["ssh"]
    if h.get("port") and int(h["port"]) != 22:
        args += ["-p", str(h["port"])]
    if h.get("key"):
        args += ["-i", os.path.expanduser(h["key"])]
    if h.get("jump"):
        args += ["-J", resolve_jump(h["jump"])]
    for opt in h.get("options", []):
        args += ["-o", opt]
    args.append(target(h))
    if extra:
        args += extra
    return args


def touch(db, name):
    db[name]["last_used"] = int(time.time())
    db[name]["count"] = db[name].get("count", 0) + 1
    save(db)


def ago(ts):
    if not ts:
        return "jamais"
    d = int(time.time() - ts)
    for sec, unit in ((86400, "j"), (3600, "h"), (60, "min")):
        if d >= sec:
            return f"il y a {d // sec}{unit}"
    return "à l'instant"


# ── Demande de connexion ─────────────────────────────────────────────────────
MOTIF = ""  # rempli par `sshm -m "<motif>" ...`
APPROVAL_TIMEOUT = 110  # sous les 120 s de délai par défaut des agents
DIALOG = f"""on run argv
activate
set r to display dialog (item 1 of argv) with title "sshm — demande de connexion" ¬
    buttons {{"Refuser", "Autoriser"}} default button "Refuser" default answer "" ¬
    with icon caution giving up after {APPROVAL_TIMEOUT}
return (button returned of r) & linefeed & (text returned of r)
end run"""
# shortcut: chemin WSL par défaut, à adapter si [automount] root est changé dans /etc/wsl.conf
POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"


def dialog_command(text):
    """Commande qui ouvre la fenêtre, et la 1re ligne de sortie qui vaut autorisation.

    Les lignes suivantes portent l'explication éventuelle du refus.
    """
    if sys.platform == "darwin":
        return ["/usr/bin/osascript", "-e", DIALOG, text], "Autoriser"
    # WSL : le texte passe en base64, il ne peut donc pas injecter de PowerShell
    b64 = base64.b64encode(f"{text}\n\nAutoriser cette connexion ?".encode("utf-16-le")).decode()
    # 4404 = Oui/Non (4) + icône attention (48) + « Non » par défaut (256) + premier plan (4096)
    script = ("$ProgressPreference = 'SilentlyContinue'; "
              "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; "
              f"$t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64}')); "
              f"$r = (New-Object -ComObject WScript.Shell).Popup($t, {APPROVAL_TIMEOUT}, "
              "'sshm - demande de connexion', 4404); $r; "
              "if ($r -eq 7) { Add-Type -AssemblyName Microsoft.VisualBasic; "  # 7 = Non
              "[Microsoft.VisualBasic.Interaction]::InputBox("
              "'Explication pour le demandeur (facultatif)', 'sshm - refus') }")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    return [POWERSHELL, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], "6"  # 6 = Oui


def printable(text):
    """Rend visibles les caractères de contrôle et d'inversion de texte."""
    return "".join(ch if ch.isprintable() or ch == "\n" else ascii(ch)[1:-1] for ch in text)


def log(entry):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# réglages ssh qui lancent un programme ou élargissent l'accès : toujours affichés
SENSITIVE = ("proxycommand", "remotecommand", "knownhostscommand",
             "localforward", "remoteforward", "dynamicforward")


def destination(args, depth=0):
    """Ce que ssh fera réellement de ces arguments, ~/.ssh/config compris, rebonds inclus."""
    if depth > 5:
        die("Trop de rebonds imbriqués dans la configuration SSH")
    try:
        res = subprocess.run(["ssh", "-G", *args[1:]], stdin=subprocess.DEVNULL, capture_output=True,
                             encoding="utf-8", errors="replace", timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        die(f"Destination invérifiable, connexion refusée : {e}")
    if res.returncode != 0:
        die(f"Destination invérifiable, connexion refusée : {res.stderr.strip()}")
    conf = {}
    for line in res.stdout.splitlines():
        key, _, value = line.partition(" ")
        conf.setdefault(key, []).append(value)
    first = lambda key: conf.get(key, ["none"])[0]
    lines = [f"{'  ' * depth}{'rebond ' if depth else ''}{first('user')}@{first('hostname')}:{first('port')}"]
    keys = SENSITIVE + (("localcommand",) if first("permitlocalcommand") == "yes" else ())
    lines += [f"⚠ {k} : {v}" for k in keys for v in conf.get(k, []) if v != "none"]
    if first("forwardagent") not in ("no", "none"):
        lines.append("⚠ forwardagent : le serveur pourra utiliser tes clés")
    if first("stricthostkeychecking") in ("no", "off", "false"):
        lines.append("⚠ identité du serveur non vérifiée")
    if first("proxyjump") != "none":
        # shortcut: un -F passé à la main n'est pas suivi pour les rebonds, il reste visible dans la commande
        for hop in first("proxyjump").split(","):
            lines.append(destination(["ssh", hop if hop.startswith("ssh://") else f"ssh://{hop}"], depth + 1))
    return "\n".join(lines)


def approve(details, *targets):
    """Bloque tant que l'utilisateur n'a pas cliqué « Autoriser » ; tout autre cas = refus.

    `targets` : arguments ssh dont la destination réelle est affichée, puis revérifiée après le clic.
    Renvoie l'identifiant de la demande dans le journal.
    """
    motif = " ".join(MOTIF.split())  # une seule ligne : le motif ne peut pas imiter la suite du texte
    if not motif:
        if not sys.stdin.isatty():
            die('Motif obligatoire : sshm -m "<pourquoi cette connexion>" <commande sshm...>', 2)
        motif = "(aucun, lancé depuis un terminal)"
    if len(motif) > 300:
        die("Motif trop long : 300 caractères maximum", 2)
    resolved = [destination(t) for t in targets]
    if resolved:
        details += "\n\nDestination réelle :\n" + "\n".join(resolved)
    mode = os.fstat(0).st_mode
    if stat.S_ISSOCK(mode):  # entrée héritée de l'agent : coupée, rien ne peut y passer sans être vu
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    if stat.S_ISREG(mode) or stat.S_ISFIFO(mode):
        details += "\n\n⚠ Entrée standard redirigée : son contenu n'est pas affiché ici."
    motif, details = printable(motif), printable(details)
    text = f"Motif : {motif}\n\n{details}"
    if len(text) > 3000 or text.count("\n") > 40:
        die("Demande trop longue pour être relue : découpe la commande ou réduis les hôtes", 2)
    print(dim("… en attente de confirmation manuelle"), file=sys.stderr)
    cmd, granted = dialog_command(f"{text}\n\nEn cas de refus, tu peux expliquer pourquoi.")
    request = time.time_ns()
    entry = {"id": request, "motif": motif, "details": details}
    try:
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                             errors="replace", timeout=APPROVAL_TIMEOUT + 5)
    except (OSError, subprocess.TimeoutExpired) as e:
        reason = str(e) if isinstance(e, OSError) else "délai dépassé"
        log({**entry, "answer": "impossible", "reason": reason})
        die(f"Confirmation impossible, connexion refusée : {reason}")
    answer, _, reason = res.stdout.partition("\n")  # sans strip : 1re ligne vide = délai dépassé
    if res.returncode == 0 and answer.strip() == granted:
        if [destination(t) for t in targets] != resolved:
            log({**entry, "answer": "annulé", "reason": "configuration SSH modifiée pendant la demande"})
            die("Configuration SSH modifiée pendant la demande : connexion annulée")
        log({**entry, "answer": "autorisé"})  # avant de se connecter : pas de trace, pas de connexion
        return request
    reason = " ".join(printable(reason or res.stderr).split())
    log({**entry, "answer": "refusé", "reason": reason})
    die((f"Refusé par l'utilisateur : {reason}" if reason else "Demande refusée ou restée sans réponse")
        + "\n  Ne contourne pas ce refus (ssh direct, autre outil) : demande à l'utilisateur.")


def run_logged(args, request):
    """Lance la commande, journalise son code de sortie et quitte avec ce code."""
    p = subprocess.Popen(args)
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):  # ne pas laisser ssh orphelin
        signal.signal(sig, lambda s, _: p.send_signal(s))
    rc = p.wait()
    rc = 128 - rc if rc < 0 else rc
    log({"id": request, "exit": rc})
    sys.exit(rc)


def cmd_log(a):
    requests = {}
    if LOG_FILE.exists():
        for line in LOG_FILE.read_text().splitlines():
            e = json.loads(line)
            requests.setdefault(e["id"], {}).update(e)
    if not requests:
        print(dim("Aucune demande enregistrée."))
    for e in list(requests.values())[-a.number:]:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["id"] / 1e9))
        answer = e.get("answer", "?")
        code = f" (code {e['exit']})" if "exit" in e else ""
        print(f"{bold(when)}  {(green if answer == 'autorisé' else red)(answer)}{code}  {e.get('motif', '')}")
        for line in e.get("details", "").splitlines():
            if line:
                print(dim(f"    {line}"))
        if e.get("reason"):
            print(yellow(f"    → {e['reason']}"))


# ── Commandes ────────────────────────────────────────────────────────────────
def prompt(label, default=None, required=False):
    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        try:
            val = input(f"{cyan('?')} {label}{dim(suffix)} : ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(130)
        if not val and default not in (None, ""):
            return str(default)
        if val or not required:
            return val
        print(red("  champ requis"))


def parse_target(s):
    """Accepte user@host:port."""
    user = port = None
    if "@" in s:
        user, s = s.rsplit("@", 1)
    if s.count(":") == 1:
        s, port = s.split(":")
    return user, s, port


def split_tags(s):
    if isinstance(s, list):
        return s
    return [t.strip() for t in (s or "").split(",") if t.strip()]


def approve_change(details):
    """Hors terminal, modifier un alias existant demande aussi une confirmation."""
    if not sys.stdin.isatty():
        approve(details)


def change(old, new):
    return f"avant : {shlex.join(build_ssh_args(old))}\naprès : {shlex.join(build_ssh_args(new))}"


def cmd_add(a):
    db = load()
    interactive = not a.host
    name = a.name or (prompt("Nom (alias)", required=True) if interactive else None)
    if not name:
        die("Nom requis")
    if name in db and not a.force:
        die(f"'{name}' existe déjà (utilise `sshm edit {name}` ou --force)")

    if interactive:
        raw = prompt("Hôte (ex. user@1.2.3.4:2222)", required=True)
        u, host, p = parse_target(raw)
        user = u or prompt("Utilisateur", os.environ.get("USER"))
        port = p or prompt("Port", 22)
        key = prompt("Clé privée (vide = défaut)")
        jump = prompt("Rebond / ProxyJump (vide = aucun)")
        tags = prompt("Tags (séparés par des virgules)")
        desc = prompt("Description")
    else:
        u, host, p = parse_target(a.host)
        user, port = a.user or u, a.port or p or 22
        key, jump, tags, desc = a.key, a.jump, a.tags, a.description

    old = db.get(name)
    db[name] = {
        "host": host,
        "user": user or "",
        "port": int(port),
        "key": key or "",
        "jump": jump or "",
        "tags": split_tags(tags),
        "options": a.option or [],
        "description": desc or "",
        "created": int(time.time()),
    }
    if old:
        approve_change(f"Remplacer l'alias {name} :\n{change(old, db[name])}")
    save(db)
    ok(f"Ajouté : {bold(name)} → {target(db[name])}")


def cmd_edit(a):
    db = load()
    name = resolve_name(db, a.name)
    h = dict(get_host(db, name))
    flags = {k: getattr(a, k) for k in ("host", "user", "port", "key", "jump", "tags", "description")}
    if any(v is not None for v in flags.values()) or a.option or a.rename:
        for k, v in flags.items():
            if v is not None:
                h[k] = split_tags(v) if k == "tags" else (int(v) if k == "port" else v)
        if a.option:
            h["options"] = a.option
    else:
        print(dim("Entrée = conserver la valeur actuelle, '-' = vider"))
        for k, label in (("host", "Hôte"), ("user", "Utilisateur"), ("port", "Port"),
                         ("key", "Clé privée"), ("jump", "ProxyJump"),
                         ("tags", "Tags"), ("description", "Description")):
            cur = ",".join(h.get(k, [])) if k == "tags" else h.get(k, "")
            v = prompt(label, cur)
            v = "" if v == "-" else v
            h[k] = split_tags(v) if k == "tags" else (int(v or 22) if k == "port" else v)
    new_name = a.rename or name
    if new_name != name:
        if new_name in db:
            die(f"'{new_name}' existe déjà")
    approve_change(f"Modifier l'alias {name}{f' (renommé {new_name})' if new_name != name else ''} :\n"
                   f"{change(db[name], h)}")
    if new_name != name:
        del db[name]
    db[new_name] = h
    save(db)
    ok(f"Modifié : {bold(new_name)} → {target(h)}")


def cmd_rm(a):
    db = load()
    approve_change("Supprimer les alias :\n" + "\n".join(
        f"{resolve_name(db, n)} : {shlex.join(build_ssh_args(get_host(db, n)))}" for n in a.names))
    for n in a.names:
        name = resolve_name(db, n)
        get_host(db, name)
        if not a.yes:
            if prompt(f"Supprimer '{name}' ? (o/N)").lower() not in ("o", "oui", "y", "yes"):
                continue
        del db[name]
        ok(f"Supprimé : {name}")
    save(db)


def cmd_ls(a):
    db = load()
    rows = sorted_hosts(db, a.tag)
    if a.json:
        print(json.dumps(dict(rows), indent=2, ensure_ascii=False))
        return
    if not rows:
        print(dim("Aucun hôte. Ajoute-en avec `sshm add` ou `sshm import`."))
        return
    if a.quiet:
        for n, _ in rows:
            print(n)
        return
    w = max(len(n) for n, _ in rows)
    wt = max(len(target(h)) + (len(f":{h['port']}") if h.get("port", 22) != 22 else 0) for _, h in rows)
    for n, h in rows:
        t = target(h) + (f":{h['port']}" if h.get("port", 22) != 22 else "")
        tags = " ".join(f"#{t}" for t in h.get("tags", []))
        extra = f" via {h['jump']}" if h.get("jump") else ""
        print(f"{bold(cyan(n.ljust(w)))}  {t.ljust(wt)}  {yellow(tags)}{dim(extra)}"
              f"  {dim(h.get('description', ''))}")


def cmd_show(a):
    db = load()
    name = resolve_name(db, a.name)
    h = get_host(db, name)
    print(bold(cyan(name)))
    for k in FIELDS:
        v = h.get(k)
        if v not in (None, "", []):
            print(f"  {k:<12} {', '.join(v) if isinstance(v, list) else v}")
    print(f"  {'utilisé':<12} {h.get('count', 0)} fois, {ago(h.get('last_used'))}")
    print(f"  {'commande':<12} {dim(shlex.join(build_ssh_args(h)))}")


def connect(name, extra=None, dry=False):
    db = load()
    name = resolve_name(db, name)
    h = get_host(db, name)
    args = build_ssh_args(h, extra)
    if dry:
        print(shlex.join(args))
        return
    warning = "" if extra else "\n\n⚠ Session interactive : ce qui y sera tapé ne sera pas contrôlé."
    request = approve(f"{name} :\n{shlex.join(args)}{warning}", args)
    touch(db, name)
    print(dim(f"→ {shlex.join(args)}"), file=sys.stderr)
    run_logged(args, request)


def cmd_connect(a):
    connect(a.name, a.cmd or None, a.dry_run)


def cmd_exec(a):
    """Exécute une commande sur un ou plusieurs hôtes (par nom ou par #tag)."""
    db = load()
    names = []
    for sel in a.targets.split(","):
        if sel.startswith("#") or sel.startswith("@"):
            names += [n for n, h in db.items() if sel[1:] in h.get("tags", [])]
        else:
            names.append(resolve_name(db, sel))
    if not names:
        die("Aucun hôte ne correspond")
    base = {n: build_ssh_args(get_host(db, n)) for n in names}  # calculé une fois : affiché = exécuté
    hosts = "\n".join(f"{n} : {shlex.join(args)}" for n, args in base.items())
    request = approve(f"Commande :\n{' '.join(a.cmd)}\n\nHôtes ({len(names)}) :\n{hosts}", *base.values())
    rc = 0
    for n in names:
        args = base[n]
        args = args[:-1] + ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", args[-1], *a.cmd]
        print(bold(cyan(f"── {n} ({args[-1 - len(a.cmd)]}) ──")))
        r = subprocess.run(args)
        if r.returncode != 0:
            print(red(f"  code de sortie {r.returncode}"))
            rc = r.returncode
    log({"id": request, "exit": rc})
    sys.exit(rc)


def cmd_ping(a):
    db = load()
    names = [resolve_name(db, n) for n in a.names] if a.names else [n for n, _ in sorted_hosts(db, a.tag)]
    if not names:
        die("Aucun hôte")
    base = {n: build_ssh_args(get_host(db, n)) for n in names}  # calculé une fois : affiché = exécuté
    hosts = "\n".join(f"{n} : {shlex.join(args)}" for n, args in base.items())
    request = approve(f"Test de connectivité, hôtes ({len(names)}) :\n{hosts}", *base.values())
    w = max(len(n) for n in names)
    procs = {}
    for n in names:
        args = base[n]
        args = args[:-1] + ["-o", "BatchMode=yes", "-o", f"ConnectTimeout={a.timeout}", args[-1], "true"]
        procs[n] = (time.time(), subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.PIPE, text=True))
    rc = 0
    for n, (t0, p) in procs.items():
        _, err = p.communicate()
        ms = int((time.time() - t0) * 1000)
        if p.returncode == 0:
            print(f"{n.ljust(w)}  {green('● en ligne')}  {dim(f'{ms} ms')}")
        else:
            rc = 1
            reason = (err.strip().splitlines() or ["?"])[-1]
            print(f"{n.ljust(w)}  {red('● injoignable')}  {dim(reason[:80])}")
    log({"id": request, "exit": rc})


def cmd_copy_id(a):
    db = load()
    h = get_host(db, resolve_name(db, a.name))
    args = ["ssh-copy-id"]
    if a.key:
        args += ["-i", os.path.expanduser(a.key)]
    if h.get("port") and int(h["port"]) != 22:
        args += ["-p", str(h["port"])]
    if h.get("jump"):
        args += ["-o", f"ProxyJump={resolve_jump(h['jump'], db)}"]
    args.append(target(h))
    run_logged(args, approve(
        f"Installer une clé publique :\n{shlex.join(args)}\n\n"
        "⚠ Accès permanent : le détenteur de cette clé pourra se connecter sans passer par sshm.",
        build_ssh_args({**h, "options": []})))


def cmd_cp(a):
    """scp avec alias : sshm cp prod:/var/log/app.log .  /  sshm cp ./f prod:/tmp/"""
    db = load()
    jump = port = key = None
    out, targets, local = [], [], []
    for p in (a.src, a.dst):
        if ":" in p and not p.startswith("/") and not p.startswith("."):
            alias, path = p.split(":", 1)
            if alias in db or any(n.startswith(alias) for n in db):
                h = get_host(db, resolve_name(db, alias))
                jump, port, key = resolve_jump(h.get("jump"), db), h.get("port"), h.get("key")
                p = f"{target(h)}:{path}"
                targets.append(build_ssh_args({**h, "options": []}))
            else:
                targets.append(["ssh", alias])
        else:
            local.append(p)
        out.append(p)
    args = ["scp"]
    if a.recursive:
        args.append("-r")
    if port and int(port) != 22:
        args += ["-P", str(port)]
    if key:
        args += ["-i", os.path.expanduser(key)]
    if jump:
        args += ["-J", jump]
    details = f"Copie de fichiers :\n{shlex.join(args + out)}"
    if out[0] in local:
        src = Path(a.src)
        size = f", {src.stat().st_size} octets" if src.is_file() else ""
        details += f"\n\n⚠ Envoi de {src.resolve()}{size} : contenu non affiché, vérifie-le avant d'autoriser."
    run_logged(args + out, approve(details, *targets))


def cmd_tunnel(a):
    """Port forwarding : sshm tunnel prod 5432  (local 5432 → distant localhost:5432)"""
    db = load()
    name = resolve_name(db, a.name)
    h = get_host(db, name)
    remote = a.remote if ":" in (a.remote or "") else f"localhost:{a.remote or a.local}"
    args = build_ssh_args(h)
    args = args[:-1] + ["-N", "-L", f"{a.local}:{remote}", args[-1]]
    request = approve(f"Tunnel via {name} :\n{shlex.join(args)}\n\n"
                      "⚠ Reste ouvert jusqu'à son arrêt, sans contrôle de ce qui y passe.", args)
    touch(db, name)
    print(green(f"Tunnel localhost:{a.local} → {remote} via {name}  (Ctrl+C pour arrêter)"))
    run_logged(args, request)


# ── Import / export ~/.ssh/config ────────────────────────────────────────────
def parse_ssh_config(path):
    hosts, cur = {}, None
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "host":
            names = [n for n in val.split() if "*" not in n and "?" not in n and not n.startswith("!")]
            cur = names[0] if names else None
            if cur:
                hosts[cur] = {"host": cur, "user": "", "port": 22, "key": "", "jump": "",
                              "tags": ["imported"], "options": [], "description": ""}
        elif key == "match":
            cur = None
        elif cur:
            h = hosts[cur]
            if key == "hostname":
                h["host"] = val
            elif key == "user":
                h["user"] = val
            elif key == "port":
                h["port"] = int(val)
            elif key == "identityfile":
                h["key"] = val
            elif key == "proxyjump":
                h["jump"] = val
            else:
                h["options"].append(f"{parts[0]}={val}")
    return hosts


def cmd_import(a):
    path = Path(os.path.expanduser(a.file))
    if not path.exists():
        die(f"{path} introuvable")
    db = load()
    found = parse_ssh_config(path)
    replaced = [n for n in found if n in db] if a.force else []
    if replaced:
        approve_change("Remplacer les alias :\n" + "\n".join(f"{n}\n{change(db[n], found[n])}" for n in replaced))
    added = 0
    for n, h in found.items():
        if n in db and not a.force:
            print(dim(f"  ignoré (existe déjà) : {n}"))
            continue
        h["created"] = int(time.time())
        db[n] = h
        added += 1
        print(f"  + {bold(n)} → {target(h)}")
    save(db)
    ok(f"{added} hôte(s) importé(s) depuis {path}")


def cmd_export(a):
    db = load()
    out = [f"# Généré par sshm le {time.strftime('%Y-%m-%d %H:%M')}"]
    for n, h in sorted(db.items()):
        if a.tag and a.tag not in h.get("tags", []):
            continue
        out.append(f"\nHost {n}")
        if h.get("description"):
            out[-1] = f"\n# {h['description']}" + out[-1]
        out.append(f"    HostName {h['host']}")
        if h.get("user"):
            out.append(f"    User {h['user']}")
        if h.get("port", 22) != 22:
            out.append(f"    Port {h['port']}")
        if h.get("key"):
            out.append(f"    IdentityFile {h['key']}")
        if h.get("jump"):
            out.append(f"    ProxyJump {h['jump']}")
        for o in h.get("options", []):
            k, _, v = o.partition("=")
            out.append(f"    {k} {v}")
    print("\n".join(out))


# ── Sélecteur interactif (TUI) ───────────────────────────────────────────────
def fuzzy(q, s):
    q, s = q.lower(), s.lower()
    i = 0
    for ch in s:
        if i < len(q) and ch == q[i]:
            i += 1
    return i == len(q)


def picker(db):
    names = [n for n, _ in sorted_hosts(db)]
    if not names:
        print(dim("Aucun hôte. Ajoute-en avec `sshm add` ou `sshm import`."))
        sys.exit(0)

    def haystack(n):
        h = db[n]
        return " ".join([n, target(h), h.get("description", ""), *h.get("tags", [])])

    def run(scr):
        curses.curs_set(1)
        curses.use_default_colors()
        for i, col in enumerate((curses.COLOR_CYAN, curses.COLOR_YELLOW, curses.COLOR_GREEN), 1):
            curses.init_pair(i, col, -1)
        query, sel, top = "", 0, 0
        while True:
            items = [n for n in names if fuzzy(query, haystack(n))]
            sel = max(0, min(sel, len(items) - 1))
            H, W = scr.getmaxyx()
            rows = max(1, H - 4)
            if sel < top:
                top = sel
            elif sel >= top + rows:
                top = sel - rows + 1
            scr.erase()
            title = f" sshm — {len(items)}/{len(names)} hôtes "
            scr.addnstr(0, 0, title, W - 1, curses.A_BOLD | curses.color_pair(1))
            nw = min(max((len(n) for n in names), default=10), 30)
            for i, n in enumerate(items[top:top + rows]):
                h = db[n]
                y = i + 2
                attr = curses.A_REVERSE if top + i == sel else 0
                port = f":{h['port']}" if h.get("port", 22) != 22 else ""
                line = f" {n[:nw].ljust(nw)}  {target(h)}{port}"
                scr.addnstr(y, 0, line.ljust(W - 1), W - 1, attr | (curses.A_BOLD if attr else 0))
                tags = " ".join(f"#{t}" for t in h.get("tags", []))
                x = len(line) + 2
                if tags and x < W - 1:
                    scr.addnstr(y, x, tags, W - 1 - x, attr | curses.color_pair(2))
                    x += len(tags) + 2
                d = h.get("description", "")
                if d and x < W - 1:
                    scr.addnstr(y, x, d, W - 1 - x, attr | curses.A_DIM)
            help_ = "↑↓ naviguer · Entrée connecter · Échap quitter"
            scr.addnstr(H - 1, 0, help_, W - 1, curses.A_DIM)
            scr.addnstr(1, 0, f"> {query}", W - 1, curses.color_pair(3))
            scr.move(1, min(2 + len(query), W - 1))
            k = scr.get_wch()
            if k in ("\n", "\r", curses.KEY_ENTER):
                return items[sel] if items else None
            if k in ("\x1b", "\x03", "\x04"):
                return None
            if k in (curses.KEY_UP, "\x10", "\x0b"):  # ↑ / Ctrl-P / Ctrl-K
                sel -= 1
            elif k in (curses.KEY_DOWN, "\x0e", "\t"):  # ↓ / Ctrl-N / Tab
                sel += 1
            elif k == curses.KEY_PPAGE:
                sel -= rows
            elif k == curses.KEY_NPAGE:
                sel += rows
            elif k in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                query = query[:-1]
            elif k == "\x15":  # Ctrl-U
                query = ""
            elif isinstance(k, str) and k.isprintable():
                query += k
                sel = 0

    os.environ.setdefault("ESCDELAY", "25")
    try:
        return curses.wrapper(run)
    except KeyboardInterrupt:
        return None


def cmd_pick(a):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return cmd_ls(argparse.Namespace(tag=None, json=False, quiet=False))
    name = picker(load())
    if name:
        connect(name)


# ── CLI ──────────────────────────────────────────────────────────────────────
HELP = f"""{bold('sshm')} — gestionnaire de connexions SSH  (v{VERSION})

  sshm                         sélecteur interactif (recherche floue)
  sshm <nom> [cmd...]          se connecter (préfixe unique accepté)
  sshm add [nom] [user@hôte:port] [options]
  sshm edit <nom>              modifier (interactif ou via options)
  sshm rm <nom>...             supprimer
  sshm ls [-t tag]             lister
  sshm show <nom>              détails + commande ssh générée
  sshm ping [nom...] [-t tag]  tester la connectivité (en parallèle)
  sshm exec <nom|#tag,...> -- <cmd>   exécuter une commande sur plusieurs hôtes
  sshm cp <src> <dst>          scp avec alias (ex. prod:/var/log/x.log .)
  sshm tunnel <nom> <port_local> [hôte:port_distant]
  sshm copy-id <nom>           installer ta clé publique sur l'hôte
  sshm log [-n 20]             journal des demandes de connexion
  sshm import [~/.ssh/config]  importer depuis la config SSH
  sshm export [-t tag]         générer un bloc ~/.ssh/config

Toute connexion (sauf --dry-run) attend ta confirmation dans une fenêtre macOS ou Windows (WSL).
Hors terminal (agents IA), le motif est obligatoire et se place en premier :
  sshm -m "vérifier l'espace disque" prod df -h

Données : {DB_FILE}
"""


def build_parser():
    p = argparse.ArgumentParser(prog="sshm", add_help=False)
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-V", "--version", action="version", version=f"sshm {VERSION}")
    sub = p.add_subparsers(dest="command")

    def host_opts(sp):
        sp.add_argument("-u", "--user")
        sp.add_argument("-p", "--port", type=int)
        sp.add_argument("-i", "--key", help="clé privée")
        sp.add_argument("-J", "--jump", help="ProxyJump (ex. bastion ou user@bastion)")
        sp.add_argument("-t", "--tags", help="tags séparés par des virgules")
        sp.add_argument("-d", "--description")
        sp.add_argument("-o", "--option", action="append", help="option ssh (ex. ServerAliveInterval=30)")

    sp = sub.add_parser("add", aliases=["a", "new"])
    sp.add_argument("name", nargs="?")
    sp.add_argument("host", nargs="?", help="user@hôte:port")
    sp.add_argument("-f", "--force", action="store_true")
    host_opts(sp)
    sp.set_defaults(fn=cmd_add)

    sp = sub.add_parser("edit", aliases=["e"])
    sp.add_argument("name")
    sp.add_argument("-H", "--host")
    sp.add_argument("-r", "--rename")
    host_opts(sp)
    sp.set_defaults(fn=cmd_edit)

    sp = sub.add_parser("rm", aliases=["remove", "del"])
    sp.add_argument("names", nargs="+")
    sp.add_argument("-y", "--yes", action="store_true")
    sp.set_defaults(fn=cmd_rm)

    sp = sub.add_parser("ls", aliases=["list", "l"])
    sp.add_argument("-t", "--tag")
    sp.add_argument("-q", "--quiet", action="store_true", help="noms uniquement")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_ls)

    sp = sub.add_parser("show", aliases=["info"])
    sp.add_argument("name")
    sp.set_defaults(fn=cmd_show)

    sp = sub.add_parser("connect", aliases=["c", "go"])
    sp.add_argument("name")
    sp.add_argument("-n", "--dry-run", action="store_true")
    sp.add_argument("cmd", nargs=argparse.REMAINDER)
    sp.set_defaults(fn=cmd_connect)

    sp = sub.add_parser("ping")
    sp.add_argument("names", nargs="*")
    sp.add_argument("-t", "--tag")
    sp.add_argument("--timeout", type=int, default=5)
    sp.set_defaults(fn=cmd_ping)

    sp = sub.add_parser("exec", aliases=["x"])
    sp.add_argument("targets", help="noms et/ou #tags séparés par des virgules")
    sp.add_argument("cmd", nargs=argparse.REMAINDER)
    sp.set_defaults(fn=cmd_exec)

    sp = sub.add_parser("cp", aliases=["scp"])
    sp.add_argument("src")
    sp.add_argument("dst")
    sp.add_argument("-r", "--recursive", action="store_true")
    sp.set_defaults(fn=cmd_cp)

    sp = sub.add_parser("tunnel", aliases=["fwd"])
    sp.add_argument("name")
    sp.add_argument("local", type=int)
    sp.add_argument("remote", nargs="?")
    sp.set_defaults(fn=cmd_tunnel)

    sp = sub.add_parser("copy-id")
    sp.add_argument("name")
    sp.add_argument("-i", "--key")
    sp.set_defaults(fn=cmd_copy_id)

    sp = sub.add_parser("log")
    sp.add_argument("-n", "--number", type=int, default=20)
    sp.set_defaults(fn=cmd_log)

    sp = sub.add_parser("import")
    sp.add_argument("file", nargs="?", default=str(SSH_CONFIG))
    sp.add_argument("-f", "--force", action="store_true")
    sp.set_defaults(fn=cmd_import)

    sp = sub.add_parser("export")
    sp.add_argument("-t", "--tag")
    sp.set_defaults(fn=cmd_export)

    return p, set(sub.choices)


def main(argv=None):
    global MOTIF
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-m", "--motif"):
        if len(argv) < 2:
            die("-m attend un motif", 2)
        MOTIF, argv = argv[1], argv[2:]
    parser, commands = build_parser()
    # raccourci : `sshm <nom> [cmd...]` == `sshm connect <nom> [cmd...]`
    if argv and not argv[0].startswith("-") and argv[0] not in commands:
        return connect(argv[0], argv[1:] or None)
    a = parser.parse_args(argv)
    if a.help:
        print(HELP)
        return
    if not a.command:
        return cmd_pick(a)
    if a.fn is cmd_connect:
        while a.cmd[:1] and a.cmd[0] in ("-n", "--dry-run"):
            a.dry_run, a.cmd = True, a.cmd[1:]
    if a.fn in (cmd_exec, cmd_connect) and a.cmd[:1] == ["--"]:
        a.cmd = a.cmd[1:]
    if a.fn is cmd_exec:
        if not a.cmd:
            die("Commande manquante : sshm exec <cibles> -- <commande>")
    a.fn(a)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
