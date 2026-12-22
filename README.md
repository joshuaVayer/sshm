![sshm : un agent IA demande une connexion avec un motif, tu refuses ou tu autorises](assets/banner.svg)

# sshm : gestionnaire SSH orienté agents IA

Laisse tes agents IA (Claude Code, Codex, etc.) travailler sur tes serveurs en
SSH, sans qu'ils se connectent dans ton dos : chaque connexion passant par sshm
est une **demande**, avec un motif obligatoire, que tu acceptes ou refuses à la main.

```
agent  →  sshm -m "vérifier l'espace disque" prod df -h
toi    →  une fenêtre affiche le motif, le serveur et la commande exacte
          [Refuser]  [Autoriser]
```

- **Refus par défaut** : pas de clic, délai dépassé ou fenêtre impossible = pas de connexion.
- **Refus expliqué** : ta réponse est transmise à l'agent.
- **Journal** : `sshm log` montre ce qui a été demandé, pourquoi, et ta réponse.
- **Alias** : l'agent utilise `prod`, pas besoin de lui redonner hôte, port, clé et rebond.
- **Aucun mot de passe stocké** : sshm s'appuie sur tes clés / ssh-agent.
- **Python, stdlib uniquement**. macOS et WSL (WSL pas encore testé sur une vraie machine).
- Agréable aussi pour les humains : sélecteur interactif avec recherche floue.

Les hôtes sont enregistrés dans `~/.config/sshm/hosts.json` (chmod 600).

## Démo

[![Démo : la demande « rm -rf /var/log » d'un agent est refusée avec une explication](assets/demo.jpg)](assets/demo.mp4)

[▶ Voir la vidéo (24 s, avec le son)](assets/demo.mp4). La fenêtre y est stylisée : la vraie est
une boîte de dialogue du système.

## Demande de connexion

Tout ce qui ouvre une connexion (`connect`, sélecteur, `exec`, `ping`, `cp`,
`tunnel`, `copy-id`) affiche une fenêtre avec le motif et la commande exacte.
Sans clic sur « Autoriser » (« Oui » sous WSL) sous 110 s, la connexion est refusée.

Compatible macOS et WSL (fenêtre Windows via `powershell.exe`, interop activée).
Ailleurs, faute de fenêtre, toute connexion est refusée.

En cas de refus, tu peux écrire une explication (« utilise plutôt la préprod ») :
l'agent la reçoit dans le message d'erreur et peut se corriger.

Hors terminal (agents IA), le motif est obligatoire et se place en premier :

```sh
sshm -m "vérifier l'espace disque" prod df -h
```

### Journal

`sshm log` affiche les demandes : date, réponse, code de sortie, motif, commande et
explication du refus. Elles sont stockées dans `~/.config/sshm/log.jsonl` (chmod 600).
Les commandes y figurent en clair : évite d'y passer des mots de passe. Un agent qui
tourne sous ton compte peut modifier ce fichier : c'est un historique, pas une preuve.

La fenêtre affiche aussi la destination réelle calculée par `ssh -G` (`~/.ssh/config`,
rebonds, `ProxyCommand`...), revérifiée après ton clic. Hors terminal, modifier,
remplacer ou supprimer un alias existant demande la même confirmation.

## Sécurité : ce que sshm ne fait pas

**sshm est un garde-fou, pas une barrière de sécurité.** Il arrête un agent qui joue
le jeu, pas un agent qui cherche à le contourner. Un programme lancé sous ton compte peut :

- appeler `ssh` directement avec tes clés, ou modifier `sshm.py`, `hosts.json` et le journal ;
- simuler un clic ou une touche dans la fenêtre (sur Mac, avec la permission Accessibilité) ;
- garder un accès après un seul accord : `copy-id`, tunnel ou session interactive.

Le contenu d'un fichier envoyé par `cp` ou par l'entrée standard n'est pas affiché. Le
motif est écrit par l'agent : fie-toi à la commande et à la destination.

Pour une vraie barrière, protège tes clés par une validation à chaque utilisation
(Touch ID, clé matérielle) et donne aux agents un compte serveur aux droits limités.

## Brancher un agent

À mettre dans son fichier d'instructions (`CLAUDE.md`, `AGENTS.md`...) :

```md
Pour toute connexion SSH, utilise `sshm -m "<motif précis>" <alias> <commande>`.
`sshm ls` liste les serveurs. N'appelle jamais ssh, scp, sftp ou rsync directement.
Si une demande est refusée, n'insiste pas : demande-moi.
```

Pour Claude Code, ajoute ces règles à `~/.claude/settings.json` afin que les
appels directs demandent aussi confirmation (adapte le chemin de `sshm.py`) :

```json
{
  "permissions": {
    "ask": [
      "Bash(ssh:*)", "Bash(scp:*)", "Bash(sftp:*)", "Bash(rsync:*)",
      "Edit(~/chemin/vers/sshm/sshm.py)"
    ]
  }
}
```

## Installation

```sh
git clone https://github.com/joshuaVayer/sshm.git && cd sshm
mkdir -p ~/.local/bin
ln -sf "$PWD/sshm.py" ~/.local/bin/sshm
# autocomplétion zsh (optionnel)
mkdir -p ~/.zfunc && ln -sf "$PWD/_sshm" ~/.zfunc/_sshm
echo 'fpath=(~/.zfunc $fpath); autoload -Uz compinit && compinit' >> ~/.zshrc
```

## Utilisation

```sh
sshm                                   # sélecteur interactif, recherche floue
sshm add prod deploy@10.0.0.5:2222 -t web,prod -d "Serveur prod"
sshm add db postgres@10.0.0.9 -J bastion   # rebond via un autre alias sshm
sshm add                               # mode questions/réponses
sshm prod                              # connexion (préfixe unique accepté : `sshm pr`)
sshm prod uptime                       # exécuter une commande
sshm ls -t prod                        # lister par tag
sshm show prod                         # détails + commande ssh générée
sshm edit prod -p 22 --rename prod-old
sshm ping -t prod                      # test de connectivité en parallèle (serveurs déjà connus)
sshm exec '#web,db' -- df -h           # commande sur plusieurs hôtes
sshm cp prod:/var/log/app.log .        # scp avec alias
sshm tunnel db 5432                    # localhost:5432 → db:5432
sshm copy-id prod                      # installer sa clé publique
sshm log -n 50                         # journal des demandes
sshm import                            # importer ~/.ssh/config
sshm export >> ~/.ssh/config           # et inversement
sshm connect prod -n                   # dry-run : affiche la commande ssh
```

## Sélecteur

Taper pour filtrer (nom, hôte, tags, description), ↑/↓ ou Ctrl-P/N,
Entrée pour se connecter, Échap pour quitter. Les hôtes récents remontent en tête.

`SSHM_HOME` permet de changer le dossier de données.

## Tests

```sh
python3 -m unittest
```

## Licence

[MIT](LICENSE), sauf la musique de la vidéo de démo : Sascha Ende, [ende.app](https://ende.app),
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
