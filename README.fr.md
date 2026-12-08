# GhostMesh

[English](README.md) | **Français**

[![Release GitHub](https://img.shields.io/github/v/release/NeyorDEV/ghostmesh?color=06b6d4)](https://github.com/NeyorDEV/ghostmesh/releases/latest)
[![CI & Build](https://github.com/NeyorDEV/ghostmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/NeyorDEV/ghostmesh/actions/workflows/ci.yml)
[![Licence](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#licence)

> **Réseau maillé pair à pair chiffré, décentralisé et sans configuration.**

GhostMesh relie directement vos appareils en UDP, avec un relais facultatif que vous hébergez quand aucune route directe n'existe. Il chiffre de bout en bout (X25519 + ChaCha20-Poly1305) et traverse automatiquement les NAT (perçage UDP avec des serveurs STUN publics), même quand les adresses IP changent.

---

## Téléchargements

Téléchargez les exécutables autonomes depuis la **[dernière release (v0.3.1)](https://github.com/NeyorDEV/ghostmesh/releases/latest)** :

- **`ghostmesh-gui.exe` (application de bureau) :**
  - Application complète : tableau de bord, QR code, gestion des pairs, bureau à distance en un clic, messagerie et transferts de fichiers.
  - Un double-clic la lance, sans installation.
  - Interface en anglais par défaut ; le bouton **FR** en haut passe en français.
- **`ghostmesh-cli.exe` (ligne de commande) :**
  - Binaire console pour les terminaux, les serveurs sans écran et les scripts (`ghostmesh-cli.exe up`, `status`, `invite`).
- **`ghost-relay.exe` (serveur facultatif) :**
  - Serveur de relais et de rencontre, utile seulement si vous hébergez le vôtre (voir [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md), en anglais).

---

## Fonctionnalités

- **Connexion P2P directe et UPnP automatique :** traverse les box et les pare-feux par perçage UDP et ouverture automatique de port.
- **Appareils connus avec consentement :** les machines appairées sont mémorisées. La reconnexion envoie une demande à **Accepter** ou **Refuser**.
- **Pare-feu par appareil :** autorisez ou bloquez le bureau à distance, les transferts GhostDrop et les sessions temporaires.
- **Presse-papiers partagé :** envoi en un clic ou synchronisation automatique.
- **Passerelle Internet :** faites passer votre connexion par un pair de confiance, par exemple votre PC depuis un Wi-Fi public.
- **GhostChat :** messagerie chiffrée de bout en bout, sans historique sur le disque.
- **GhostDrop :** transferts de fichiers et de dossiers, avec reprise après coupure.
- **Bureau à distance Windows :** `mstsc.exe` à travers les adresses virtuelles chiffrées (`10.42.X.Y`).
- **Démarrage automatique :** lancement discret à l'ouverture de session Windows.
- **GhostSync :** synchronisation continue d'un dossier avec les pairs connectés.
- **Appairage par QR code.**
- **Routage à plusieurs sauts :** un pair intermédiaire transmet les paquets quand la liaison directe manque.
- **Repli réseau :** TCP (port 443 d'abord), ou votre propre relais, quand l'UDP est filtré.
- **Réseau virtuel (Wintun) :** adresses `10.42.X.Y/16` pour SMB, SSH, jeux en réseau local et bureau à distance.

---

## Au-delà de la connexion directe

- **Relais** (`ghostmesh relay add hôte:port#clé`) : quand deux appareils ne peuvent pas se joindre (CGNAT, NAT symétrique, pare-feu strict), les paquets chiffrés passent par un relais **que vous hébergez**. Le trafic revient en direct dès que possible. Aucun relais n'est configuré par défaut.
- **Rencontre** (`ghostmesh rendezvous add hôte:port`) : les appareils appairés se retrouvent après un changement d'adresse, sans nouveau ticket.
- **Diagnostic** (`ghostmesh status`) : type de NAT, adresses candidates, relais, pairs directs ou relayés.
- **Clés :** la clé privée est dans le coffre du système ; les sessions sont renouvelées toutes les 10 minutes ou tous les 1 Gio.
- **Contrôle d'accès** (`ghostmesh access <nœud> phone --ports 8765,5173`) : profils par appareil, tout est refusé par défaut pour les profils restreints.
- **Révocation** (`ghostmesh revoke <nœud>`) et expiration (`ghostmesh expire <nœud> <heures>`).
- **Noms et HTTPS** (`ghostmesh dns ...`, `ghostmesh serve 5173`) : `https://<nom>.ghost` avec un certificat valide, voir [docs/HTTPS-NAMES.md](docs/HTTPS-NAMES.md) (en anglais).
- **Mode arrière-plan** (`ghostmesh service install`) : unité systemd, tâche launchd ou tâche Windows à l'ouverture de session.

---

## Démarrage rapide

### Option A : avec npx (Windows, sans Rust)

```bash
# Sur la machine A (hôte)
npx ghostmesh-cli invite

# Sur la machine B (invitée)
npx ghostmesh-cli join <ticket>
```

### Option B : compiler depuis les sources

```bash
cargo build --release

# Sur la machine A
cargo run -p ghost-cli -- invite

# Sur la machine B
cargo run -p ghost-cli -- join <ticket>
```

---

## Pour aller plus loin

[ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md) et [CHANGELOG.md](CHANGELOG.md) sont en anglais.

---

## Licence

Au choix : [MIT](LICENSE-MIT) ou [Apache-2.0](LICENSE-APACHE).
