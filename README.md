# hy2-easy

Installez votre propre VPN **Hysteria2** (UDP) sur un VPS ou un conteneur LXC avec une seule commande.

## Fonctionnalités

- Détecte LXC (port redirigé) ou KVM/VPS (port créé et ouvert automatiquement)
- Vérifie le domaine (enregistrement A, HTTPS) et obtient un certificat Let's Encrypt quand c'est possible, sinon utilise un certificat auto-signé épinglé
- Affiche le lien et le QR code dans le terminal
- Page web temporaire (5 min), protégée par un code à 6 chiffres visible uniquement dans le terminal
- Surveillance en direct : débit, clients, domaines contactés
- Désinstallation complète en une commande

## Prérequis

- Linux avec **systemd** et Python 3, accès **root**
- Un **port UDP** joignable depuis Internet (sur LXC, demandez à votre hébergeur de le rediriger)
- Un nom de domaine

## Installation

```bash
git clone https://github.com/toscani-tenekeu/hy2-easy.git
cd hy2-easy
sudo python3 hy2-setup.py
```

Répondez aux questions. Le script se termine par `TERMINÉ` et affiche votre lien.

## Sur le téléphone

1. Installez **Hiddify**, **NekoBox** ou **v2rayNG**.
2. Importez le lien ou scannez le QR code.
3. Connectez-vous, puis vérifiez votre IP sur <https://ifconfig.me>.

## Commandes

| Commande | Description |
|---|---|
| `hy2 info` | Instructions, lien et QR code |
| `hy2 link` | Lien et QR code |
| `hy2 watch` | Surveillance en direct |
| `hy2 status` | État du service et trafic |
| `hy2 logs` | Journal en direct |
| `hy2 page` | Nouvelle page web temporaire |
| `hy2 uninstall` | Tout désinstaller |

## Désinstallation

```bash
sudo python3 hy2-uninstall.py            # demande confirmation
sudo python3 hy2-uninstall.py --dry-run  # simulation, ne modifie rien
```

## État du projet

Testé sur Ubuntu 24.04 en conteneur LXC (installation exécutée avec les appels système simulés). L'installation sur KVM et l'émission d'un certificat Let's Encrypt n'ont pas encore été testées en conditions réelles. Les retours et *pull requests* sont les bienvenus.

## Utilisation responsable

Utilisez cet outil sur des serveurs qui vous appartiennent, dans le respect des lois de votre pays et des conditions de votre hébergeur et de votre opérateur. `hy2 watch` montre les domaines visités par les clients : prévenez toute personne à qui vous donnez un accès.

## Licence

[MIT](LICENSE). Ce projet installe [Hysteria](https://github.com/apernet/hysteria), un logiciel tiers distribué sous sa propre licence.
