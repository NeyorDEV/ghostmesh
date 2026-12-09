// English is the default and lives in the HTML / JS. French is applied on top of what is displayed.
// Switching language reloads the page, so the original English text never has to be restored.
(function () {
  let lang = 'en';
  try { lang = localStorage.getItem('ghostmesh-lang') === 'fr' ? 'fr' : 'en'; } catch (_) {}

  const FR = {
    // header, banners, cards
    'Initializing...': 'Initialisation...',
    'Active • Mesh Ready': 'Actif • Réseau prêt',
    'Standby': 'En attente',
    'Starting mesh engine...': 'Démarrage du moteur...',
    'Unavailable': 'Indisponible',
    'Switch light / dark theme': 'Thème clair / sombre',
    'Switch theme': 'Changer de thème',
    'Incoming Connection Request': 'Demande de connexion entrante',
    'Accept': 'Accepter',
    'Decline': 'Refuser',
    'UPDATE': 'MISE À JOUR',
    'is available!': 'est disponible !',
    'Update now': 'Mettre à jour',
    'Updating...': 'Mise à jour...',
    'Dismiss': 'Ignorer',
    'Virtual Network': 'Réseau virtuel',
    'Interface:': 'Interface :',
    'Public Endpoint (STUN)': 'Adresse publique (STUN)',
    'Resolving...': 'Résolution...',
    'Link:': 'Liaison :',
    'UDP hole punching': 'Perçage UDP',
    'TCP fallback active': 'Repli TCP actif',
    'Node Identifier': 'Identifiant du nœud',
    'Loading...': 'Chargement...',
    'Crypto:': 'Chiffrement :',
    'Invite Peer': 'Inviter un pair',
    'Join Network': 'Rejoindre un réseau',
    'Peers:': 'Pairs :',

    // peers table
    'Direct P2P Mesh Links': 'Liaisons P2P directes',
    'Refresh': 'Actualiser',
    'Node ID': 'ID du nœud',
    'Endpoint': 'Adresse',
    'Connection Type': 'Type de connexion',
    'Last Seen': 'Vu',
    'Control': 'Actions',
    'No peers connected yet. Click "Invite Peer" or "Join Network" to establish a direct P2P link.':
      'Aucun pair connecté. Cliquez sur « Inviter un pair » ou « Rejoindre un réseau » pour créer une liaison directe.',
    'Connected (Direct P2P)': 'Connecté (P2P direct)',
    'Disconnected': 'Déconnecté',
    'Punching NAT': 'Traversée du NAT',
    'Relayed': 'Relayé',
    'Unreachable (no reply)': 'Injoignable (aucune réponse)',
    'just now': "à l'instant",
    'never': 'jamais',
    'Clip': 'Copier',
    'Exit Node': 'Passerelle',
    'Exit: ON': 'Passerelle : ON',
    'Disconnect': 'Déconnecter',
    'Windows Remote Desktop': 'Bureau à distance Windows',
    'Encrypted Chat': 'Messagerie chiffrée',
    'Send Clipboard to Peer': 'Envoyer le presse-papiers à ce pair',
    'Route all Internet through this peer': 'Faire passer tout Internet par ce pair',
    'Disconnect and remove peer': 'Déconnecter et retirer le pair',

    // diagnostics
    'Connectivity Diagnostics': 'Diagnostic de connexion',
    'Loading': 'Chargement',
    'Public endpoint': 'Adresse publique',
    'Unreachable': 'Injoignable',
    'Router port mapping': 'Ouverture de port sur la box',
    'Failed': 'Échec',
    'In progress...': 'En cours...',
    'Router WAN IP': 'IP WAN de la box',
    'unknown': 'inconnue',
    'unavailable': 'indisponible',
    'TCP fallback': 'Repli TCP',
    'Packets received': 'Paquets reçus',
    'Rejected packets': 'Paquets rejetés',
    'Last packet': 'Dernier paquet',
    'TCP links': 'Liaisons TCP',
    'No connectivity problem detected.': 'Aucun problème de connexion détecté.',

    // known devices
    'Known Devices (Saved Pairs)': 'Appareils connus (appairés)',
    'Device Alias': "Nom de l'appareil",
    'Last Known Endpoint': 'Dernière adresse connue',
    'Permissions (Mesh Firewall)': 'Autorisations (pare-feu)',
    'Network access': 'Accès réseau',
    'Authorization & Connect': 'Autorisation et connexion',
    'No saved devices yet. Connected machines will be remembered here for easy reconnect.':
      'Aucun appareil enregistré. Les machines connectées apparaîtront ici pour se reconnecter facilement.',
    'Drop': 'Fichiers',
    'Temp': 'Temp.',
    'Allow Remote Desktop': 'Autoriser le bureau à distance',
    'Allow GhostDrop file transfer': 'Autoriser les transferts GhostDrop',
    'Temporary session: revoke on disconnect': 'Session temporaire : révoquée à la déconnexion',
    'What this device may reach on this PC': 'Ce que cet appareil peut joindre sur ce PC',
    'full': 'complet',
    'phone': 'téléphone',
    'blocked': 'bloqué',
    'REVOKED': 'RÉVOQUÉ',
    'Revoke': 'Révoquer',
    'Connect': 'Connecter',
    'Forget': 'Oublier',

    // GhostDrop and GhostSync
    'GhostDrop - Direct P2P File Transfer': 'GhostDrop - Transfert de fichiers en P2P',
    'Open Transfers Folder': 'Ouvrir le dossier des transferts',
    'Open Received Folder': 'Ouvrir les fichiers reçus',
    'Target Peer': 'Pair destinataire',
    'Select a connected peer...': 'Choisissez un pair connecté...',
    'Select File (No size limit - High-speed P2P stream)': 'Fichier (sans limite de taille, flux P2P rapide)',
    'e.g. C:\\Files\\video.mp4 or click Browse': 'ex. C:\\Fichiers\\video.mp4 ou cliquez sur Parcourir',
    'Browse...': 'Parcourir...',
    'Send with GhostDrop': 'Envoyer avec GhostDrop',
    'Initiating...': 'Démarrage...',
    'Transfer in progress...': 'Transfert en cours...',
    'GhostSync - Continuous Folder Synchronization': 'GhostSync - Synchronisation continue de dossier',
    'Idle': 'Inactif',
    'Active Sync': 'Synchronisation active',
    'Designate a local directory to automatically synchronize new and modified files across connected peers in real time:':
      'Choisissez un dossier local : les fichiers nouveaux et modifiés sont synchronisés en temps réel avec les pairs connectés.',
    'Local Sync Folder': 'Dossier local à synchroniser',
    'Set Folder': 'Définir le dossier',
    'Saving...': 'Enregistrement...',
    'No folder configured': 'Aucun dossier configuré',

    // preferences
    'System & Network Preferences': 'Préférences système et réseau',
    'Start GhostMesh automatically on Windows login (Runs silently in system tray)':
      "Lancer GhostMesh à l'ouverture de session Windows (en arrière-plan dans la zone de notification)",
    'Clipboard Sync: Automatically synchronize clipboard text across connected mesh peers':
      'Presse-papiers partagé : synchroniser automatiquement le texte copié avec les pairs connectés',
    'Exit Node Gateway: Allow remote mesh peers to route their Internet connection through this PC':
      'Passerelle Internet : autoriser les pairs à faire passer leur connexion Internet par ce PC',

    // modals
    '[END-TO-END ENCRYPTED]': '[CHIFFRÉ DE BOUT EN BOUT]',
    'Direct P2P ephemeral session. No logs stored to disk.': 'Session P2P éphémère. Aucun historique sur le disque.',
    'Type an encrypted message (Enter to send)...': 'Message chiffré (Entrée pour envoyer)...',
    'Send': 'Envoyer',
    'Loading secure chat...': 'Chargement de la messagerie...',
    'No messages yet. Send an encrypted message below.': 'Aucun message. Écrivez ci-dessous.',
    'Invitation Ticket': "Ticket d'invitation",
    'Share this encrypted pairing ticket or scan the QR Code on another machine to establish a direct tunnel:':
      'Partagez ce ticket ou scannez le QR code depuis une autre machine pour créer un tunnel direct :',
    'Generating...': 'Génération...',
    'Generating encrypted ticket...': 'Génération du ticket...',
    'Generating QR Code...': 'Génération du QR code...',
    'Toggle QR Code': 'Afficher / masquer le QR code',
    'Copy Ticket': 'Copier le ticket',
    'Copied!': 'Copié !',
    'Close': 'Fermer',
    'Connect to Remote Peer': 'Se connecter à un pair',
    'Paste the invitation ticket starting with': "Collez le ticket d'invitation commençant par",
    'provided by the peer:': 'fourni par le pair :',
    'Cancel': 'Annuler',
    'Connecting...': 'Connexion...',

    // toasts and dialogs
    'Clipboard is empty': 'Le presse-papiers est vide',
    'Exit Node Gateway deactivated (Direct Internet)': 'Passerelle désactivée (Internet direct)',
    'Autostart configuration updated': 'Démarrage automatique mis à jour',
    'Clipboard sync preference saved': 'Préférence du presse-papiers enregistrée',
    'Exit Node sharing enabled': 'Partage Internet activé',
    'Exit Node sharing disabled': 'Partage Internet désactivé',
    'Revoke this device? It will be refused here and on your other connected devices.':
      'Révoquer cet appareil ? Il sera refusé ici et sur vos autres appareils connectés.',
  };

  // Texts with a variable part.
  const PATTERNS = [
    [/^(\d+)s ago$/, 'il y a $1 s'],
    [/^(\d+)m ago$/, 'il y a $1 min'],
    [/^(\d+)h ago$/, 'il y a $1 h'],
    [/^(\d+)d ago$/, 'il y a $1 j'],
    [/^(\d+) saved$/, '$1 enregistré(s)'],
    [/^Node: /, 'Nœud : '],
    [/^Sending: /, 'Envoi : '],
    [/^Receiving: /, 'Réception : '],
    [/^listening on /, 'à l’écoute sur '],
    [/^Are you sure you want to disconnect peer (.*)\?$/, 'Déconnecter le pair $1 ?'],
    [/^Connection request sent to (.*)\. Waiting for peer to accept\.$/, 'Demande envoyée à $1. En attente de son accord.'],
    [/^Clipboard sent to (.*) \((\d+) chars\)$/, 'Presse-papiers envoyé à $1 ($2 caractères)'],
    [/^Clipboard auto-synced from (.*) \((\d+) chars\)$/, 'Presse-papiers reçu de $1 ($2 caractères)'],
    [/^Received clipboard from (.*) \(Auto-sync disabled\)$/, 'Presse-papiers reçu de $1 (synchronisation désactivée)'],
    [/^Routing Internet through Exit Node /, 'Internet passe par la passerelle '],
    [/^(Failed to disconnect|Could not update access|Could not revoke|Failed to send message|Failed to update startup configuration): /, 'Échec : '],
    [/^(GhostDrop|GhostSync|Join|Accept|Decline|Connection request|Forget|RDP launch|Exit Node|Exit node sharing|Clipboard settings|Clipboard send) error: /, 'Erreur : '],
    [/^Update failed: /, 'Échec de la mise à jour : '],
    [/^Cannot open folder: /, "Impossible d'ouvrir le dossier : "],
  ];

  function tr(text) {
    const key = text.replace(/\s+/g, ' ').trim();
    if (!key) return text;
    let out = FR[key];
    if (out === undefined) {
      for (const [re, to] of PATTERNS) {
        if (re.test(key)) { out = key.replace(re, to); break; }
      }
    }
    if (out === undefined) return text;
    const lead = text.match(/^\s*/)[0];
    const tail = text.match(/\s*$/)[0];
    return lead + out + tail;
  }

  // Never touch what people typed: chat messages and device names.
  const USER_CONTENT = '.chat-text, td strong.alias, textarea, script, style';

  function translate(node) {
    if (node.nodeType === Node.TEXT_NODE) {
      if (node.parentElement && node.parentElement.closest(USER_CONTENT)) return;
      const next = tr(node.nodeValue);
      if (next !== node.nodeValue) node.nodeValue = next;
      return;
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    for (const attr of ['title', 'placeholder', 'aria-label']) {
      const value = node.getAttribute(attr);
      if (value) {
        const next = tr(value);
        if (next !== value) node.setAttribute(attr, next);
      }
    }
    node.childNodes.forEach(translate);
  }

  const button = document.getElementById('btn-lang');
  if (button) {
    button.textContent = lang === 'fr' ? 'EN' : 'FR';
    button.title = lang === 'fr' ? 'Switch to English' : 'Passer en français';
    button.addEventListener('click', () => {
      try { localStorage.setItem('ghostmesh-lang', lang === 'fr' ? 'en' : 'fr'); } catch (_) {}
      location.reload();
    });
  }

  if (lang !== 'fr') return;
  document.documentElement.lang = 'fr';
  const nativeAlert = window.alert.bind(window);
  const nativeConfirm = window.confirm.bind(window);
  window.alert = (m) => nativeAlert(tr(String(m)));
  window.confirm = (m) => nativeConfirm(tr(String(m)));

  translate(document.body);
  // The dashboard redraws itself every few seconds: translate whatever appears.
  new MutationObserver((changes) => {
    for (const c of changes) {
      if (c.type === 'characterData') translate(c.target);
      else c.addedNodes.forEach(translate);
    }
  }).observe(document.body, { childList: true, characterData: true, subtree: true });
})();
