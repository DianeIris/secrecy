# Projet 6 – Chiffrement de Messages Éphémères avec Forward Secrecy
> Signal Protocol Simplifié – Python 3 · cryptography · M1

---

## Présentation

Ce projet implémente une version minimale du protocole Signal en ligne de commande.
Deux clients (Alice et Bob) échangent des messages chiffrés où **la clé DH est
renouvelée à chaque message** (ratchet asymétrique). La propriété démontrée est le
**Forward Secrecy** : compromettre la clé courante d'un participant ne permet pas de
déchiffrer les messages passés.

---

## Dépendances

```bash
pip install cryptography
```

Python 3.10+ recommandé (annotations `tuple` et `X25519PublicKey.from_public_bytes`).

---

## Structure du projet

```
signal_project/
├── test_ecdh.py   # Jour 1 – Test de base ECDH X25519
├── client.py      # Jours 2-5 – Classe Client, ratchet, chiffrement
├── main.py        # Jour 6 – Interface CLI + démo Forward Secrecy
└── README.md      # Ce fichier
```

---

## Lancer le projet

### Test ECDH (Jour 1)
```bash
python test_ecdh.py
```
Vérifie qu'Alice et Bob obtiennent le même secret partagé sans se l'envoyer.

### Tests unitaires (Jours 2-5)
```bash
python client.py
```
Établissement de session + 3 messages chiffrés/déchiffrés avec rotation de clés.

### Démo automatique Forward Secrecy (Jour 6 – pour le jury)
```bash
python main.py --demo
```
Scénario fixe reproductible :
1. 5 messages Alice → Bob (paquets interceptés par un attaquant)
2. Vol de la clé privée actuelle de Bob
3. Tentatives de déchiffrement → toutes échouent (`InvalidTag`)

### Mode interactif (Jour 6)
```bash
python main.py
```
Commandes disponibles :
```
alice <message>   – Alice envoie un message à Bob
bob   <message>   – Bob envoie un message à Alice
demo              – Simuler une compromission
history           – Afficher les paquets interceptés
quit              – Quitter
```

---

## Architecture cryptographique

### 1. Établissement de session – X3DH simplifié

```
Alice.session_key = HKDF( ECDH(alice._priv, bob.pub) )
Bob.session_key   = HKDF( ECDH(bob._priv,   alice.pub) )
→ alice.session_key == bob.session_key  ✅
```

Le vrai X3DH utilise plusieurs clés pré-signées. Ici on simplifie à un seul échange
ECDH initial, suffisant pour M1.

### 2. Ratchet asymétrique – DH Ratchet

À chaque message envoyé par Alice (msg #k) :

```
priv_eph_k, pub_eph_k  ← nouvelles clés éphémères (X25519)
S_k     = ECDH(priv_eph_k, pub_bob_k)
msg_key = HKDF(S_k, info="ratchet-msg-k")
cipher  = AES-256-GCM(msg_key, texte)
DÉTRUIRE priv_eph_k                        ← Forward Secrecy émetteur
```

À chaque message reçu par Bob :

```
S_k     = ECDH(bob._priv_k, pub_eph_k)    ← même secret
Déchiffrer avec msg_key
new_priv_bob ← nouvelle paire générée
DÉTRUIRE bob._priv_k                       ← Forward Secrecy récepteur
bob._priv ← new_priv_bob
```

Alice met à jour `peer_pub_bob` avec la nouvelle pub de Bob (ACK de ratchet).

### 3. Primitives utilisées

| Primitive | Rôle | Implémentation |
|-----------|------|----------------|
| X25519 (ECDH) | Échange de clés | `cryptography.hazmat.primitives.asymmetric.x25519` |
| HKDF-SHA256 | Dérivation de clé | `cryptography.hazmat.primitives.kdf.hkdf` |
| AES-256-GCM | Chiffrement authentifié (AEAD) | `cryptography.hazmat.primitives.ciphers.aead.AESGCM` |

---

## Pourquoi le Forward Secrecy fonctionne

Pour déchiffrer le message #k, un attaquant aurait besoin de :

```
ECDH(priv_eph_alice_k, pub_bob_k)
```

Or :
- `priv_eph_alice_k` → **détruite immédiatement** après l'envoi du msg #k
- `pub_bob_k` correspond à `_priv_bob_k` → **détruites** après la réception du msg #k

La clé privée volée après le message N est une clé qui n'a **jamais été utilisée**
pour les messages 1 à N−1. Les secrets ECDH passés sont cryptographiquement perdus.

---

## Limites de l'implémentation

1. **Absence de Double Ratchet symétrique** : le vrai protocole Signal combine un
   ratchet DH (asymétrique, implémenté ici) *et* un ratchet de chaîne symétrique
   (KDF chain). Ce dernier permet de tolérer des messages hors-ordre et d'ajouter
   une couche de sécurité supplémentaire.

2. **Pas d'authentification des identités** : aucune signature numérique des clés
   publiques. Un attaquant actif (Man-in-the-Middle) pourrait substituer ses propres
   clés. Le vrai X3DH utilise des clés d'identité signées.

3. **Destruction logicielle uniquement** : `del priv_eph` supprime la référence
   Python mais ne garantit pas l'effacement en mémoire RAM (le GC peut différer).
   En production, on utiliserait `memset` via `ctypes`.

---

## Perspective M2 – Extension post-quantique

L'algorithme de Shor, exécutable sur un ordinateur quantique suffisamment puissant,
casse les systèmes basés sur les courbes elliptiques (dont X25519).

Alternatives standardisées par le NIST (FIPS 203/204) :

| Algorithme | Famille | Statut |
|------------|---------|--------|
| **CRYSTALS-Kyber** (ML-KEM) | Treillis (Module-LWE) | Standard NIST 2024 |
| **NTRU** | Treillis | Mature, éprouvé |
| **CRYSTALS-Dilithium** (ML-DSA) | Treillis | Signature post-quantique |

Approche hybride recommandée pour la transition :

```
S = ECDH(X25519) ‖ KEM(Kyber)
session_key = HKDF(S)
```

Cette approche garantit la sécurité même si l'un des deux algorithmes est cassé.
La librairie `liboqs` (Open Quantum Safe) propose des bindings Python pour Kyber.
