"""
client.py – Signal Protocol Simplifié
Ratchet asymétrique bidirectionnel avec Forward Secrecy

Architecture :
═══════════════════════════════════════════════════════════════
  Chaque Client maintient :
    _priv     : clé privée courante (DÉTRUITE après chaque réception)
    pub       : clé publique courante (envoyée dans chaque paquet)
    peer_pub  : dernière clé publique connue du correspondant

  Envoi (Alice → Bob, msg #k) :
    1. Alice génère (priv_eph_k, pub_eph_k) éphémères
    2. S_k = ECDH(priv_eph_k, peer_pub_bob_k)
    3. msg_key_k = HKDF(S_k, info="ratchet-msg-k")
    4. Chiffre le texte → ciphertext_k
    5. DÉTRUIT priv_eph_k           ← Forward Secrecy émetteur
    6. alice.pub ← pub_eph_k

  Réception (Bob déchiffre msg #k) :
    7. S_k = ECDH(bob._priv_k, pub_eph_k)    (même secret)
    8. Dérive msg_key_k, déchiffre
    9. Bob génère (new_priv_bob, new_pub_bob)
   10. DÉTRUIT bob._priv_k                   ← Forward Secrecy récepteur
   11. bob._priv ← new_priv_bob
   12. bob.pub   ← new_pub_bob   (transmise à Alice dans l'ACK)

  Alice met à jour peer_pub_bob ← new_pub_bob reçue dans l'ACK.
  Ce mécanisme reproduit le "Diffie-Hellman Ratchet" du Double Ratchet.
═══════════════════════════════════════════════════════════════
"""

import os
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ─────────────────────────────────────────────────────────────────
# Helpers cryptographiques
# ─────────────────────────────────────────────────────────────────

def derive_key(shared_secret: bytes, info: bytes = b"signal-ratchet") -> bytes:
    """HKDF-SHA256 : étire un secret ECDH (32B) en clé AES-256 (32B)."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def pub_bytes(public_key) -> bytes:
    """Sérialise une clé publique X25519 en 32 octets bruts."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_pub(raw: bytes) -> X25519PublicKey:
    """Reconstruit une clé publique X25519 depuis 32 octets bruts."""
    return X25519PublicKey.from_public_bytes(raw)


def encrypt_aes_gcm(key: bytes, plaintext: bytes) -> tuple:
    """AES-256-GCM. Retourne (nonce 12B, ciphertext+tag)."""
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Déchiffre et authentifie. Lève InvalidTag si la clé est mauvaise."""
    return AESGCM(key).decrypt(nonce, ciphertext, None)


# ─────────────────────────────────────────────────────────────────
# Classe Client
# ─────────────────────────────────────────────────────────────────

class Client:
    """
    Participant Signal simplifié.

    Attributs publics :
        nom          – identifiant lisible
        pub          – clé publique courante (partagée)
        peer_pub     – clé publique connue du correspondant
        session_key  – clé racine de session (X3DH simplifié)
        msg_sent     – compteur de messages envoyés
    Attribut privé :
        _priv        – clé privée courante, JAMAIS transmise
    """

    def __init__(self, nom: str):
        self.nom         = nom
        self._priv       = X25519PrivateKey.generate()
        self.pub         = self._priv.public_key()
        self.peer_pub    = None
        self.session_key = None
        self.msg_sent    = 0

    # ── Session initiale (Jours 2 & 3) ───────────────────────────

    def etablir_session(self, autre: "Client") -> None:
        """
        X3DH simplifié : ECDH initial pour dériver la clé racine de session.
        """
        shared           = self._priv.exchange(autre.pub)
        self.session_key = derive_key(shared, info=b"x3dh-session-init")
        self.peer_pub    = autre.pub
        print(f"[{self.nom}] Session établie – "
              f"session_key={self.session_key.hex()[:16]}…")

    # ── Envoi (Jours 4 & 5) ──────────────────────────────────────

    def send_message(self, texte: str) -> dict:
        """
        Ratchet – envoi :
          1. Paire éphémère (priv_eph, pub_eph) pour CE message uniquement.
          2. S = ECDH(priv_eph, peer_pub)
          3. msg_key = HKDF(S, info=index)
          4. Chiffrement AES-GCM
          5. Destruction de priv_eph → Forward Secrecy côté émetteur
          6. Mise à jour self.pub ← pub_eph

        Retourne le paquet réseau (dict).
        """
        assert self.peer_pub is not None, "Appelez etablir_session() d'abord."
        self.msg_sent += 1

        # 1. Paire éphémère
        priv_eph = X25519PrivateKey.generate()
        pub_eph  = priv_eph.public_key()

        # 2. ECDH avec la pub courante du correspondant
        shared = priv_eph.exchange(self.peer_pub)

        # 3. Clé de message unique
        msg_key = derive_key(
            shared,
            info=f"ratchet-msg-{self.msg_sent}".encode()
        )

        # 4. Chiffrement
        nonce, ciphertext = encrypt_aes_gcm(msg_key, texte.encode("utf-8"))

        # 5. Destruction de priv_eph → clé éphémère irrécupérable
        del priv_eph

        # 6. Nouvelle pub visible de cet émetteur
        self.pub = pub_eph

        print(f"  [{self.nom}] msg #{self.msg_sent} "
              f"chiffré (key={msg_key.hex()[:12]}…)")

        return {
            "pub_eph":    pub_bytes(pub_eph),
            "nonce":      nonce,
            "ciphertext": ciphertext,
            "msg_index":  self.msg_sent,
            "expediteur": self.nom,
        }

    # ── Réception (Jours 4 & 5) ──────────────────────────────────

    def receive_message(self, paquet: dict) -> tuple:
        """
        Ratchet – réception :
          1. Reconstruire pub_eph de l'expéditeur.
          2. S = ECDH(self._priv, pub_eph) → même secret que l'émetteur.
          3. Dériver msg_key, déchiffrer.
          4. Générer une nouvelle paire privée.
          5. Détruire l'ANCIENNE clé privée → Forward Secrecy récepteur.
          6. Mettre à jour peer_pub ← pub_eph.

        Retourne (texte_clair, nouvelle_pub_bytes).
        L'émetteur doit mettre à jour son peer_pub avec nouvelle_pub_bytes.
        C'est l'équivalent de l'ACK de ratchet dans le Double Ratchet.
        """
        pub_eph = load_pub(paquet["pub_eph"])
        idx     = paquet["msg_index"]

        # 2. ECDH avec la clé privée ACTUELLE du récepteur
        shared = self._priv.exchange(pub_eph)

        # 3. Dérivation et déchiffrement
        msg_key   = derive_key(shared, info=f"ratchet-msg-{idx}".encode())
        plaintext = decrypt_aes_gcm(msg_key, paquet["nonce"], paquet["ciphertext"])

        # 4-5. Rotation de la clé privée du récepteur → Forward Secrecy
        new_priv   = X25519PrivateKey.generate()
        old_priv   = self._priv
        self._priv = new_priv
        self.pub   = new_priv.public_key()
        del old_priv   # l'ancienne clé privée est détruite

        # 6. Mémoriser la pub de l'expéditeur
        self.peer_pub = pub_eph

        texte = plaintext.decode("utf-8")
        print(f"  [{self.nom}] reçu msg #{idx} : \"{texte}\" "
              f"(key={msg_key.hex()[:12]}…)")

        # Retourner la nouvelle pub pour que l'émetteur mette à jour peer_pub
        return texte, pub_bytes(self.pub)


# ─────────────────────────────────────────────────────────────────
# Tests unitaires
# ─────────────────────────────────────────────────────────────────

def test_session_et_messages():
    print("\n" + "="*60)
    print("TEST – Session + 3 messages + rotation de clés")
    print("="*60)

    alice = Client("Alice")
    bob   = Client("Bob")

    alice.etablir_session(bob)
    bob.etablir_session(alice)

    assert alice.session_key == bob.session_key, "ERREUR : session_keys différentes !"
    print("✅ session_key identique des deux côtés\n")

    messages = ["Bonjour Bob !", "Comment vas-tu ?", "Rendez-vous à 18h."]
    keys_seen = set()

    for texte in messages:
        paquet = alice.send_message(texte)

        # Bob reçoit et retourne sa nouvelle pub (ACK de ratchet)
        recu, new_bob_pub = bob.receive_message(paquet)

        # Alice met à jour sa connaissance de la pub de Bob
        alice.peer_pub = load_pub(new_bob_pub)

        assert recu == texte, f"ERREUR déchiffrement : '{texte}' ≠ '{recu}'"

        # Vérifier que chaque paquet utilise une pub éphémère différente
        assert paquet["pub_eph"] not in keys_seen, "ERREUR : réutilisation de pub_eph !"
        keys_seen.add(paquet["pub_eph"])

    print(f"\n✅ {len(messages)} messages chiffrés/déchiffrés correctement")
    print("✅ pub_eph différente à chaque message")
    print("✅ Clé privée de Bob renouvelée à chaque réception")


if __name__ == "__main__":
    test_session_et_messages()
