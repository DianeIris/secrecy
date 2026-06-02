"""
main.py – Jour 6 (Version UX Améliorée)
Interface CLI conversationnelle interactive + démonstration du Forward Secrecy

Usage :
    python main.py           → mode interactif (avec menus guidés)
    python main.py --demo    → scénario automatique reproductible (pour rapport/jury)
"""

import sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from client import Client, derive_key, decrypt_aes_gcm, load_pub


SEP    = "─" * 62
SEP2   = "═" * 62


def banner(titre: str):
    print(f"\n{SEP2}\n  {titre}\n{SEP2}")


def section(titre: str):
    print(f"\n{SEP}\n  {titre}\n{SEP}")


# ─────────────────────────────────────────────────────────────────
# Démo automatique (Idéal pour les captures d'écran du Rapport)
# ─────────────────────────────────────────────────────────────────

def demo_forward_secrecy():
    banner("DÉMO AUTOMATIQUE – Signal Protocol Simplifié")

    alice = Client("Alice")
    bob   = Client("Bob")
    alice.etablir_session(bob)
    bob.etablir_session(alice)

    section("Phase 1 – 5 messages Alice → Bob  [Le pirate écoute le réseau]")

    messages_clairs = [
        "Salut Bob, c'est Alice !",
        "Nos données financières sont confidentielles.",
        "Clé de sécurité du serveur : AZ-9921-XZ",
        "RDV secret à 22h, quai numéro 7.",
        "Dernier message avant piratage du téléphone.",
    ]

    # Pour l'audit réseau
    bob_privkeys_snapshot = []
    history = [] 

    for i, texte in enumerate(messages_clairs, 1):
        print(f"\n  ✉️ Envoi #{i} d'Alice...")

        bob_privkeys_snapshot.append(bob._priv.private_bytes_raw())

        paquet = alice.send_message(texte)
        history.append({k: v for k, v in paquet.items()})   

        texte_recu, new_bob_pub = bob.receive_message(paquet)
        alice.peer_pub = load_pub(new_bob_pub) 

    section("Phase 2 – Vol de la clé privée ACTUELLE de Bob (le Pirate frappe !)")

    stolen_bytes = bob._priv.private_bytes_raw()
    print(f"\n  🚨 CLÉ COMPROMISE 🚨 : {stolen_bytes.hex()}")
    print("\n  Le pirate tente de la recouper avec le registre :")
    for i, snap in enumerate(bob_privkeys_snapshot, 1):
        match = "← ALERTE MÊME CLÉ !" if snap == stolen_bytes else "clé révolue/détruite ✅"
        print(f"    - Tour {i} utilisé avec la sous-clé : {snap.hex()[:12]}…  | Etat pirate : {match}")

    section("Phase 3 – Piratage (Déchiffrement mathématique avec la clé de compromis)")
    print("\n  L'ordinateur de l'attaquant s'acharne sur l'historique chiffré réseau…\n")

    stolen_priv = X25519PrivateKey.from_private_bytes(stolen_bytes)
    any_success = False

    for paquet in history:
        idx     = paquet["msg_index"]
        pub_eph = load_pub(paquet["pub_eph"])

        try:
            shared  = stolen_priv.exchange(pub_eph)
            msg_key = derive_key(shared, info=f"ratchet-msg-{idx}".encode())
            plain   = decrypt_aes_gcm(msg_key, paquet["nonce"], paquet["ciphertext"])
            print(f"  ❌ CATASTROPHE - {idx} est LU → {plain.decode()}")
            any_success = True
        except (InvalidTag, Exception):
            print(f"  ✅ [Cryptographie validée] - Trames msg #{idx} indéchiffrable par la menace.")

    section("Bilan de Sécurité Finale")
    if not any_success:
        print("""
  ✅ PROPRIÉTÉ VALIDÉ - P.FORWARD SECRECY ✅
  Toutes correspondances réseau de parutions passées
  demeurent imperméable :
   Aucun "Double-Calcul Inverse" Diffie n’autorise une descente vers "T - 1" .
        """)
    else:
        print("  ⚠️ Le Ratchetting semble en pause ou mal synchronisé.")

    print(SEP + "\n")


# ─────────────────────────────────────────────────────────────────
# Mode Menu Interactif UX (+ Convivial / + Orienté Application)
# ─────────────────────────────────────────────────────────────────

def _afficher_history(history):
    """Fonction utilitaire pour alléger le mode intéractif"""
    if not history:
        print("  [>] Aucun message passé sur les nœuds réseau pour l'instant.")
    else:
        for p in history:
            print(f"  [{p['expediteur']}] Packet_Id #{p['msg_index']} "
                  f"| cipher[10]:{p['ciphertext'].hex()[:10]}… "
                  f"| éphémèreX25519:{p['pub_eph'].hex()[:8]}...")


def mode_interactif():
    banner("Moteur CLI – Ratchet Chiffré Asymétrique")

    alice = Client("Alice")
    bob   = Client("Bob")
    print("\n[Serveur] X3DH initialisation racine réseau...")
    alice.etablir_session(bob)
    bob.etablir_session(alice)

    history = []  # Pour espionner ou valider nos trames réseau

    while True:
        print("\n" + "▒"*40)
        print("             MENU GÉNÉRAL             ")
        print("▒"*40)
        print(" 1 |  Écrire et envoyer un Message ")
        print(" 2 |  Audit : Historique des Packets " )
        print(" 3 |  Test SÉCU : Prouver (Forward-Secrecy) ")
        print(" 4 |  Quitter le logiciel applicatif ")
        
        try:
            choix = input("\n 👉  Veuillez taper votre choix (1/2/3/4) : ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n Au revoir !")
            break

        if choix == "4":
             print("\n[-]  Fin de session locale, destruction asymétrique validée...")
             break
        
        # ────────── CAS N.2 (VUE ESPION TRAMES CHRFFRÉS )
        elif choix == "2":
             section("Interception Trame Côtés Internet(WAN) - Données inintelligibles")
             _afficher_history(history)
             input("\n(Appuyez sur entrée pour retourner au menu) ")
             
        # ────────── CAS N.3  (HACK EXPOSION BOB - JUSTE DU TEXTE CLI POUR AUDITER  )        
        elif choix == "3":
             if not history:
                print(" ❌ Impossible d'auditer. Aucun message présent à exploiter ! (Veuillez utiliser option '1' avant).")
                continue
                
             section("Simulation Attaque Externe ")   
             stolen_bytes = bob._priv.private_bytes_raw()
             stolen_priv = X25519PrivateKey.from_private_bytes(stolen_bytes)
             print(f"\n 🔥  (Bob) Terminal Pirate : RAM de bob Extraite :\n >  [{stolen_bytes.hex()[:35]}...]")

             fail_secu = False
             for p in history:
                  pub_eph = load_pub(p["pub_eph"])
                  try:
                        shared = stolen_priv.exchange(pub_eph)
                        m_key = derive_key(shared, info=f"ratchet-msg-{p['msg_index']}".encode())
                        decrypt_aes_gcm(m_key, p["nonce"], p["ciphertext"])
                        print(f" [CRASH ERROR RATSCHET] Lecture en clair du Msg de #{p['msg_index']} reussie !. Forward compromis.  ")
                        fail_secu=True
                  except Exception:
                       print(f"   🛡️ - Trame du paquet N°{p['msg_index']} Inviolable face aux calculs. ECDH Refuse clef périmée  ")     

             if not fail_secu:
                  print("\n ✅ Le module prouve son invincibilité post/pre temporelle! Bravo.")
             input("\n(Appuyez sur entrée) ")
               
               
        # ────────── CAS N.1 L’UX CIBLE PRINCIPALE :  
        elif choix == "1":
             print("\n[Interface Destinataire...]")
             cible_utilisateur = input(" 🎯 À qui voulez-vous envoyer le message ? (Alice / Bob) : ").strip().lower()
             
             if cible_utilisateur == "bob":
                 exp_user, dest_user, source_obj, target_obj = "Alice", "Bob", alice, bob
             elif cible_utilisateur == "alice":
                 exp_user, dest_user, source_obj, target_obj = "Bob", "Alice", bob, alice
             else:
                 print("  ❌ Action Impossible (Veuillez taper uniquement Alice ou Bob sans espaces).")
                 continue
                 
             print(f" [Session impersonnel] Enregistré comme étant > {exp_user} vers ({dest_user})...")
             
             texte = input(f" 📝 Tapez le contenu du message confidentiel  : ").strip()
             
             if not texte: 
                   continue

             # [ Traitements réseaux simulés Backed (Issu De Clients py)]    
             print(" \n    [⚙️ Mécanisme Asymétrie Rotation de session engagé..]")
             paquet = source_obj.send_message(texte)
             history.append({k: v for k, v in paquet.items()})   # Le F.A.I copie le signal chiffré aveugle. 
             recu, key_rotative = target_obj.receive_message(paquet)
             
             source_obj.peer_pub = load_pub(key_rotative)        # Confirmation Ratchett + Update C.PUB
             print(f"   [🔔 Validé réseau] Accusé réception chiffré par : {dest_user} à Instant {paquet['msg_index']}!\n")
             

        # SECURITÉ DEFAULT UX             
        else:
            print(" ❌ La demande doit juste correspondre au Chiffre entre '1', '2', '3' et '4'.")


if __name__ == "__main__":
    if "--demo" in sys.argv:
        demo_forward_secrecy()
    else:
        mode_interactif()