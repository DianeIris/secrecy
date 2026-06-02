"""
Jour 1 – Test ECDH (X25519)
Objectif : vérifier qu'Alice et Bob calculent le même secret partagé
sans jamais se l'envoyer sur le réseau.
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def test_ecdh():
    # --- Génération des paires de clés ---
    alice_priv = X25519PrivateKey.generate()
    alice_pub  = alice_priv.public_key()

    bob_priv = X25519PrivateKey.generate()
    bob_pub  = bob_priv.public_key()

    # --- Calcul du secret partagé (chaque côté) ---
    secret_alice = alice_priv.exchange(bob_pub)   # Alice utilise sa privée + pub de Bob
    secret_bob   = bob_priv.exchange(alice_pub)   # Bob  utilise sa privée + pub d'Alice

    # --- Vérification ---
    print("=== Test ECDH X25519 ===")
    print(f"Secret Alice : {secret_alice.hex()}")
    print(f"Secret Bob   : {secret_bob.hex()}")

    assert secret_alice == secret_bob, "ERREUR : les secrets diffèrent !"
    print("\n✅ secret_alice == secret_bob  →  ECDH fonctionne correctement !")


if __name__ == "__main__":
    test_ecdh()
