# Blockchain Minimale avec Transactions Signées par ECDSA (secp256k1)

**Module :** ARMO M1 SSI (2026-2027)  
**Encadrante :** Dr. Djamila Dahmani  
**Périmètre :** Travail individuel — Blockchain complète + cryptosystème **ECDSA** sur **secp256k1** implémenté *from scratch* en Python.

## Structure du dépôt

- `blockchain.py` : implémentation complète de la blockchain (`Transaction`, arbre de Merkle, `Block`, preuve de travail `PoW`, validation intégrale et protection anti-rejeu par `nonce` de compte).
- `ecdsa_secp256k1.py` : implémentation *from scratch* de la courbe elliptique `secp256k1`, multiplication scalaire (`double-and-add`), génération de clés, signature déterministe **RFC 6979**, normalisation **low-s**, encodage/décodage **SEC1** et **DER**, et attaque par réutilisation de nonce.
- `test_ecdsa_blockchain.py` : suite de tests unitaires (constantes de la courbe, RFC 6979, interopérabilité avec `cryptography`, malléabilité `low-s`, attaque par réutilisation de nonce, intégration blockchain et benchmark).
- `requirements.txt` : dépendance externe (`cryptography`) utilisée uniquement pour les tests croisés et le benchmark de référence.

## Installation et exécution

```bash
pip install -r requirements.txt
python test_ecdsa_blockchain.py
```

## Résultats observés (machine locale)

Sur le banc de test local (`full_blockchain_and_ecdsa_test_suite.py`, bloc de 2 transactions, difficulté `PoW = 3`) :
- Acceptation de `tx1` et `tx2` signées en ECDSA réel : **OK**
- Minage du bloc 1 (`000ac30417eba0e2...`, Merkle `07b4d377b665747a...`) : **OK**
- Détection et blocage d'une attaque par rejeu (`Nonce invalide (attendu 1, reçu 0)`) : **OK**
- Temps de validation du bloc 1 : **28.965 ms** (**69.05 tx/s**)
- Récupération de la clé privée après réutilisation du nonce `k` : **True**