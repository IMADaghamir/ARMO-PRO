import copy
import time
from blockchain import Blockchain, Transaction
from ecdsa_secp256k1 import (
    G,
    N,
    decode_public_key,
    decode_signature,
    encode_public_key,
    encode_signature,
    from_der,
    generate_keypair,
    is_on_curve,
    public_key_from_private,
    recover_private_key_nonce_reuse,
    rfc6979_generate_k,
    scalar_mult,
    sign_ecdsa,
    sign_ecdsa_hex,
    to_der,
    verify_ecdsa,
    verify_ecdsa_scratch,
)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def test_curve_constants():
    """Vérifie que le point générateur G est sur la courbe et que N * G = O."""
    assert is_on_curve(G)
    assert scalar_mult(N, G) is None
    print("[OK] Constantes secp256k1 vérifiées (G sur la courbe, N*G = O)")


def test_rfc6979_determinism_and_cross_check():
    """Vérifie le déterminisme RFC 6979 et la compatibilité totale avec cryptography."""
    priv, pub = generate_keypair()
    pub_hex = encode_public_key(pub, compressed=True)
    assert decode_public_key(pub_hex) == pub

    msg = b"M1 SSI USTHB Blockchain ECDSA"
    k1 = rfc6979_generate_k(priv, msg)
    k2 = rfc6979_generate_k(priv, msg)
    assert k1 == k2

    sig1 = sign_ecdsa(priv, msg, low_s=True)
    sig2 = sign_ecdsa(priv, msg, low_s=True)
    assert sig1 == sig2
    assert verify_ecdsa(pub, msg, sig1, require_low_s=True)
    assert not verify_ecdsa(pub, msg + b"!", sig1, require_low_s=True)

    # Vérification croisée : signature scratch vérifiée par OpenSSL/cryptography
    ref_priv = ec.derive_private_key(priv, ec.SECP256K1())
    ref_pub = ref_priv.public_key()
    ref_pub.verify(to_der(sig1[0], sig1[1]), msg, ec.ECDSA(hashes.SHA256()))

    # Vérification croisée inverse : signature OpenSSL vérifiée par notre code scratch
    ref_der = ref_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    ref_r, ref_s = from_der(ref_der)
    assert verify_ecdsa(pub, msg, (ref_r, ref_s), require_low_s=False)

    print("[OK] RFC 6979 déterministe + interopérabilité cryptography (SECP256K1)")


def test_malleability_and_low_s():
    """Démontre la malléabilité de (r, s) / (r, n-s) et le blocage par low-s."""
    priv, pub = generate_keypair()
    msg = b"Transaction malleable"
    r, s_low = sign_ecdsa(priv, msg, low_s=True)
    s_high = N - s_low
    assert s_low <= N // 2 and s_high > N // 2
    assert verify_ecdsa(pub, msg, (r, s_high), require_low_s=False)
    assert not verify_ecdsa(pub, msg, (r, s_high), require_low_s=True)
    assert verify_ecdsa(pub, msg, (r, s_low), require_low_s=True)
    print("[OK] Malléabilité (r, s) / (r, n-s) démontrée et bloquée par low-s")


def test_nonce_reuse_attack():
    """Démontre la récupération complète de la clé privée si un nonce k est réutilisé."""
    victim_priv, victim_pub = generate_keypair()
    fixed_k = 123456789012345678901234567890
    m1 = b"Alice -> Bob : 10"
    m2 = b"Alice -> Charlie : 25"
    sig1 = sign_ecdsa(victim_priv, m1, nonce_k=fixed_k, low_s=True)
    sig2 = sign_ecdsa(victim_priv, m2, nonce_k=fixed_k, low_s=True)
    recovered_priv = recover_private_key_nonce_reuse(m1, sig1, m2, sig2)
    assert recovered_priv == victim_priv
    assert public_key_from_private(recovered_priv) == victim_pub
    print("[OK] Attaque par réutilisation de nonce : clé privée récupérée à 100%")


def test_blockchain_integration():
    """Teste l'intégration complète ECDSA + Blockchain (minage, anti-rejeu, falsification)."""
    bc = Blockchain(difficulty=3, verifiers={"ECDSA": verify_ecdsa_scratch})

    alice_priv, alice_pub = generate_keypair()
    bob_priv, bob_pub = generate_keypair()
    alice_hex = encode_public_key(alice_pub, compressed=True)
    bob_hex = encode_public_key(bob_pub, compressed=True)

    tx1 = Transaction(
        sender=alice_hex,
        recipient=bob_hex,
        amount=50,
        nonce=bc.get_expected_nonce(alice_hex),
        timestamp=int(time.time()),
        scheme_type="ECDSA",
    )
    tx1.signature = sign_ecdsa_hex(alice_priv, tx1.payload_bytes(), low_s=True)
    assert bc.add_transaction(tx1)[0]

    tx2 = Transaction(
        sender=bob_hex,
        recipient=alice_hex,
        amount=15,
        nonce=bc.get_expected_nonce(bob_hex),
        timestamp=int(time.time()),
        scheme_type="ECDSA",
    )
    tx2.signature = sign_ecdsa_hex(bob_priv, tx2.payload_bytes(), low_s=True)
    assert bc.add_transaction(tx2)[0]

    # Tentative d'injection d'une signature malléable (high-s)
    tx3 = Transaction(
        sender=alice_hex,
        recipient=bob_hex,
        amount=25,
        nonce=bc.get_expected_nonce(alice_hex),
        timestamp=int(time.time()),
        scheme_type="ECDSA",
    )
    r3, s3_low = sign_ecdsa(alice_priv, tx3.payload_bytes(), low_s=True)
    tx3.signature = encode_signature(r3, N - s3_low)
    ok3, msg3 = bc.add_transaction(tx3)
    assert not ok3
    print(f"[OK] Blockchain refuse signature malléable (high-s) : {msg3}")

    block1 = bc.mine_pending_transactions()
    valid, chain_msg = bc.is_chain_valid()
    assert valid, chain_msg
    print(f"[OK] Bloc 1 miné ({block1.hash[:16]}...), Merkle={block1.merkle_root[:16]}..., chaîne valide")

    # Test attaque par rejeu
    replay_ok, replay_msg = bc.add_transaction(copy.deepcopy(tx1))
    assert not replay_ok
    print(f"[OK] Attaque par rejeu bloquée : {replay_msg}")

    # Test falsification d'un montant après minage
    bc.chain[1].transactions[0].amount = 99999
    tamper_ok, tamper_msg = bc.is_chain_valid()
    assert not tamper_ok
    print(f"[OK] Falsification détectée : {tamper_msg}")


def run_benchmark(iterations: int = 50):
    """Compare les performances de notre implémentation scratch avec la bibliothèque cryptography."""
    msg = b"Benchmark message for ECDSA secp256k1 M1 SSI"

    t0 = time.perf_counter()
    for _ in range(iterations):
        priv, pub = generate_keypair()
    keygen_scratch_ms = (time.perf_counter() - t0) * 1000 / iterations

    priv, pub = generate_keypair()
    t0 = time.perf_counter()
    for _ in range(iterations):
        sig = sign_ecdsa(priv, msg, low_s=True)
    sign_scratch_ms = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        assert verify_ecdsa(pub, msg, sig, require_low_s=True)
    verify_scratch_ms = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        rpriv = ec.generate_private_key(ec.SECP256K1())
        rpub = rpriv.public_key()
    keygen_ref_ms = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        rsig = rpriv.sign(msg, ec.ECDSA(hashes.SHA256()))
    sign_ref_ms = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        rpub.verify(rsig, msg, ec.ECDSA(hashes.SHA256()))
    verify_ref_ms = (time.perf_counter() - t0) * 1000 / iterations

    pub_comp_bytes = len(bytes.fromhex(encode_public_key(pub, compressed=True)))
    pub_uncomp_bytes = len(bytes.fromhex(encode_public_key(pub, compressed=False)))
    sig_raw_bytes = len(bytes.fromhex(encode_signature(sig[0], sig[1])))
    sig_der_bytes = len(to_der(sig[0], sig[1]))

    block_tx_count = 30
    bc_scratch = Blockchain(difficulty=2, verifiers={"ECDSA": verify_ecdsa_scratch})
    sender_priv, sender_pub = generate_keypair()
    sender_hex = encode_public_key(sender_pub, compressed=True)
    _, rec_pub = generate_keypair()
    rec_hex = encode_public_key(rec_pub, compressed=True)
    for i in range(block_tx_count):
        tx = Transaction(
            sender=sender_hex,
            recipient=rec_hex,
            amount=i + 1,
            nonce=i,
            timestamp=int(time.time()),
            scheme_type="ECDSA",
        )
        tx.signature = sign_ecdsa_hex(sender_priv, tx.payload_bytes(), low_s=True)
        bc_scratch.pending_transactions.append(tx)
    blk_s = bc_scratch.mine_pending_transactions()
    t0 = time.perf_counter()
    ok_s, _ = bc_scratch.validate_block(blk_s, bc_scratch.chain[0], {})
    dt_s = time.perf_counter() - t0
    assert ok_s
    tps_scratch = block_tx_count / dt_s

    def verify_ref_adapter(p_hex: str, payload: bytes, s_hex: str) -> bool:
        try:
            r, s = decode_signature(s_hex)
            p_obj = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), bytes.fromhex(p_hex)
            )
            p_obj.verify(to_der(r, s), payload, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    bc_ref = Blockchain(difficulty=2, verifiers={"ECDSA": verify_ref_adapter})
    bc_ref.chain[0] = bc_scratch.chain[0]
    t0 = time.perf_counter()
    ok_r, _ = bc_ref.validate_block(blk_s, bc_ref.chain[0], {})
    dt_r = time.perf_counter() - t0
    assert ok_r
    tps_ref = block_tx_count / dt_r

    print(f"\n--- BENCHMARK ({iterations} itérations, bloc de {block_tx_count} tx) ---")
    print(f"Keygen   : scratch={keygen_scratch_ms:.3f} ms | cryptography={keygen_ref_ms:.3f} ms | ratio={keygen_scratch_ms/keygen_ref_ms:.1f}x")
    print(f"Sign     : scratch={sign_scratch_ms:.3f} ms | cryptography={sign_ref_ms:.3f} ms | ratio={sign_scratch_ms/sign_ref_ms:.1f}x")
    print(f"Verify   : scratch={verify_scratch_ms:.3f} ms | cryptography={verify_ref_ms:.3f} ms | ratio={verify_scratch_ms/verify_ref_ms:.1f}x")
    print(f"Tailles  : priv=32 o | pub_comp={pub_comp_bytes} o | pub_uncomp={pub_uncomp_bytes} o | sig_raw={sig_raw_bytes} o | sig_der={sig_der_bytes} o")
    print(f"Bloc val : scratch={dt_s*1000:.2f} ms ({tps_scratch:.2f} tx/s) | cryptography={dt_r*1000:.2f} ms ({tps_ref:.2f} tx/s)")


if __name__ == "__main__":
    test_curve_constants()
    test_rfc6979_determinism_and_cross_check()
    test_malleability_and_low_s()
    test_nonce_reuse_attack()
    test_blockchain_integration()
    run_benchmark(50)