import hashlib
import hmac
import secrets
from typing import Optional, Tuple

# Paramètres standards de la courbe secp256k1 : y^2 = x^3 + 7 (mod P)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # Ordre du point de base G
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
Point = Optional[Tuple[int, int]]  # None représente le point à l'infini O


def mod_inv(a: int, m: int) -> int:
    """Calcule l'inverse modulaire de a modulo m via l'algorithme natif de Python."""
    if a % m == 0:
        raise ZeroDivisionError("L'inverse modulaire de 0 n'existe pas")
    return pow(a, -1, m)


def is_on_curve(point: Point) -> bool:
    """Vérifie qu'un point appartient bien à la courbe elliptique secp256k1."""
    if point is None:
        return True
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    """Additionne deux points (ou double un point si p1 == p2) sur secp256k1."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    # Cas de deux points opposés : P + (-P) = O
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if x1 == x2 and y1 == y2:
        if y1 == 0:
            return None
        # Pente pour le doublement de point
        lam = (3 * x1 * x1 + A) * mod_inv(2 * y1, P) % P
    else:
        # Pente pour l'addition de deux points distincts
        lam = (y2 - y1) * mod_inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, point: Point) -> Point:
    """Multiplication scalaire k * P par l'algorithme binaire double-and-add."""
    k = k % N
    if k == 0 or point is None:
        return None
    result: Point = None
    addend: Point = point
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def hash_message(message: bytes) -> int:
    """Hache le message avec SHA-256 et réduit le résultat modulo l'ordre N."""
    digest = hashlib.sha256(message).digest()
    return int.from_bytes(digest, "big") % N


def public_key_from_private(private_key: int) -> Tuple[int, int]:
    """Dérive la clé publique Q = d * G à partir de la clé privée d."""
    if not (1 <= private_key < N):
        raise ValueError("Clé privée invalide")
    point = scalar_mult(private_key, G)
    if point is None:
        raise ValueError("Clé publique invalide")
    return point


def generate_keypair() -> Tuple[int, Tuple[int, int]]:
    """Génère une paire de clés ECDSA (privée aléatoire cryptographique, publique)."""
    private_key = secrets.randbelow(N - 1) + 1
    public_key = public_key_from_private(private_key)
    return private_key, public_key


def encode_public_key(public_key: Tuple[int, int], compressed: bool = True) -> str:
    """Encode une clé publique au format SEC1 hexadécimal (compressé 33 o ou non 65 o)."""
    x, y = public_key
    if compressed:
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return (prefix + x.to_bytes(32, "big")).hex()
    return (b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).hex()


def decode_public_key(pub_hex: str) -> Tuple[int, int]:
    """Décode et valide une clé publique SEC1 (compressée ou non compressée)."""
    raw = bytes.fromhex(pub_hex)
    if len(raw) == 65 and raw[0] == 0x04:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
        point = (x, y)
        if not is_on_curve(point):
            raise ValueError("Point hors de la courbe secp256k1")
        return point
    if len(raw) == 33 and raw[0] in (0x02, 0x03):
        x = int.from_bytes(raw[1:33], "big")
        if x >= P:
            raise ValueError("Coordonnée x invalide")
        alpha = (x * x * x + B) % P
        # Racine carrée modulo P car P ≡ 3 (mod 4)
        beta = pow(alpha, (P + 1) // 4, P)
        if (beta * beta) % P != alpha:
            raise ValueError("Pas de racine carrée sur la courbe")
        if (beta % 2) != (raw[0] & 1):
            beta = P - beta
        return (x, beta)
    raise ValueError("Format de clé publique non supporté")


def rfc6979_generate_k(private_key: int, message: bytes) -> int:
    """Génère un nonce déterministe k conforme à la RFC 6979 (HMAC-SHA256)."""
    qlen = N.bit_length()
    hlen = 256
    h1 = hashlib.sha256(message).digest()
    x_octets = private_key.to_bytes(32, "big")
    z = int.from_bytes(h1, "big")
    if z >= N:
        z -= N
    h1_octets = z.to_bytes(32, "big")
    v = b"\x01" * (hlen // 8)
    k = b"\x00" * (hlen // 8)
    k = hmac.new(k, v + b"\x00" + x_octets + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_octets + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) * 8 < qlen:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        candidate = int.from_bytes(t[:32], "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def normalize_low_s(s: int) -> int:
    """Contre-mesure low-s contre la malléabilité : impose s <= N // 2."""
    return N - s if s > N // 2 else s


def encode_signature(r: int, s: int) -> str:
    """Encode la paire (r, s) en hexadécimal brut (64 octets)."""
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def decode_signature(sig_hex: str) -> Tuple[int, int]:
    """Décode une signature brute (64 octets hex) en couple d'entiers (r, s)."""
    raw = bytes.fromhex(sig_hex)
    if len(raw) != 64:
        raise ValueError("Longueur de signature invalide")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    return r, s


def sign_ecdsa(
    private_key: int,
    message: bytes,
    nonce_k: Optional[int] = None,
    low_s: bool = True,
) -> Tuple[int, int]:
    """Signe un message avec ECDSA sur secp256k1 (nonce déterministe RFC 6979 par défaut)."""
    if not (1 <= private_key < N):
        raise ValueError("Clé privée invalide")
    z = hash_message(message)
    k = nonce_k if nonce_k is not None else rfc6979_generate_k(private_key, message)
    if not (1 <= k < N):
        raise ValueError("Nonce invalide")
    r_point = scalar_mult(k, G)
    if r_point is None:
        raise ValueError("Point R invalide")
    r = r_point[0] % N
    if r == 0:
        raise ValueError("Valeur r nulle")
    s = (mod_inv(k, N) * (z + r * private_key)) % N
    if s == 0:
        raise ValueError("Valeur s nulle")
    if low_s:
        s = normalize_low_s(s)
    return r, s


def verify_ecdsa(
    public_key: Tuple[int, int],
    message: bytes,
    signature: Tuple[int, int],
    require_low_s: bool = False,
) -> bool:
    """Vérifie une signature ECDSA (r, s) pour un message et une clé publique donnés."""
    if not is_on_curve(public_key) or public_key is None:
        return False
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False
    if require_low_s and s > N // 2:
        return False
    z = hash_message(message)
    w = mod_inv(s, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    point = point_add(scalar_mult(u1, G), scalar_mult(u2, public_key))
    if point is None:
        return False
    return point[0] % N == r


def sign_ecdsa_hex(private_key: int, message: bytes, low_s: bool = True) -> str:
    """Signe un message et retourne directement la signature encodée en hexadécimal."""
    r, s = sign_ecdsa(private_key, message, low_s=low_s)
    return encode_signature(r, s)


def verify_ecdsa_scratch(
    pub_hex: str, message: bytes, sig_hex: str, require_low_s: bool = True
) -> bool:
    """Adaptateur de vérification ECDSA compatible avec le registre de la Blockchain."""
    try:
        pub = decode_public_key(pub_hex)
        sig = decode_signature(sig_hex)
        return verify_ecdsa(pub, message, sig, require_low_s=require_low_s)
    except ValueError:
        return False


def recover_private_key_nonce_reuse(
    message1: bytes,
    sig1: Tuple[int, int],
    message2: bytes,
    sig2: Tuple[int, int],
) -> int:
    """Démontre l'attaque par réutilisation de nonce : récupère la clé privée d."""
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("Les deux signatures n'utilisent pas le même nonce (r1 != r2)")
    z1 = hash_message(message1)
    z2 = hash_message(message2)
    # Teste s2 et -s2 mod N pour fonctionner même avec la normalisation low-s
    for cand_s2 in (s2, -s2 % N):
        diff_s = (s1 - cand_s2) % N
        if diff_s == 0:
            continue
        k = ((z1 - z2) * mod_inv(diff_s, N)) % N
        d = ((s1 * k - z1) * mod_inv(r1, N)) % N
        if 1 <= d < N:
            r_check = scalar_mult(k, G)
            if r_check is not None and r_check[0] % N == r1:
                return d
    raise ValueError("Impossible de récupérer la clé privée")


def to_der(r: int, s: int) -> bytes:
    """Encode une signature (r, s) au format ASN.1 DER (requis par OpenSSL / cryptography)."""
    def encode_int(val: int) -> bytes:
        b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = encode_int(r) + encode_int(s)
    return b"\x30" + bytes([len(body)]) + body


def from_der(der_bytes: bytes) -> Tuple[int, int]:
    """Décode une signature ASN.1 DER en couple (r, s)."""
    if len(der_bytes) < 8 or der_bytes[0] != 0x30:
        raise ValueError("En-tête DER invalide")
    if der_bytes[1] + 2 != len(der_bytes):
        raise ValueError("Longueur DER invalide")
    idx = 2
    if der_bytes[idx] != 0x02:
        raise ValueError("Tag r invalide")
    r_len = der_bytes[idx + 1]
    idx += 2
    r = int.from_bytes(der_bytes[idx : idx + r_len], "big")
    idx += r_len
    if der_bytes[idx] != 0x02:
        raise ValueError("Tag s invalide")
    s_len = der_bytes[idx + 1]
    idx += 2
    s = int.from_bytes(der_bytes[idx : idx + s_len], "big")
    if idx + s_len != len(der_bytes):
        raise ValueError("Octets excédentaires en DER")
    return r, s