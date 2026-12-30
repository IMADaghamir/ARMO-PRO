from dataclasses import dataclass
import hashlib
import json
import time
from typing import Callable, Dict, List, Tuple

# Type de fonction de vérification : (clé_publique_hex, message_bytes, signature_hex) -> bool
VerifierFn = Callable[[str, bytes, str], bool]


def canonical_json(data: dict) -> bytes:
    """Sérialise un dictionnaire en JSON déterministe (clés triées, sans espaces)
    afin de garantir un hash SHA-256 identique sur toutes les machines."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Calcule l'empreinte SHA-256 des octets donnés et retourne une chaîne hexadécimale."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class Transaction:
    """Représente une transaction signée dans la blockchain."""
    sender: str          # Clé publique de l'expéditeur (en hexadécimal)
    recipient: str       # Clé publique ou adresse du destinataire
    amount: int          # Montant entier (évite les erreurs d'arrondi flottant)
    nonce: int           # Compteur séquentiel du compte (protection anti-rejeu)
    timestamp: int       # Horodatage Unix de création
    scheme_type: str     # Type de schéma de signature : "ECDSA" ou "EdDSA"
    signature: str = ""  # Signature numérique (en hex), vide avant signature

    def payload_dict(self) -> dict:
        """Retourne les champs signés (la signature est exclue du message à signer)."""
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "scheme_type": self.scheme_type,
        }

    def payload_bytes(self) -> bytes:
        """Convertit les données à signer en octets canoniques."""
        return canonical_json(self.payload_dict())

    def to_dict(self) -> dict:
        """Retourne la transaction complète incluant la signature."""
        data = self.payload_dict()
        data["signature"] = self.signature
        return data

    def tx_id(self) -> str:
        """Calcule l'identifiant unique (hash SHA-256) de la transaction."""
        return sha256_hex(canonical_json(self.to_dict()))


def compute_merkle_root(tx_ids: List[str]) -> str:
    """Calcule la racine de l'arbre de Merkle à partir d'une liste d'identifiants de transactions."""
    if not tx_ids:
        return sha256_hex(b"")

    level = list(tx_ids)
    # Remonte l'arbre niveau par niveau en combinant les hashes par paires
    while len(level) > 1:
        # Si le nombre de nœuds est impair, duplique le dernier hash
        if len(level) % 2 == 1:
            level.append(level[-1])

        next_level: List[str] = []
        for i in range(0, len(level), 2):
            combined = bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1])
            next_level.append(sha256_hex(combined))
        level = next_level

    return level[0]


@dataclass
class Block:
    """Représente un bloc de la blockchain chaîné au précédent par son hash."""
    index: int                       # Position du bloc dans la chaîne
    timestamp: int                   # Horodatage de création du bloc
    transactions: List[Transaction]  # Liste des transactions incluses
    previous_hash: str               # Hash du bloc précédent (assure le chaînage)
    merkle_root: str = ""            # Racine de Merkle des transactions
    nonce: int = 0                   # Nonce de preuve de travail (distinct du nonce de compte)
    hash: str = ""                   # Empreinte SHA-256 de l'en-tête du bloc

    def __post_init__(self) -> None:
        """Calcule automatiquement la racine de Merkle et le hash initial si absents."""
        if not self.merkle_root:
            self.merkle_root = compute_merkle_root(
                [tx.tx_id() for tx in self.transactions]
            )
        if not self.hash:
            self.hash = self.compute_hash()

    def compute_hash(self) -> str:
        """Calcule le hash SHA-256 de l'en-tête du bloc."""
        header = {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
        }
        return sha256_hex(canonical_json(header))

    def mine(self, difficulty: int) -> None:
        """Preuve de travail (PoW) : incrémente le nonce jusqu'à obtenir 'difficulty' zéros initiaux."""
        target = "0" * difficulty
        self.nonce = 0
        self.hash = self.compute_hash()
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.compute_hash()


class Blockchain:
    """Registre distribué minimal avec validation complète et protection anti-rejeu."""
    def __init__(self, difficulty: int, verifiers: Dict[str, VerifierFn]) -> None:
        self.difficulty = difficulty
        # Registre associant chaque schéma ("ECDSA", "EdDSA") à sa fonction de vérification
        self.verifiers = verifiers
        self.pending_transactions: List[Transaction] = []
        self.chain: List[Block] = [self._create_genesis_block()]

    def _create_genesis_block(self) -> Block:
        """Crée et mine le premier bloc (bloc genesis)."""
        genesis = Block(
            index=0,
            timestamp=int(time.time()),
            transactions=[],
            previous_hash="0" * 64,
        )
        genesis.mine(self.difficulty)
        return genesis

    def get_expected_nonce(self, sender: str) -> int:
        """Calcule le prochain nonce attendu pour un expéditeur donné."""
        count = 0
        for block in self.chain[1:]:
            for tx in block.transactions:
                if tx.sender == sender:
                    count += 1
        for tx in self.pending_transactions:
            if tx.sender == sender:
                count += 1
        return count

    def _validate_transaction(
        self, tx: Transaction, expected_nonce: int
    ) -> Tuple[bool, str]:
        """Vérifie le format, le nonce anti-rejeu et la signature cryptographique d'une transaction."""
        if isinstance(tx.amount, bool) or not isinstance(tx.amount, int) or tx.amount <= 0:
            return False, "Montant invalide"
        if tx.scheme_type not in self.verifiers:
            return False, f"Schéma inconnu : {tx.scheme_type}"
        if not tx.signature:
            return False, "Signature manquante"
        # Protection contre l'attaque par rejeu
        if tx.nonce != expected_nonce:
            return False, f"Nonce invalide (attendu {expected_nonce}, reçu {tx.nonce})"
        verify_fn = self.verifiers[tx.scheme_type]
        if not verify_fn(tx.sender, tx.payload_bytes(), tx.signature):
            return False, "Signature invalide"
        return True, "OK"

    def add_transaction(self, tx: Transaction) -> Tuple[bool, str]:
        """Valide une transaction puis l'ajoute au pool en attente (mempool)."""
        expected = self.get_expected_nonce(tx.sender)
        ok, reason = self._validate_transaction(tx, expected)
        if not ok:
            return False, reason
        self.pending_transactions.append(tx)
        return True, "Transaction acceptée"

    def mine_pending_transactions(self) -> Block:
        """Regroupe les transactions en attente dans un nouveau bloc et effectue le minage."""
        if not self.pending_transactions:
            raise ValueError("Aucune transaction en attente à miner")
        block = Block(
            index=len(self.chain),
            timestamp=int(time.time()),
            transactions=list(self.pending_transactions),
            previous_hash=self.chain[-1].hash,
        )
        block.mine(self.difficulty)
        self.chain.append(block)
        self.pending_transactions.clear()
        return block

    def validate_block(
        self, block: Block, prev_block: Block, seen_nonces: Dict[str, int]
    ) -> Tuple[bool, str]:
        """Valide l'intégrité d'un bloc : index, chaînage, Merkle, PoW et toutes les transactions."""
        if block.index != prev_block.index + 1:
            return False, f"Index invalide au bloc {block.index}"
        if block.previous_hash != prev_block.hash:
            return False, f"Chaînage rompu au bloc {block.index}"

        recomputed_merkle = compute_merkle_root([tx.tx_id() for tx in block.transactions])
        if block.merkle_root != recomputed_merkle:
            return False, f"Racine de Merkle invalide au bloc {block.index}"

        if block.hash != block.compute_hash():
            return False, f"Hash du bloc {block.index} falsifié"
        if not block.hash.startswith("0" * self.difficulty):
            return False, f"Preuve de travail insuffisante au bloc {block.index}"

        # Copie locale pour ne valider l'état des nonces que si tout le bloc est valide
        local_nonces = dict(seen_nonces)
        for tx in block.transactions:
            expected = local_nonces.get(tx.sender, 0)
            ok, reason = self._validate_transaction(tx, expected)
            if not ok:
                return False, f"Transaction invalide au bloc {block.index} : {reason}"
            local_nonces[tx.sender] = expected + 1

        seen_nonces.update(local_nonces)
        return True, "Bloc valide"

    def is_chain_valid(self) -> Tuple[bool, str]:
        """Effectue un audit complet de la chaîne depuis le bloc genesis."""
        if not self.chain:
            return False, "Chaîne vide"

        genesis = self.chain[0]
        if (
            genesis.index != 0
            or genesis.previous_hash != "0" * 64
            or genesis.transactions
            or genesis.merkle_root != compute_merkle_root([])
            or genesis.hash != genesis.compute_hash()
            or not genesis.hash.startswith("0" * self.difficulty)
        ):
            return False, "Bloc genesis invalide"

        seen_nonces: Dict[str, int] = {}
        for i in range(1, len(self.chain)):
            ok, reason = self.validate_block(
                self.chain[i], self.chain[i - 1], seen_nonces
            )
            if not ok:
                return False, reason
        return True, "Chaîne valide"