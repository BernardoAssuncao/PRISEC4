# ============================================================================

# PRISEC 4 - DYNAMIC 

# ============================================================================

# ============================================================================

# Biblioteca 

# ============================================================================

from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305, Blowfish
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA512, HMAC, SHA256
from Crypto.Protocol.KDF import HKDF as PyCryptoHKDF
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import time
import struct
import sys
import random
import json
from datetime import datetime
import base64
import os

# ============================================================================

# 1. SEED GERADOR CRIPTOGRÁFICO

# ============================================================================

class DynamicSeedGenerator:
    """Gera seed criptográfico dinâmico baseado em SHA512"""

    @staticmethod
    def generate_seed():
        """
        Gera seed determinístico a partir de:
        - Master key (32 bytes aleatórios)
        - Timestamp (microsegundos)
        - Nonce (16 bytes aleatórios)
        """
        master_key = get_random_bytes(32)
        timestamp = int(time.time() * 1000000)
        nonce = get_random_bytes(16)

        h = SHA512.new()
        h.update(master_key)
        h.update(struct.pack('>Q', timestamp))
        h.update(nonce)

        seed = h.digest()  # 64 bytes
        return seed, timestamp, nonce, master_key


# ============================================================================

# RSA CONFIGURATION - GLOBAL 

# ============================================================================

# Geração global de chaves RSA
rsa_key = RSA.generate(2048)
public_key = rsa_key.publickey()
rsa_cipher = PKCS1_OAEP.new(public_key)


def rsa_encrypt(data):
    """RSA Encryption - compatível com PRISEC_CLI"""
    start = time.time()
    ciphertext = rsa_cipher.encrypt(data)
    end = time.time()
    return ciphertext, end - start


def rsa_decrypt(ciphertext):
    """RSA Decryption - compatível com PRISEC_CLI"""
    rsa_decipher = PKCS1_OAEP.new(rsa_key)
    start = time.time()
    plaintext = rsa_decipher.decrypt(ciphertext)
    end = time.time()
    return plaintext, end - start


# ============================================================================

# 2. COMBINATION HISTORY TRACKER

# ============================================================================

class CombinationHistory:
    """
    Tracks the last 3 combinations per (level, method) to prevent repetition
    of the same algorithm list within consecutive runs.
    """
    
    def __init__(self, max_history=3):
        """
        Initialize the combination history tracker.
        
        Args:
            max_history: Maximum number of previous combinations to track per (level, method)
        """
        self.max_history = max_history
        # Structure: {(level, method): [{'algorithms': [...], 'timestamp': ...}, ...]}
        self.history = {}
    
    def add_combination(self, level, method, algorithms):
        """
        Add a new combination to the history for the given (level, method).
        
        Args:
            level: Security level (1-4)
            method: Access method (Guest/Basic/Advanced/Admin)
            algorithms: List of algorithms used in this combination
        """
        key = (level, method)
        
        if key not in self.history:
            self.history[key] = []
        
        # Add new combination at the beginning as ORDERED TUPLE (preserve order)
        self.history[key].insert(0, {
            'algorithms': tuple(algorithms),
            'timestamp': datetime.now()
        })
        
        # Keep only the last max_history entries
        self.history[key] = self.history[key][:self.max_history]
    
    def get_recent_algorithms(self, level, method):
        """
        Get the list of recent algorithm combinations for a given (level, method).
        
        Args:
            level: Security level
            method: Access method
            
        Returns:
            List of algorithm lists from recent history (most recent first)
        """
        key = (level, method)
        
        if key not in self.history:
            return []
        
        return [combo['algorithms'] for combo in self.history[key]]
    
    def is_combination_used_recently(self, level, method, algorithms):
        """
        Check if the given algorithm list has been used recently for this (level, method).
        
        Args:
            level: Security level
            method: Access method
            algorithms: List of algorithms to check
            
        Returns:
            True if this combination exists in recent history, False otherwise
        """
        recent = self.get_recent_algorithms(level, method)
        
        algorithms_tuple = tuple(algorithms)
        
        for recent_combo in recent:
            if recent_combo == algorithms_tuple:
                return True
        
        return False
    
    def clear(self):
        """Clear all history"""
        self.history = {}


# ============================================================================

# 3. DEFINIÇÃO DE ALGORITMOS

# ============================================================================

class AlgorithmPool:
    """Define algoritmos disponíveis por nível"""

    METHOD_ALGORITHM_LIMITS = {
        'Guest': {'min': 2, 'max': 2},
        'Basic': {'min': 3, 'max': 3},
        'Advanced': {'min': 4, 'max': 4},
        'Admin': {'min': 5, 'max': 5}
    }

    ALGORITHMS_BY_LEVEL = {
        (1, 'Guest'): ['AES-256-GCM', 'RSA', 'ChaCha20', 'ECC'],
        (1, 'Basic'): ['AES-128-CCM', 'ChaCha20', 'ECC', 'AES-256-GCM', 'RSA'],
        (1, 'Advanced'): ['ChaCha20', 'AES-256-GCM', 'AES-128-CCM', 'RSA', 'ECC'],
        (1, 'Admin'): ['AES-256-GCM', 'ChaCha20', 'ECC', 'AES-128-CCM', 'RSA'],

        (2, 'Guest'): ['AES-128-CCM', 'ChaCha20', 'AES-192-CCM'],
        (2, 'Basic'): ['AES-256-CCM', 'ChaCha20-Poly1305', 'AES-128-CCM', 'AES-192-CCM', 'XChaCha20'],
        (2, 'Advanced'): ['AES-128-CCM', 'AES-256-CCM', 'ChaCha20', 'XChaCha20', 'AES-192-CCM'],
        (2, 'Admin'): ['AES-256-CCM', 'AES-128-CCM', 'ChaCha20', 'AES-192-CCM', 'XChaCha20', 'ChaCha20-Poly1305'],

        (3, 'Guest'): ['AES-128-CTR', 'ChaCha20','AES-256-SIV'],
        (3, 'Basic'): ['AES-128-CTR', 'ChaCha20', 'AES-192-CTR', 'Blowfish','AES-256-SIV'],
        (3, 'Advanced'): ['AES-256-CTR', 'ChaCha20', 'AES-128-CTR', 'Blowfish', 'AES-192-CTR','AES-256-SIV'],
        (3, 'Admin'): ['AES-256-CTR', 'ChaCha20', 'AES-128-CTR', 'Blowfish', 'ECC','AES-256-SIV'],

        (4, 'Guest'): ['Blowfish', 'AES-128-CTR','AES-256-SIV'],
        (4, 'Basic'): ['AES-192-CTR', 'ChaCha20', 'AES-128-CTR', 'HMAC-SHA512','AES-256-SIV'],
        (4, 'Advanced'): ['AES-192-CTR', 'AES-256-CTR', 'ChaCha20', 'HMAC-SHA512', 'Blowfish','AES-256-SIV'],
        (4, 'Admin'): ['AES-192-CTR', 'AES-256-CTR', 'ChaCha20', 'HMAC-SHA512', 'ECC', 'AES-128-CTR', 'Blowfish'],
    }

    @staticmethod
    def get_algorithms(level, method):
        """Obtém lista de algoritmos disponíveis"""
        return AlgorithmPool.ALGORITHMS_BY_LEVEL.get((level, method), [])

    @staticmethod
    def select_random_combination(level, method, combination_history=None, max_retries=None):
        """
        Seleciona ALEATORIAMENTE uma combinação de algoritmos com controle de repetição.
        
        Args:
            level: Security level (1-4)
            method: Access method (Guest/Basic/Advanced/Admin)
            combination_history: CombinationHistory instance (optional)
            max_retries: Maximum number of retries to find a unique combination (auto-calculated if None)
            
        Returns:
            Dictionary with combination details, or None if no combination available
        """
        available_algorithms = AlgorithmPool.get_algorithms(level, method)

        if not available_algorithms:
            return None

        limits = AlgorithmPool.METHOD_ALGORITHM_LIMITS[method]
        num_algorithms = random.randint(limits['min'], limits['max'])
        num_algorithms = min(num_algorithms, len(available_algorithms))

        # Auto-calculate max_retries based on total possible combinations (P(n,k))
        # This ensures we always have enough attempts to find an unused combination
        # P(n,k) = n! / (n-k)! - the number of permutations
        if max_retries is None:
            # For combinations with replacement: use factorial-based calculation
            # or conservatively use a large number to avoid early warnings
            import math
            n = len(available_algorithms)
            k = num_algorithms
            # Calculate P(n,k) = n!/(n-k)!
            max_retries = max(10, math.factorial(n) // math.factorial(n - k) if n >= k else 1)

        # Attempt to find a unique combination (not in recent history)
        selected_algos = None
        warning_issued = False
        
        if combination_history is not None:
            for attempt in range(max_retries):
                candidate = random.sample(available_algorithms, num_algorithms)
                
                # Check if this combination is NOT in recent history
                if not combination_history.is_combination_used_recently(level, method, candidate):
                    selected_algos = candidate
                    break
            
            # If all retries failed, use the last candidate and issue warning
            if selected_algos is None:
                selected_algos = candidate  # Use the last attempt
                warning_issued = True
        else:
            # No history tracking - just select randomly
            selected_algos = random.sample(available_algorithms, num_algorithms)

        combination = {
            'combination': ' + '.join(selected_algos),
            'algorithms': selected_algos,
            'num_algorithms': len(selected_algos),
            'warning_issued': warning_issued
        }

        return combination


# ============================================================================

# 3. ENCRIPTAÇÃO 

# ============================================================================

class RealEncryptor:
    """Implementa encriptação REAL e DECRIPTAÇÃO com 14 algoritmos"""

    def __init__(self, master_key=None):
        self.master_key = master_key or get_random_bytes(32)
        self.metadata = {}

    def derive_key(self, seed, algo_name, key_size=32):
        """Deriva chave usando HKDF-SHA256"""
        salt = algo_name.encode() if isinstance(algo_name, str) else algo_name
        key = PyCryptoHKDF(seed, key_size, salt, hashmod=SHA256)
        return key

    # ========== AES-SIV-256 ==========
    def aes_siv_encrypt(self, data, key):
        """AES-256-SIV (AEAD Determinístico)"""
        # AES-SIV usa 64 bytes de chave (2x AES-256)
        try:
            cipher = AES.new(key[:64], AES.MODE_SIV)
            start = time.perf_counter()
            ciphertext, tag = cipher.encrypt_and_digest(data)
            elapsed = (time.perf_counter() - start) * 1000
        
            return {
                'ciphertext': ciphertext,
                'tag': tag,
                'time_ms': elapsed
            }
        except Exception as e:
            print(f"Erro AES-SIV: {str(e)}")
            return None

    def aes_siv_decrypt(self, ciphertext, tag, key):
        """AES-SIV Decrypt + Verify"""
        try:
            cipher = AES.new(key[:64], AES.MODE_SIV)
            start = time.perf_counter()
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            elapsed = (time.perf_counter() - start) * 1000
            return plaintext, elapsed
        except Exception as e:
            print(f"AES-SIV Verify falhou: {str(e)}")
            return None, 0

    # ========== AES CTR ==========

    def aes_ctr_encrypt(self, data, key, key_size):
        """AES em modo CTR"""
        if key_size == 16:
            cipher = AES.new(key[:16], AES.MODE_CTR)
        elif key_size == 24:
            cipher = AES.new(key[:24], AES.MODE_CTR)
        else:
            cipher = AES.new(key[:32], AES.MODE_CTR)

        nonce = cipher.nonce
        start = time.perf_counter()
        ciphertext = cipher.encrypt(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'time_ms': elapsed}

    def aes_ctr_decrypt(self, ciphertext, key, nonce, key_size):
        """Desencripta AES CTR"""
        if key_size == 16:
            cipher = AES.new(key[:16], AES.MODE_CTR, nonce=nonce)
        elif key_size == 24:
            cipher = AES.new(key[:24], AES.MODE_CTR, nonce=nonce)
        else:
            cipher = AES.new(key[:32], AES.MODE_CTR, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt(ciphertext)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== AES CCM ==========

    def aes_ccm_encrypt(self, data, key, key_size):
        """AES em modo CCM"""
        if key_size == 16:
            cipher = AES.new(key[:16], AES.MODE_CCM)
        elif key_size == 24:
            cipher = AES.new(key[:24], AES.MODE_CCM)
        else:
            cipher = AES.new(key[:32], AES.MODE_CCM)

        nonce = cipher.nonce
        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'time_ms': elapsed}

    def aes_ccm_decrypt(self, ciphertext, key, nonce, tag, key_size):
        """Desencripta AES CCM"""
        if key_size == 16:
            cipher = AES.new(key[:16], AES.MODE_CCM, nonce=nonce)
        elif key_size == 24:
            cipher = AES.new(key[:24], AES.MODE_CCM, nonce=nonce)
        else:
            cipher = AES.new(key[:32], AES.MODE_CCM, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== AES GCM ==========

    def aes_gcm_encrypt(self, data, key):
        """AES em modo GCM"""
        cipher = AES.new(key[:32], AES.MODE_GCM)
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'time_ms': elapsed}

    def aes_gcm_decrypt(self, ciphertext, key, nonce, tag):
        """Desencripta AES GCM"""
        cipher = AES.new(key[:32], AES.MODE_GCM, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== ChaCha20 ==========

    def chacha20_encrypt(self, data, key):
        """ChaCha20"""
        nonce = get_random_bytes(8)
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        ciphertext = cipher.encrypt(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'time_ms': elapsed}

    def chacha20_decrypt(self, ciphertext, key, nonce):
        """Desencripta ChaCha20"""
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt(ciphertext)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== ChaCha20-Poly1305 ==========

    def chacha20_poly1305_encrypt(self, data, key):
        """ChaCha20-Poly1305"""
        cipher = ChaCha20_Poly1305.new(key=key[:32])
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'time_ms': elapsed}

    def chacha20_poly1305_decrypt(self, ciphertext, key, nonce, tag):
        """Desencripta ChaCha20-Poly1305"""
        cipher = ChaCha20_Poly1305.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== XChaCha20 ==========

    def xchacha20_encrypt(self, data, key):
        """XChaCha20"""
        cipher = ChaCha20.new(key=key[:32])
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext = cipher.encrypt(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'time_ms': elapsed}

    def xchacha20_decrypt(self, ciphertext, key, nonce):
        """Desencripta XChaCha20"""
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt(ciphertext)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== Blowfish ==========

    def blowfish_encrypt(self, data, key):
        """Blowfish"""
        cipher = Blowfish.new(key[:16], Blowfish.MODE_CBC)
        iv = cipher.iv
        padded_data = pad(data, Blowfish.block_size)

        start = time.perf_counter()
        ciphertext = cipher.encrypt(padded_data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'iv': iv, 'time_ms': elapsed}

    def blowfish_decrypt(self, ciphertext, key, iv):
        """Desencripta Blowfish"""
        cipher = Blowfish.new(key[:16], Blowfish.MODE_CBC, iv=iv)

        start = time.perf_counter()
        padded_plaintext = cipher.decrypt(ciphertext)
        plaintext = unpad(padded_plaintext, Blowfish.block_size)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== RSA (KEY WRAPPING) ==========

    def rsa_encrypt_data(self, data):
        """RSA com KEY WRAPPING - Always use hybrid RSA + AES"""
        # Para dados: usar hybrid RSA + AES
        # Gerar chave simétrica
        sym_key = get_random_bytes(32)
        # Encriptar dados com AES-GCM
        cipher = AES.new(sym_key, AES.MODE_GCM)
        nonce = cipher.nonce
        ciphertext_data, tag = cipher.encrypt_and_digest(data)

        # Encriptar chave simétrica com RSA
        wrapped_key, wrap_time = rsa_encrypt(sym_key)

        return {
            'ciphertext': ciphertext_data,
            'nonce': nonce,
            'tag': tag,
            'wrapped_key': wrapped_key,
            'is_hybrid': True,
            'time_ms': wrap_time * 1000
        }

    def rsa_decrypt_data(self, encrypted_data):
        """RSA Decryption"""
        start = time.perf_counter()

        if 'is_hybrid' in encrypted_data and encrypted_data['is_hybrid']:
            # Desencriptar chave simétrica com RSA
            sym_key, unwrap_time = rsa_decrypt(encrypted_data['wrapped_key'])
            # Desencriptar dados com AES-GCM
            cipher = AES.new(sym_key, AES.MODE_GCM, nonce=encrypted_data['nonce'])
            plaintext = cipher.decrypt_and_verify(encrypted_data['ciphertext'], encrypted_data['tag'])
        else:
            # Desencriptação direta
            plaintext, _ = rsa_decrypt(encrypted_data['ciphertext'])

        elapsed = (time.perf_counter() - start) * 1000
        return plaintext, elapsed

    # ========== ECC ==========

    def ecc_encrypt(self, data):
        """ECC (SECP256R1) com ECDH"""
        sender_private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        sender_public_key = sender_private_key.public_key()

        receiver_private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        receiver_public_key = receiver_private_key.public_key()

        shared_secret = sender_private_key.exchange(ec.ECDH(), receiver_public_key)
        derived_key = shared_secret[:32]

        cipher = AES.new(derived_key, AES.MODE_GCM)
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {
            'ciphertext': ciphertext,
            'nonce': nonce,
            'tag': tag,
            'sender_private_key': sender_private_key,
            'receiver_private_key': receiver_private_key,
            'time_ms': elapsed
        }

    def ecc_decrypt(self, ciphertext, nonce, tag, sender_private_key, receiver_private_key):
        """Desencripta ECC"""
        sender_public_key = sender_private_key.public_key()
        shared_secret = receiver_private_key.exchange(ec.ECDH(), sender_public_key)
        derived_key = shared_secret[:32]

        cipher = AES.new(derived_key, AES.MODE_GCM, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ========== HMAC ==========

    def hmac_sha512(self, key, data):
        """HMAC-SHA512"""
        hmac_obj = HMAC.new(key[:32], data, SHA512)

        start = time.perf_counter()
        hmac_result = hmac_obj.digest()
        elapsed = (time.perf_counter() - start) * 1000

        return hmac_result, elapsed

    def hmac_sha512_verify(self, key, data, hmac_expected):
        """Verifica HMAC-SHA512"""
        hmac_obj = HMAC.new(key[:32], data, SHA512)

        start = time.perf_counter()
        hmac_calculated = hmac_obj.digest()
        elapsed = (time.perf_counter() - start) * 1000

        is_valid = hmac_calculated == hmac_expected
        return is_valid, elapsed

    # ========== ORQUESTRAÇÃO ==========

    def apply_real_encryption(self, algorithm, data, key, seed):
        """Aplica encriptação REAL"""
        try:
            if algorithm == 'AES-128-CTR':
                result = self.aes_ctr_encrypt(data, key, 16)
            elif algorithm == 'AES-192-CTR':
                result = self.aes_ctr_encrypt(data, key, 24)
            elif algorithm == 'AES-256-CTR':
                result = self.aes_ctr_encrypt(data, key, 32)
            elif algorithm == 'AES-128-CCM':
                result = self.aes_ccm_encrypt(data, key, 16)
            elif algorithm == 'AES-192-CCM':
                result = self.aes_ccm_encrypt(data, key, 24)
            elif algorithm == 'AES-256-CCM':
                result = self.aes_ccm_encrypt(data, key, 32)
            elif algorithm == 'AES-256-GCM':
                result = self.aes_gcm_encrypt(data, key)
            elif algorithm == 'ChaCha20':
                result = self.chacha20_encrypt(data, key)
            elif algorithm == 'ChaCha20-Poly1305':
                result = self.chacha20_poly1305_encrypt(data, key)
            elif algorithm == 'XChaCha20':
                result = self.xchacha20_encrypt(data, key)
            elif algorithm == 'Blowfish':
                result = self.blowfish_encrypt(data, key)
            elif algorithm == 'RSA':
                result = self.rsa_encrypt_data(data)
            elif algorithm == 'ECC':
                result = self.ecc_encrypt(data)
            elif algorithm == 'AES-256-SIV':
                result = self.aes_siv_encrypt(data, key)  
            elif algorithm == 'HMAC-SHA512':
                hmac_result, enc_time = self.hmac_sha512(key, data)
                result = {
                    'hmac': hmac_result,
                    'ciphertext': data,
                    'time_ms': float(enc_time)
                }
            else:
                return None

            return result

        except Exception as e:
            print(f"Erro em {algorithm}: {str(e)}")
            return None

    def apply_real_decryption(self, algorithm, encrypted_data, key, metadata):
        """Aplica decriptação REAL"""
        try:
            if algorithm == 'AES-128-CTR':
                plaintext, dec_time = self.aes_ctr_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], 16)
            elif algorithm == 'AES-192-CTR':
                plaintext, dec_time = self.aes_ctr_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], 24)
            elif algorithm == 'AES-256-CTR':
                plaintext, dec_time = self.aes_ctr_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], 32)
            elif algorithm == 'AES-128-CCM':
                plaintext, dec_time = self.aes_ccm_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], encrypted_data['tag'], 16)
            elif algorithm == 'AES-192-CCM':
                plaintext, dec_time = self.aes_ccm_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], encrypted_data['tag'], 24)
            elif algorithm == 'AES-256-CCM':
                plaintext, dec_time = self.aes_ccm_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], encrypted_data['tag'], 32)
            elif algorithm == 'AES-256-GCM':
                plaintext, dec_time = self.aes_gcm_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], encrypted_data['tag'])
            elif algorithm == 'ChaCha20':
                plaintext, dec_time = self.chacha20_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'])
            elif algorithm == 'ChaCha20-Poly1305':
                plaintext, dec_time = self.chacha20_poly1305_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'], encrypted_data['tag'])
            elif algorithm == 'XChaCha20':
                plaintext, dec_time = self.xchacha20_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['nonce'])
            elif algorithm == 'Blowfish':
                plaintext, dec_time = self.blowfish_decrypt(
                    encrypted_data['ciphertext'], key,
                    encrypted_data['iv'])
            elif algorithm == 'RSA':
                plaintext, dec_time = self.rsa_decrypt_data(encrypted_data)
            elif algorithm == 'ECC':
                plaintext, dec_time = self.ecc_decrypt(
                    encrypted_data['ciphertext'],
                    encrypted_data['nonce'],
                    encrypted_data['tag'],
                    encrypted_data['sender_private_key'],
                    encrypted_data['receiver_private_key'])
            elif algorithm == 'AES-256-SIV':
                    plaintext, dec_time = self.aes_siv_decrypt(
                    encrypted_data['ciphertext'], 
                    encrypted_data['tag'], 
                    key)
            elif algorithm == 'HMAC-SHA512':
                is_valid, dec_time = self.hmac_sha512_verify(
                    key, metadata.get('current_data', encrypted_data['ciphertext']), encrypted_data['hmac'])
                plaintext = encrypted_data['ciphertext']
                return plaintext, float(dec_time)
            else:
                return None, 0

            return plaintext, dec_time

        except Exception as e:
            print(f"Erro em desencriptação {algorithm}: {str(e)}")
            return None, 0


# ============================================================================

# 4. PROCESSADOR HÍBRIDO

# ============================================================================

class HybridProcessor:
    """Processador híbrido - orquestra encriptação e decriptação"""

    def __init__(self, master_key=None, combination_history=None):
        self.encryptor = RealEncryptor(master_key)
        self.seed_gen = DynamicSeedGenerator()
        self.combination_history = combination_history

    def process_encryption_decryption(self, level, method, plaintext):
        """Pipeline SIMPLIFICADO com controle de repetição de combinações"""

        print("\n" + "="*70)
        print(" PRISEC 4 - DYNAMIC ENCRYPTION")
        print("="*70 + "\n")

        print(f"Configuração: Level {level}, Method {method}\n")

        # [1] Obter algoritmos
        available_algorithms = AlgorithmPool.get_algorithms(level, method)

        if not available_algorithms:
            print(f"Nenhum algoritmo disponível para Level {level}, Method {method}")
            return None

        # [2] Gerar seed
        seed, timestamp, nonce, master_key = self.seed_gen.generate_seed()

        # [3] Selecionar combinação aleatória com controle de repetição
        combination = AlgorithmPool.select_random_combination(
            level, method, 
            combination_history=self.combination_history
        )

        if not combination:
            print("Erro ao selecionar combinação!")
            return None
        
        # Issue warning if all unique combinations have been exhausted
        #if combination.get('warning_issued', False):
        #    print("\nWARNING: All unique combinations for this level and method have been exhausted.")
        #    print("   A previously used combination is being reused.\n")

        algorithms = combination['algorithms']

        # [4] Encriptação

        current_data = plaintext
        encryption_times = []
        encryption_metadata = []

        for algo in algorithms:
            key = self.encryptor.derive_key(seed, algo, 32)
            result = self.encryptor.apply_real_encryption(algo, current_data, key, seed)

            if result is None:
                print(f" {algo:<25} | ERRO")
                return None

            if algo == 'HMAC-SHA512':
                pass
            elif 'ciphertext' in result:
                current_data = result['ciphertext']
            else:
                current_data = current_data

            encryption_times.append(result['time_ms'])
            encryption_metadata.append({
                'algorithm': algo,
                'metadata': result,
                'key': key
            })

            print(f" {algo:<25} | Tempo: {result['time_ms']:7.2f} ms")

        total_time_encrypt = sum(encryption_times)
        final_ciphertext = current_data

        # [5] Decriptação (reverso)

        current_data = final_ciphertext
        decryption_times = []

        for i in range(len(algorithms) - 1, -1, -1):
            algo = algorithms[i]
            meta_info = encryption_metadata[i]

            plaintext_step, dec_time = self.encryptor.apply_real_decryption(
                algo, meta_info['metadata'], meta_info['key'],
                {'current_data': current_data}
            )

            if plaintext_step is None:
                print(f" {algo:<25} | ERRO")
                return None

            current_data = plaintext_step
            decryption_times.append(dec_time)

            print(f"  {algo:<25} | Tempo: {dec_time:7.2f} ms")

        total_time_decrypt = sum(decryption_times)
        decrypted_plaintext = current_data

        # Validação
        is_valid = decrypted_plaintext == plaintext

        total_time = total_time_encrypt + total_time_decrypt
        throughput = (len(plaintext) / (total_time / 1000) / 1024 / 1024) if total_time > 0 else 0

        # Resultados
        print("\n" + "="*70)
        print(f"Tamanho Original: {len(plaintext):,} bytes")
        print(f"Tamanho Encriptado: {len(final_ciphertext):,} bytes")
        print(f"Tempo Encriptação: {total_time_encrypt:.2f} ms")
        print(f"Tempo Decriptação: {total_time_decrypt:.2f} ms")
        print(f"Tempo Total: {total_time:.2f} ms")
        print(f"Throughput: {throughput:.2f} MB/s")
        print(f"Integridade: {' VÁLIDA' if is_valid else ' INVÁLIDA'}")
        print("="*70 + "\n")

        # Track this combination in history for future iterations
        if self.combination_history is not None:
            self.combination_history.add_combination(level, method, algorithms)

        return {
            'level': level,
            'method': method,
            'combination': combination['combination'],
            'algorithms': algorithms,
            'time_encrypt_ms': total_time_encrypt,
            'time_decrypt_ms': total_time_decrypt,
            'total_time_ms': total_time,
            'original_size': len(plaintext),
            'encrypted_size': len(final_ciphertext),
            'throughput_mbps': throughput,
            'seed_hash': seed.hex()[:32],
            'timestamp': timestamp,
            'integrity_valid': is_valid,
            'encryption_times': encryption_times,
            'decryption_times': decryption_times,
        }


# ============================================================================

# 5. CLI

# ============================================================================

def print_header():
    print("\n" + "="*70)
    print("PRISEC 4 - Dynamic Encryption")
    print("="*70 + "\n")


def select_level():
    print("NÍVEIS DE SEGURANÇA:")
    print(" 1. Nível 1")
    print(" 2. Nível 2")
    print(" 3. Nível 3")
    print(" 4. Nível 4 - Máxima segurança")

    while True:
        try:
            choice = int(input("\nEscolha o nível (1-4): "))
            if 1 <= choice <= 4:
                return choice
            print("Opção inválida!")
        except (ValueError, KeyboardInterrupt):
            print("\nOperação cancelada")
            sys.exit(0)


def select_method():
    print("\nMÉTODOS DE ACESSO:")
    print(" 1. Guest (exatamente 2 algoritmos)")
    print(" 2. Basic (exatamente 3 algoritmos)")
    print(" 3. Advanced (exatamente 4 algoritmos)")
    print(" 4. Admin (exatamente 5 algoritmos)")

    methods = ['Guest', 'Basic', 'Advanced', 'Admin']

    while True:
        try:
            choice = int(input("\nEscolha o método (1-4): "))
            if 1 <= choice <= 4:
                return methods[choice - 1]
            print("Opção inválida!")
        except (ValueError, KeyboardInterrupt):
            print("\nOperação cancelada")
            sys.exit(0)


def get_packet_size():
    while True:
        try:
            size_mb = float(input("\nTamanho do pacote (MB) [0.1-100]: "))
            if 0.1 <= size_mb <= 100:
                return int(size_mb * 1024 * 1024)
            print("Tamanho inválido!")
        except (ValueError, KeyboardInterrupt):
            print("\nOperação cancelada")
            sys.exit(0)


def main():
    print_header()

    # Initialize combination history tracker to prevent repetition within last 3 runs
    combination_history = CombinationHistory(max_history=3)

    while True:
        print("\n" + "#"*70)
        print("# NOVA ENCRIPTAÇÃO")
        print("#"*70)

        level = select_level()
        method = select_method()
        packet_size = get_packet_size()

        test_packet = get_random_bytes(packet_size)

        # Pass the combination_history to the processor
        processor = HybridProcessor(combination_history=combination_history)
        result = processor.process_encryption_decryption(level, method, test_packet)

        while True:
            choice = input("\nFazer outro teste? (s/n): ").strip().lower()
            if choice in ['s', 'sim']:
                break
            elif choice in ['n', 'nao', 'não']:
                print("\nObrigado por usar PRISEC 4")
                return


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nPrograma interrompido pelo utilizador.")
        sys.exit(0)
    except Exception as e:
        print(f"\nERRO FATAL: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
