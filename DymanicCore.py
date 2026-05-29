

from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305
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
import json
from datetime import datetime
import base64
import os

# 1. SEED GERADOR CRIPTOGRÁFICO

class DynamicSeedGenerator:
    @staticmethod
    def generate_seed():
        master_key = get_random_bytes(32)
        timestamp = int(time.time() * 1000000)
        nonce = get_random_bytes(16)
        h = SHA512.new()
        h.update(master_key)
        h.update(struct.pack('>Q', timestamp))
        h.update(nonce)
        seed = h.digest()
        return seed, timestamp, nonce, master_key


# PRNG

class SeedPRNG:
    def __init__(self, seed):
        self.seed = bytes(seed)
        self._counter = 0

    def _hmac_block(self, counter):
        ctr = struct.pack('>Q', counter)
        h = HMAC.new(self.seed, ctr, SHA256)
        return h.digest()

    def random_bytes(self, n):
        out = bytearray()
        while len(out) < n:
            block = self._hmac_block(self._counter)
            self._counter += 1
            out.extend(block)
        return bytes(out[:n])

    def randbelow(self, n):
        bits = n.bit_length()
        bytes_needed = (bits + 7) // 8
        while True:
            rnd = int.from_bytes(self.random_bytes(bytes_needed), 'big')
            if rnd < (1 << (bytes_needed * 8)) - ((1 << (bytes_needed * 8)) % n):
                return rnd % n

    def shuffle(self, x):
        for i in range(len(x) - 1, 0, -1):
            j = self.randbelow(i + 1)
            x[i], x[j] = x[j], x[i]

    def sample(self, seq, k):
        n = len(seq)
        arr = list(seq)
        for i in range(k):
            j = i + self.randbelow(n - i)
            arr[i], arr[j] = arr[j], arr[i]
        return arr[:k]


rsa_key = RSA.generate(2048)
public_key = rsa_key.publickey()
rsa_cipher = PKCS1_OAEP.new(public_key)

def rsa_encrypt(data):
    start = time.time()
    ciphertext = rsa_cipher.encrypt(data)
    end = time.time()
    return ciphertext, end - start


def rsa_decrypt(ciphertext):
    rsa_decipher = PKCS1_OAEP.new(rsa_key)
    start = time.time()
    plaintext = rsa_decipher.decrypt(ciphertext)
    end = time.time()
    return plaintext, end - start


# 2. HISTÓRICO DE COMBINAÇÕES

class CombinationHistory:
    def __init__(self, max_history=3):
        self.max_history = max_history
        self.history = {}
    def add_combination(self, level, method, algorithms):
        key = (level, method)
        if key not in self.history:
            self.history[key] = []
        self.history[key].insert(0, {
            'algorithms': tuple(algorithms),
            'timestamp': datetime.now()
        })
        self.history[key] = self.history[key][:self.max_history]
    def get_recent_algorithms(self, level, method):
        key = (level, method)
        if key not in self.history:
            return []
        return [combo['algorithms'] for combo in self.history[key]]
    def is_combination_used_recently(self, level, method, algorithms):
        recent = self.get_recent_algorithms(level, method)
        algorithms_tuple = tuple(algorithms)
        for recent_combo in recent:
            if recent_combo == algorithms_tuple:
                return True
        return False
    def clear(self):
        self.history = {}


# 3. DEFINIÇÃO DE ALGORITMOS

class AlgorithmPool:

    LEVEL_ALGORITHM_LIMITS = {
        1: {'min': 2, 'max': 2},
        2: {'min': 3, 'max': 3},
        3: {'min': 4, 'max': 4},
        4: {'min': 5, 'max': 5}
    }

    GENERIC_ALGORITHM_POOL = [
        'AES-256-GCM',
        'ChaCha20',
        'AES-128-CCM',
        'AES-192-CCM',
        'AES-256-CCM',
        'ChaCha20-Poly1305',
        'XChaCha20',
        'AES-128-CTR',
        'AES-256-SIV',
        'AES-192-CTR',
        'AES-256-CTR'
    ]

    # Camadas extras de segurança por método
    METHOD_ADDITIONAL_ALGORITHMS = {
        'Guest': [],
        'Basic': ['ECC'],
        'Advanced': ['ECC', 'RSA'],
        'Admin': ['ECC', 'RSA', 'HMAC-SHA512']
    }

    @staticmethod
    def get_algorithms(level, method):

        base_algorithms = list(AlgorithmPool.GENERIC_ALGORITHM_POOL)
        
        extra_algorithms = AlgorithmPool.METHOD_ADDITIONAL_ALGORITHMS.get(method, [])
        
        return base_algorithms + extra_algorithms

    @staticmethod
    def select_random_combination(level, method, seed, combination_history=None, max_retries=None):

        base_algorithms = list(AlgorithmPool.GENERIC_ALGORITHM_POOL)
        
        extra_algorithms = AlgorithmPool.METHOD_ADDITIONAL_ALGORITHMS.get(method, [])

        if not base_algorithms:
            return None

        limits = AlgorithmPool.LEVEL_ALGORITHM_LIMITS[level]
        prng = SeedPRNG(seed)
        range_size = limits['max'] - limits['min'] + 1
        num_algorithms = prng.randbelow(range_size) + limits['min']
        num_algorithms = min(num_algorithms, len(base_algorithms))


        if max_retries is None:
            import math
            n = len(base_algorithms)
            k = num_algorithms
            max_retries = max(10, math.factorial(n) // math.factorial(n - k) if n >= k else 1)

        selected_algos = None
        warning_issued = False
        
        if combination_history is not None:
            for attempt in range(max_retries):
                candidate = prng.sample(base_algorithms, num_algorithms)
                if not combination_history.is_combination_used_recently(level, method, candidate):
                    selected_algos = candidate
                    break
            
            if selected_algos is None:
                selected_algos = candidate  
                warning_issued = True
        else:
            selected_algos = prng.sample(base_algorithms, num_algorithms)
        
        final_algorithms = selected_algos + extra_algorithms

        combination = {
            'combination': ' + '.join(final_algorithms),
            'algorithms': final_algorithms,
            'num_algorithms': len(final_algorithms),
            'warning_issued': warning_issued
        }

        return combination


# 3. ENCRIPTAÇÃO 

class RealEncryptor:

    def __init__(self, master_key=None):
        self.master_key = master_key or get_random_bytes(32)
        self.metadata = {}

    def derive_key(self, seed, algo_name, key_size=32):
        salt = algo_name.encode() if isinstance(algo_name, str) else algo_name
        key = PyCryptoHKDF(seed, key_size, salt, hashmod=SHA256)
        return key

    # AES-SIV-256 
    def aes_siv_encrypt(self, data, key):
        if len(key) != 64:
            raise ValueError("AES-256-SIV requires 64-byte key")
        try:
            cipher = AES.new(key, AES.MODE_SIV)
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
        if len(key) != 64:
            raise ValueError("AES-256-SIV requires 64-byte key")
        try:
            cipher = AES.new(key, AES.MODE_SIV)
            start = time.perf_counter()
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            elapsed = (time.perf_counter() - start) * 1000
            return plaintext, elapsed
        except Exception as e:
            print(f"AES-SIV Verify falhou: {str(e)}")
            return None, 0

    # AES CTR 

    def aes_ctr_encrypt(self, data, key, key_size):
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

    # AES CCM 

    def aes_ccm_encrypt(self, data, key, key_size):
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

    # AES GCM 

    def aes_gcm_encrypt(self, data, key):
        cipher = AES.new(key[:32], AES.MODE_GCM)
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'time_ms': elapsed}

    def aes_gcm_decrypt(self, ciphertext, key, nonce, tag):
        cipher = AES.new(key[:32], AES.MODE_GCM, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ChaCha20 

    def chacha20_encrypt(self, data, key):
        nonce = get_random_bytes(8)
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        ciphertext = cipher.encrypt(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'time_ms': elapsed}

    def chacha20_decrypt(self, ciphertext, key, nonce):
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt(ciphertext)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # ChaCha20-Poly1305 

    def chacha20_poly1305_encrypt(self, data, key):
        cipher = ChaCha20_Poly1305.new(key=key[:32])
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'time_ms': elapsed}

    def chacha20_poly1305_decrypt(self, ciphertext, key, nonce, tag):
        cipher = ChaCha20_Poly1305.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # XChaCha20 

    def xchacha20_encrypt(self, data, key):
        cipher = ChaCha20.new(key=key[:32])
        nonce = cipher.nonce

        start = time.perf_counter()
        ciphertext = cipher.encrypt(data)
        elapsed = (time.perf_counter() - start) * 1000

        return {'ciphertext': ciphertext, 'nonce': nonce, 'time_ms': elapsed}

    def xchacha20_decrypt(self, ciphertext, key, nonce):
        cipher = ChaCha20.new(key=key[:32], nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt(ciphertext)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed


    # RSA 

    def rsa_encrypt_data(self, data):
        sym_key = get_random_bytes(32)
        cipher = AES.new(sym_key, AES.MODE_GCM)
        nonce = cipher.nonce
        ciphertext_data, tag = cipher.encrypt_and_digest(data)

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
        start = time.perf_counter()

        if 'is_hybrid' in encrypted_data and encrypted_data['is_hybrid']:
            sym_key, unwrap_time = rsa_decrypt(encrypted_data['wrapped_key'])
            cipher = AES.new(sym_key, AES.MODE_GCM, nonce=encrypted_data['nonce'])
            plaintext = cipher.decrypt_and_verify(encrypted_data['ciphertext'], encrypted_data['tag'])
        else:
            plaintext, _ = rsa_decrypt(encrypted_data['ciphertext'])

        elapsed = (time.perf_counter() - start) * 1000
        return plaintext, elapsed

    # ECC 

    def ecc_encrypt(self, data):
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
        sender_public_key = sender_private_key.public_key()
        shared_secret = receiver_private_key.exchange(ec.ECDH(), sender_public_key)
        derived_key = shared_secret[:32]

        cipher = AES.new(derived_key, AES.MODE_GCM, nonce=nonce)

        start = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        elapsed = (time.perf_counter() - start) * 1000

        return plaintext, elapsed

    # HMAC 

    def hmac_sha512(self, key, data):
        hmac_obj = HMAC.new(key[:32], data, SHA512)

        start = time.perf_counter()
        hmac_result = hmac_obj.digest()
        elapsed = (time.perf_counter() - start) * 1000

        return hmac_result, elapsed

    def hmac_sha512_verify(self, key, data, hmac_expected):
        hmac_obj = HMAC.new(key[:32], data, SHA512)

        start = time.perf_counter()
        hmac_calculated = hmac_obj.digest()
        elapsed = (time.perf_counter() - start) * 1000

        is_valid = hmac_calculated == hmac_expected
        return is_valid, elapsed

    # ORQUESTRAÇÃO

    def apply_real_encryption(self, algorithm, data, key, seed):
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


# 4. PROCESSADOR HÍBRIDO

class HybridProcessor:

    def __init__(self, master_key=None, combination_history=None):
        self.encryptor = RealEncryptor(master_key)
        self.seed_gen = DynamicSeedGenerator()
        self.combination_history = combination_history


    def _fmt_ms(self, ms):
        return f"{ms:8.2f} ms"

    def process_encryption_decryption(self, level, method, plaintext):

        print("\n" + "="*70)
        print(" DYNAMIC ENCRYPTION")
        print("="*70 + "\n")

        print(f"Configuração: Level {level}, Method {method}\n")

        available_algorithms = AlgorithmPool.get_algorithms(level, method)
        if not available_algorithms:
            print(f"Nenhum algoritmo disponível para Level {level}, Method {method}")
            return None

        t0 = time.perf_counter()
        seed, timestamp, nonce, master_key = self.seed_gen.generate_seed()
        t1 = time.perf_counter()
        seed_generation_time_ms = (t1 - t0) * 1000

        t2 = time.perf_counter()
        combination = AlgorithmPool.select_random_combination(
            level, method, seed,
            combination_history=self.combination_history
        )
        t3 = time.perf_counter()
        dynamic_selection_time_ms = (t3 - t2) * 1000

        if not combination:
            print("Erro ao selecionar combinação!")
            return None
        algorithms = combination['algorithms']

        current_data = plaintext
        encryption_times = []
        encryption_metadata = []
        for algo in algorithms:
            key_size = 64 if algo == 'AES-256-SIV' else 32
            key = self.encryptor.derive_key(seed, algo, key_size)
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
        encryption_pipeline_time_ms = sum(encryption_times)
        final_ciphertext = current_data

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
        decryption_pipeline_time_ms = sum(decryption_times)
        decrypted_plaintext = current_data

        if self.combination_history is not None:
            t4 = time.perf_counter()
            self.combination_history.add_combination(level, method, algorithms)
            t5 = time.perf_counter()
            history_update_time_ms = (t5 - t4) * 1000
        else:
            history_update_time_ms = 0.0

        framework_overhead_ms = seed_generation_time_ms + dynamic_selection_time_ms + history_update_time_ms
        crypto_pipeline_time_ms = encryption_pipeline_time_ms + decryption_pipeline_time_ms
        total_execution_time_ms = framework_overhead_ms + crypto_pipeline_time_ms
        total_time_ms = total_execution_time_ms

        crypto_throughput_mbps = (len(plaintext) / (crypto_pipeline_time_ms / 1000) / 1024 / 1024) if crypto_pipeline_time_ms > 0 else 0
        effective_throughput_mbps = (len(plaintext) / (total_execution_time_ms / 1000) / 1024 / 1024) if total_execution_time_ms > 0 else 0

        overhead_ratio_percent = (framework_overhead_ms / total_execution_time_ms * 100) if total_execution_time_ms > 0 else 0.0

        is_valid = decrypted_plaintext == plaintext

        print("\n" + "="*70)
        print(f"Tamanho Original: {len(plaintext):,} bytes")
        print(f"Tamanho Encriptado: {len(final_ciphertext):,} bytes\n")

        print("--- Framework Overhead ---")
        print(f"Tempo Seed Generation:         {self._fmt_ms(seed_generation_time_ms)}")
        print(f"Tempo Seleção Dinâmica:        {self._fmt_ms(dynamic_selection_time_ms)}")
        print(f"Tempo Atualização Histórico:   {self._fmt_ms(history_update_time_ms)}")
        print(f"Overhead Framework:            {self._fmt_ms(framework_overhead_ms)}\n")

        print("--- Crypto Pipeline ---")
        print(f"Tempo Encriptação:             {self._fmt_ms(encryption_pipeline_time_ms)}")
        print(f"Tempo Decriptação:             {self._fmt_ms(decryption_pipeline_time_ms)}")
        print(f"Tempo Pipeline Criptográfica:  {self._fmt_ms(crypto_pipeline_time_ms)}\n")

        print("--- Total ---")
        print(f"Tempo Total:                   {self._fmt_ms(total_execution_time_ms)}")
        print(f"Overhead Ratio:                {overhead_ratio_percent:8.2f} %")
        print(f"Integridade:                   {'VÁLIDA' if is_valid else 'INVÁLIDA'}")
        print("="*70 + "\n")

        return {
            'level': level,
            'method': method,
            'combination': combination['combination'],
            'algorithms': algorithms,
            'time_encrypt_ms': encryption_pipeline_time_ms,
            'time_decrypt_ms': decryption_pipeline_time_ms,
            'total_time_ms': total_time_ms,  
            'old_crypto_total_time_ms': crypto_pipeline_time_ms, 
            'original_size': len(plaintext),
            'encrypted_size': len(final_ciphertext),
            'seed_generation_time_ms': seed_generation_time_ms,
            'dynamic_selection_time_ms': dynamic_selection_time_ms,
            'history_update_time_ms': history_update_time_ms,
            'framework_overhead_ms': framework_overhead_ms,
            'crypto_pipeline_time_ms': crypto_pipeline_time_ms,
            'total_execution_time_ms': total_execution_time_ms,
            'overhead_ratio_percent': overhead_ratio_percent,
            'crypto_throughput_mbps': crypto_throughput_mbps,
            'effective_throughput_mbps': effective_throughput_mbps,
            'seed_hash': seed.hex()[:32],
            'timestamp': timestamp,
            'integrity_valid': is_valid,
            'encryption_times': encryption_times,
            'decryption_times': decryption_times,
        }


# 5. CLI

def print_header():
    print("\n" + "="*70)
    print("Dynamic Encryption")
    print("="*70 + "\n")


def select_level():
    print("NÍVEIS DE SEGURANÇA:")
    print(" 1. Nível 1")
    print(" 2. Nível 2")
    print(" 3. Nível 3")
    print(" 4. Nível 4")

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
    print("\nMÉTODOS DE ACESSO (Camadas Extra de Segurança):")
    print(" 1. Guest - Seleção aleatória apenas")
    print(" 2. Basic - Seleção aleatória + ECC")
    print(" 3. Advanced - Seleção aleatória + ECC + RSA")
    print(" 4. Admin - Seleção aleatória + ECC + RSA + HMAC")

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

    combination_history = CombinationHistory(max_history=3)

    while True:
        print("\n" + "#"*70)
        print("# NOVA ENCRIPTAÇÃO")
        print("#"*70)

        level = select_level()
        method = select_method()
        packet_size = get_packet_size()

        test_packet = get_random_bytes(packet_size)

        processor = HybridProcessor(combination_history=combination_history)
        result = processor.process_encryption_decryption(level, method, test_packet)

        while True:
            choice = input("\nFazer outro teste? (s/n): ").strip().lower()
            if choice in ['s', 'sim']:
                break
            elif choice in ['n', 'nao', 'não']:
                print("\nObrigado")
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
