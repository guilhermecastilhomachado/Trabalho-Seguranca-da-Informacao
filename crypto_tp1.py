"""TP1 — Esquema Criptográfico Simplificado (Python 3.10+).

Implementa:
- GEN(seed) -> K (lista de bits) com |K| = 4*len(seed)
- ENC(K, M) -> C (lista de bits) com |C| = |M|
- DEC(K, C) -> M (lista de bits)

Design:
- GEN: SHAKE-256(seed_bytes) para expandir determinísticamente para 4n bits.
- ENC/DEC: cifra em bloco com rede de Feistel sobre N=4n bits,
  com round function ARX (add-rotate-xor) + chaves de rodada derivadas
  de SHAKE-256(K_bytes). Isso dá boa difusão/confusão com custo baixo.

Observação: Entradas/saídas são listas de 0/1 conforme enunciado.
Internamente, convertemos para inteiros para acelerar.
"""

from __future__ import annotations

import hashlib
import functools
from typing import Iterable, List, Sequence, Tuple


def _validate_bits(name: str, bits: Sequence[int]) -> None:
    # Validação completa custa tempo; em modo otimizado (python -O) pulamos.
    if not __debug__:
        return
    if not isinstance(bits, (list, tuple)):
        raise TypeError(f"{name} deve ser list/tuple de bits (0/1)")
    for b in bits:
        if b not in (0, 1):
            raise ValueError(f"{name} contém valor não-bit: {b!r}")


def _bits_to_int(bits: Sequence[int]) -> int:
    # MSB-first
    value = 0
    for b in bits:
        value = (value << 1) | int(b)
    return value


def _int_to_bits(x: int, n_bits: int) -> List[int]:
    # MSB-first
    out = [0] * n_bits
    for i in range(n_bits - 1, -1, -1):
        out[i] = x & 1
        x >>= 1
    return out


def _bits_to_bytes(bits: Sequence[int]) -> bytes:
    # MSB-first, pad com zeros à direita até múltiplo de 8
    n = len(bits)
    pad = (-n) % 8
    if pad:
        bits = list(bits) + [0] * pad
    out = bytearray(len(bits) // 8)
    acc = 0
    for i, b in enumerate(bits):
        acc = (acc << 1) | int(b)
        if (i & 7) == 7:
            out[i // 8] = acc
            acc = 0
    return bytes(out)


def _rotl(x: int, r: int, width: int) -> int:
    r %= width
    mask = (1 << width) - 1
    return ((x << r) & mask) | ((x & mask) >> (width - r))


def _split_lr(state: int, half_bits: int) -> Tuple[int, int]:
    r_mask = (1 << half_bits) - 1
    r = state & r_mask
    l = state >> half_bits
    return l, r


def _join_lr(l: int, r: int, half_bits: int) -> int:
    return (l << half_bits) | r


def GEN(seed: Sequence[int]) -> List[int]:
    """Gera K com tamanho 4*len(seed)."""
    _validate_bits("seed", seed)
    n = len(seed)
    out_len = 4 * n
    if out_len == 0:
        return []

    seed_bytes = _bits_to_bytes(seed)
    # domain separation simples para evitar confusão com outras entradas
    shake = hashlib.shake_256(b"TP1-GEN\x00" + seed_bytes)
    n_bytes = (out_len + 7) // 8
    digest = shake.digest(n_bytes)

    k_int = int.from_bytes(digest, "big")
    extra_bits = (8 * n_bytes) - out_len
    if extra_bits:
        k_int >>= extra_bits
    return _int_to_bits(k_int, out_len)


DEFAULT_ROUNDS = 10


def set_default_rounds(rounds: int) -> None:
    """Define o número padrão de rodadas usado por ENC/DEC.

    Não altera a semântica exigida pelo enunciado; apenas permite
    varreduras/benchmarks com diferentes números de rodadas.
    """
    global DEFAULT_ROUNDS
    if rounds < 1:
        raise ValueError("rounds deve ser >= 1")
    DEFAULT_ROUNDS = int(rounds)


def clear_internal_caches() -> None:
    """Limpa caches internos (útil para benchmarks justos)."""
    _derive_round_keys_cached.cache_clear()
    _round_constants.cache_clear()


def _derive_round_keys(k_bits: Sequence[int], half_bits: int, rounds: int) -> List[int]:
    # Mantemos esta função por compatibilidade interna, mas com cache agressivo.
    # (K bits -> bytes) + lru_cache evita recalcular SHAKE a cada ENC/DEC.
    k_bytes = _bits_to_bytes(k_bits)
    return list(_derive_round_keys_cached(k_bytes, half_bits, rounds))


@functools.lru_cache(maxsize=512)
def _derive_round_keys_cached(k_bytes: bytes, half_bits: int, rounds: int) -> tuple[int, ...]:
    # round keys e whitening keys: (rounds + 2) chaves de half_bits
    needed_bits = (rounds + 2) * half_bits
    needed_bytes = (needed_bits + 7) // 8

    shake = hashlib.shake_256(b"TP1-RK\x00" + k_bytes)
    digest = shake.digest(needed_bytes)
    material = int.from_bytes(digest, "big")
    extra_bits = (8 * needed_bytes) - needed_bits
    if extra_bits:
        material >>= extra_bits

    mask = (1 << half_bits) - 1
    rks: list[int] = []
    # extração MSB-first
    for i in range(rounds + 2):
        shift = (rounds + 1 - i) * half_bits
        rks.append((material >> shift) & mask)
    return tuple(rks)


@functools.lru_cache(maxsize=128)
def _round_constants(half_bits: int, rounds: int) -> tuple[int, ...]:
    """Constantes de rodada já reduzidas mod 2^half_bits (evita int gigante)."""
    mask = (1 << half_bits) - 1
    step = 0x9E3779B97F4A7C15 & mask
    rc = 0
    out: list[int] = []
    # rc_i = (CONST * (i+1)) mod 2^half_bits  (gerado por soma modular)
    for _ in range(rounds):
        rc = (rc + step) & mask
        out.append(rc)
    return tuple(out)


def _F(r: int, rk: int, half_bits: int, rc: int, mask: int) -> int:
    """Função de rodada (não precisa ser invertível por ser Feistel).

    ARX sobre largura half_bits:
    f = ((rotl(r,1)+rotl(r,8)) mod 2^h) xor rotl(r,2) xor rk xor rc
    """
    rotl = _rotl  # lookup local (micro-otimização)
    a = rotl(r, 1, half_bits)
    b = rotl(r, 8, half_bits)
    c = rotl(r, 2, half_bits)
    f = (a + b) & mask
    f ^= c
    f ^= rk
    f ^= rc  # rc já está mascarado
    # mistura final leve
    f ^= rotl(f, 7, half_bits)
    return f & mask


def ENC(K: Sequence[int], M: Sequence[int], *, rounds: int | None = None) -> List[int]:
    """Criptografa M usando K (ambas listas de bits), retornando C.

    `rounds` é opcional (padrão: DEFAULT_ROUNDS).
    """
    _validate_bits("K", K)
    _validate_bits("M", M)
    if len(K) != len(M):
        raise ValueError("K e M devem ter o mesmo tamanho")
    n_bits = len(M)
    if n_bits == 0:
        return []
    if n_bits % 2 != 0:
        raise ValueError("Tamanho deve ser par (aqui sempre é 4*len(seed))")

    half = n_bits // 2
    rounds = DEFAULT_ROUNDS if rounds is None else int(rounds)
    if rounds < 1:
        raise ValueError("rounds deve ser >= 1")
    rks = _derive_round_keys(K, half, rounds)
    rcs = _round_constants(half, rounds)
    mask = (1 << half) - 1

    state = _bits_to_int(M)
    l, r = _split_lr(state, half)

    # whitening inicial
    l ^= rks[0]
    r ^= rks[1]

    for i in range(rounds):
        # rc já vem reduzida em 2^half (evita inteiros gigantes)
        l, r = r, (l ^ _F(r, rks[i + 2], half, rcs[i], mask))

    out_state = _join_lr(l, r, half)
    return _int_to_bits(out_state, n_bits)


def DEC(K: Sequence[int], C: Sequence[int], *, rounds: int | None = None) -> List[int]:
    """Descriptografa C usando K, retornando M original.

    `rounds` é opcional (padrão: DEFAULT_ROUNDS).
    """
    _validate_bits("K", K)
    _validate_bits("C", C)
    if len(K) != len(C):
        raise ValueError("K e C devem ter o mesmo tamanho")
    n_bits = len(C)
    if n_bits == 0:
        return []
    if n_bits % 2 != 0:
        raise ValueError("Tamanho deve ser par (aqui sempre é 4*len(seed))")

    half = n_bits // 2
    rounds = DEFAULT_ROUNDS if rounds is None else int(rounds)
    if rounds < 1:
        raise ValueError("rounds deve ser >= 1")
    rks = _derive_round_keys(K, half, rounds)
    rcs = _round_constants(half, rounds)
    mask = (1 << half) - 1

    state = _bits_to_int(C)
    l, r = _split_lr(state, half)

    for i in range(rounds - 1, -1, -1):
        l, r = (r ^ _F(l, rks[i + 2], half, rcs[i], mask)), l

    # desfaz whitening
    l ^= rks[0]
    r ^= rks[1]

    out_state = _join_lr(l, r, half)
    return _int_to_bits(out_state, n_bits)


def _xor_bits(a: Sequence[int], b: Sequence[int]) -> List[int]:
    if len(a) != len(b):
        raise ValueError("xor: tamanhos diferentes")
    return [aa ^ bb for aa, bb in zip(a, b)]


def _hamming_distance_bits(a: Sequence[int], b: Sequence[int]) -> int:
    if len(a) != len(b):
        raise ValueError("dist: tamanhos diferentes")
    # usa int.bit_count para acelerar
    return (_bits_to_int(a) ^ _bits_to_int(b)).bit_count()


def self_test() -> None:
    import random

    for seed_len in (8, 16, 32, 64):
        seed = [random.getrandbits(1) for _ in range(seed_len)]
        k = GEN(seed)
        assert len(k) == 4 * seed_len
        for _ in range(50):
            m = [random.getrandbits(1) for _ in range(len(k))]
            c = ENC(k, m)
            m2 = DEC(k, c)
            assert m2 == m


if __name__ == "__main__":
    self_test()
    print("OK: self_test")
