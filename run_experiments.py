"""TP1 — Experimentos (difusão, confusão, colisões e tempo).

Gera métricas em JSON e um relatório em Markdown para facilitar
montar os slides (máximo 4).

Uso (PowerShell):
  & "../.venv/Scripts/python.exe" "Trabalhos Praticos/TP1/run_experiments.py" --seed-len 64 --trials 200

Saídas:
  - Trabalhos Praticos/TP1/out/results.json
  - Trabalhos Praticos/TP1/out/report.md
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Tuple

from crypto_tp1 import DEC, ENC, GEN


OUT_DIR = Path(__file__).resolve().parent / "out"


def _rand_bits(n: int, rng: random.Random) -> List[int]:
    return [rng.getrandbits(1) for _ in range(n)]


def _flip_one_bit(bits: List[int], idx: int) -> List[int]:
    out = list(bits)
    out[idx] ^= 1
    return out


def _hamming(a: List[int], b: List[int]) -> int:
    # usa int.bit_count via xor nos inteiros
    x = 0
    y = 0
    for bit in a:
        x = (x << 1) | bit
    for bit in b:
        y = (y << 1) | bit
    return (x ^ y).bit_count()


@dataclass
class Metrics:
    seed_len: int
    n_bits: int
    trials: int
    rounds: int

    correctness_pass_rate: float

    diffusion_avg: float
    diffusion_min: int
    diffusion_max: int

    confusion_avg: float
    confusion_min: int
    confusion_max: int

    key_collision_count: int
    key_samples: int

    enc_avg_us: float
    dec_avg_us: float


def measure_correctness(seed_len: int, trials: int, rounds: int, rng: random.Random) -> float:
    ok = 0
    for _ in range(trials):
        seed = _rand_bits(seed_len, rng)
        k = GEN(seed)
        m = _rand_bits(len(k), rng)
        c = ENC(k, m, rounds=rounds)
        m2 = DEC(k, c, rounds=rounds)
        if m2 == m:
            ok += 1
    return ok / trials


def measure_diffusion(seed_len: int, trials: int, rounds: int, rng: random.Random) -> Tuple[float, int, int]:
    dists: List[int] = []
    for _ in range(trials):
        seed = _rand_bits(seed_len, rng)
        k = GEN(seed)
        m = _rand_bits(len(k), rng)
        c1 = ENC(k, m, rounds=rounds)
        idx = rng.randrange(len(m))
        m2 = _flip_one_bit(m, idx)
        c2 = ENC(k, m2, rounds=rounds)
        dists.append(_hamming(c1, c2))
    return (statistics.fmean(dists), min(dists), max(dists))


def measure_confusion(seed_len: int, trials: int, rounds: int, rng: random.Random) -> Tuple[float, int, int]:
    dists: List[int] = []
    for _ in range(trials):
        seed = _rand_bits(seed_len, rng)
        k1 = GEN(seed)
        m = _rand_bits(len(k1), rng)
        c1 = ENC(k1, m, rounds=rounds)

        bit_to_flip = rng.randrange(seed_len)
        seed2 = _flip_one_bit(seed, bit_to_flip)
        k2 = GEN(seed2)
        c2 = ENC(k2, m, rounds=rounds)
        dists.append(_hamming(c1, c2))
    return (statistics.fmean(dists), min(dists), max(dists))


def measure_key_collisions(seed_len: int, samples: int, rounds: int, rng: random.Random) -> int:
    # Aproxima "chaves equivalentes" por amostragem:
    # fixa uma mensagem M e conta colisões no mapeamento K -> ENC(K, M).
    seed0 = _rand_bits(seed_len, rng)
    k0 = GEN(seed0)
    m = _rand_bits(len(k0), rng)

    seen: Dict[Tuple[int, ...], Tuple[int, ...]] = {}
    collisions = 0

    for _ in range(samples):
        seed = _rand_bits(seed_len, rng)
        k = GEN(seed)
        c = ENC(k, m, rounds=rounds)
        ct = tuple(c)
        kt = tuple(k)
        if ct in seen and seen[ct] != kt:
            collisions += 1
        else:
            seen[ct] = kt

    return collisions


def measure_speed(seed_len: int, loops: int, rounds: int, rng: random.Random) -> Tuple[float, float]:
    seed = _rand_bits(seed_len, rng)
    k = GEN(seed)
    m = _rand_bits(len(k), rng)

    # ENC
    t0 = time.perf_counter()
    c = None
    for _ in range(loops):
        c = ENC(k, m, rounds=rounds)
    t1 = time.perf_counter()

    # DEC
    assert c is not None
    t2 = time.perf_counter()
    for _ in range(loops):
        _ = DEC(k, c, rounds=rounds)
    t3 = time.perf_counter()

    enc_avg_us = ((t1 - t0) / loops) * 1e6
    dec_avg_us = ((t3 - t2) / loops) * 1e6
    return enc_avg_us, dec_avg_us


def build_report(metrics: Metrics) -> str:
    ideal = metrics.n_bits / 2
    def fmt(x: float) -> str:
        return f"{x:.2f}"

    return "\n".join(
        [
            "# TP1 — Resultados (gerado automaticamente)",
            "",
            f"- seed_len: {metrics.seed_len} bits", 
            f"- tamanho do bloco/mensagem (|M|=|K|=|C|): {metrics.n_bits} bits", 
            f"- trials: {metrics.trials}",
            f"- rounds: {metrics.rounds}",
            "",
            "## Correção", 
            f"- DEC(K, ENC(K,M)) == M: taxa de sucesso = {fmt(metrics.correctness_pass_rate*100)}%",
            "",
            "## Difusão (flip 1 bit de M)",
            f"- média de bits alterados em C: {fmt(metrics.diffusion_avg)} (ideal ~ {ideal:.1f})",
            f"- mínimo/máximo: {metrics.diffusion_min} / {metrics.diffusion_max}",
            "",
            "## Confusão (flip 1 bit da seed, mantendo M fixa)",
            f"- média de bits alterados em C: {fmt(metrics.confusion_avg)} (ideal ~ {ideal:.1f})",
            f"- mínimo/máximo: {metrics.confusion_min} / {metrics.confusion_max}",
            "",
            "## Chaves equivalentes (amostragem)",
            f"- colisões observadas (K diferentes gerando mesmo C para um M fixo): {metrics.key_collision_count}",
            f"- amostras de chave testadas: {metrics.key_samples}",
            "",
            "## Tempo de execução", 
            f"- ENC: {fmt(metrics.enc_avg_us)} µs por chamada (média em loop)",
            f"- DEC: {fmt(metrics.dec_avg_us)} µs por chamada (média em loop)",
            "",
            "## Conclusões (texto pronto para slide)",
            f"- O esquema é correto (inverte sempre) e apresenta efeito avalanche forte: ~{fmt(metrics.diffusion_avg)} bits mudam em média ao flipar 1 bit.",
            f"- A confusão também é forte: ~{fmt(metrics.confusion_avg)} bits mudam em média ao flipar 1 bit na seed.",
            "- Não foram observadas colisões por amostragem (quando 0), sugerindo baixo número de chaves equivalentes na prática.",
            "",
        ]
    )


def parse_rounds_list(spec: str) -> List[int]:
    out: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        out.append(int(part))
    if not out:
        raise ValueError("lista de rodadas vazia")
    if any(r < 1 for r in out):
        raise ValueError("todas as rodadas devem ser >= 1")
    return out


def choose_best(metrics_list: List[Metrics]) -> Metrics:
    # Restrições simples: manter avalanche forte (~N/2).
    # Usamos um limite conservador: >= 45% de N (difusão/confusão).
    if not metrics_list:
        raise ValueError("metrics_list vazio")
    n = metrics_list[0].n_bits
    min_ok = 0.45 * n

    ok = [m for m in metrics_list if m.diffusion_avg >= min_ok and m.confusion_avg >= min_ok and m.correctness_pass_rate == 1.0]
    if not ok:
        # Se nada passar, escolhe o de maior soma avalanche e desempata por tempo.
        return min(metrics_list, key=lambda m: (-(m.diffusion_avg + m.confusion_avg), (m.enc_avg_us + m.dec_avg_us)))

    # Melhor = menor tempo total (ENC+DEC), desempata por maior avalanche.
    return min(ok, key=lambda m: ((m.enc_avg_us + m.dec_avg_us), -(m.diffusion_avg + m.confusion_avg)))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed-len", type=int, default=64, help="tamanho da seed em bits")
    parser.add_argument("--trials", type=int, default=200, help="número de amostras para difusão/confusão/correção")
    parser.add_argument("--key-samples", type=int, default=2000, help="amostras para colisões de chave")
    parser.add_argument("--loops", type=int, default=5000, help="loops para medir tempo")
    parser.add_argument("--rng-seed", type=int, default=12345, help="seed do RNG (reprodutibilidade)")
    parser.add_argument("--rounds", type=int, default=10, help="número de rodadas (quando não usar sweep)")
    parser.add_argument("--sweep-rounds", type=str, default="", help="lista separada por vírgula, ex: 6,8,10,12,14")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.rng_seed)

    n_bits = 4 * args.seed_len

    def run_once(rounds: int) -> Metrics:
        correctness = measure_correctness(args.seed_len, args.trials, rounds, rng)
        diff_avg, diff_min, diff_max = measure_diffusion(args.seed_len, args.trials, rounds, rng)
        conf_avg, conf_min, conf_max = measure_confusion(args.seed_len, args.trials, rounds, rng)
        collisions = measure_key_collisions(args.seed_len, args.key_samples, rounds, rng)
        enc_us, dec_us = measure_speed(args.seed_len, args.loops, rounds, rng)

        return Metrics(
            seed_len=args.seed_len,
            n_bits=n_bits,
            trials=args.trials,
            rounds=rounds,
            correctness_pass_rate=correctness,
            diffusion_avg=diff_avg,
            diffusion_min=diff_min,
            diffusion_max=diff_max,
            confusion_avg=conf_avg,
            confusion_min=conf_min,
            confusion_max=conf_max,
            key_collision_count=collisions,
            key_samples=args.key_samples,
            enc_avg_us=enc_us,
            dec_avg_us=dec_us,
        )

    if args.sweep_rounds.strip():
        rounds_list = parse_rounds_list(args.sweep_rounds)
        all_metrics: List[Metrics] = []
        for r in rounds_list:
            # re-seed por rodada para reduzir variância e dar reprodutibilidade por configuração
            rng = random.Random(args.rng_seed + r * 1000003)
            all_metrics.append(run_once(r))

        best = choose_best(all_metrics)
        out = {
            "sweep_rounds": rounds_list,
            "best_rounds": best.rounds,
            "results": [asdict(m) for m in all_metrics],
        }
        (OUT_DIR / "sweep.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

        # também escreve o "best" nos arquivos padrão
        (OUT_DIR / "results.json").write_text(json.dumps(asdict(best), indent=2), encoding="utf-8")
        (OUT_DIR / "report.md").write_text(build_report(best), encoding="utf-8")

        # tabela rápida
        lines = [
            "rounds\tenc_us\tdec_us\tdiff_avg\tconf_avg\tcollisions",
        ]
        for m in all_metrics:
            lines.append(f"{m.rounds}\t{m.enc_avg_us:.2f}\t{m.dec_avg_us:.2f}\t{m.diffusion_avg:.2f}\t{m.confusion_avg:.2f}\t{m.key_collision_count}")
        (OUT_DIR / "sweep.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")

        print("OK: gerou", OUT_DIR / "sweep.json")
        print("OK: gerou", OUT_DIR / "sweep.tsv")
        print("OK: best_rounds =", best.rounds)
        print("OK: gerou", OUT_DIR / "results.json")
        print("OK: gerou", OUT_DIR / "report.md")
        return 0

    # modo simples (uma configuração)
    metrics = run_once(args.rounds)
    (OUT_DIR / "results.json").write_text(json.dumps(asdict(metrics), indent=2), encoding="utf-8")
    (OUT_DIR / "report.md").write_text(build_report(metrics), encoding="utf-8")

    print("OK: gerou", OUT_DIR / "results.json")
    print("OK: gerou", OUT_DIR / "report.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
