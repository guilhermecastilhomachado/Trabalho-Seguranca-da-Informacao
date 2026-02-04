# TP1 — Resultados (gerado automaticamente)

- seed_len: 64 bits
- tamanho do bloco/mensagem (|M|=|K|=|C|): 256 bits
- trials: 200
- rounds: 10

## Correção
- DEC(K, ENC(K,M)) == M: taxa de sucesso = 100.00%

## Difusão (flip 1 bit de M)
- média de bits alterados em C: 127.49 (ideal ~ 128.0)
- mínimo/máximo: 107 / 149

## Confusão (flip 1 bit da seed, mantendo M fixa)
- média de bits alterados em C: 127.82 (ideal ~ 128.0)
- mínimo/máximo: 103 / 148

## Chaves equivalentes (amostragem)
- colisões observadas (K diferentes gerando mesmo C para um M fixo): 0
- amostras de chave testadas: 2000

## Tempo de execução
- ENC: 80.03 µs por chamada (média em loop)
- DEC: 83.13 µs por chamada (média em loop)

## Conclusões (texto pronto para slide)
- O esquema é correto (inverte sempre) e apresenta efeito avalanche forte: ~127.49 bits mudam em média ao flipar 1 bit.
- A confusão também é forte: ~127.82 bits mudam em média ao flipar 1 bit na seed.
- Não foram observadas colisões por amostragem (quando 0), sugerindo baixo número de chaves equivalentes na prática.
