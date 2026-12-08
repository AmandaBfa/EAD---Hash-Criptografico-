# AED — Hash Criptográfico (SHA-256)

Atividade Externa da Disciplina (AED) de Criptografia — PUC Goiás.

**Aluna:** Amanda Barbosa Ferreira Agapito

Implementação do algoritmo de hash criptográfico **SHA-256** (FIPS 180-4) em **Python 3**, com orientação a objetos e sem usar bibliotecas de hash. Inclui a análise de complexidade (notação Big O).

## Arquivos

| Arquivo | Descrição |
|---|---|
| `sha256_aed.txt` | Arquivo de entrega da atividade (formato pedido: `.txt`), com o mesmo código do `.py` |
| `sha256_aed.py` | Mesmo código, com extensão `.py` para executar |

## Como executar

Requer Python 3.

```bash
python sha256_aed.py              # menu interativo
python sha256_aed.py "texto"      # mostra o hash do texto
```

Opções do menu:

1. Gerar o hash de uma mensagem
2. Testar o algoritmo com os vetores oficiais do NIST
3. Medir o tempo de execução para entradas de tamanhos diferentes

Exemplo:

```
$ python sha256_aed.py "abc"
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Como o SHA-256 funciona

1. **Padding:** acrescenta o bit `1`, depois zeros, e por fim o tamanho da mensagem em 64 bits, até formar blocos de 512 bits.
2. **Processamento de cada bloco:** expande o bloco em 64 palavras de 32 bits e executa 64 rodadas de compressão.
3. **Resultado:** o hash final tem 256 bits (64 caracteres hexadecimais).

## Análise de complexidade (Big O)

Sendo *n* o tamanho da mensagem em bytes:

| Etapa | Custo |
|---|---|
| Número de blocos de 512 bits | (n + 9) / 64 → O(n) |
| Processar um bloco (48 expansões + 64 rodadas fixas) | O(1) |
| Padding final (até 2 blocos extras) | O(1) |
| **Tempo total** | **O(n)** |
| **Espaço auxiliar** (pior caso) | **O(n)** |

Medição prática (opção 3 do menu): quando o tamanho da entrada dobra, o tempo também dobra. O resultado é compatível com o crescimento linear, mas não é uma prova: a complexidade O(n) vem da análise acima.

O espaço auxiliar é O(n) no pior caso porque `atualizar()` converte o texto para bytes (uma cópia de n bytes) e acrescenta os dados recebidos ao buffer antes de processar os blocos completos. As demais estruturas (estado H, vetor W, contador) têm tamanho fixo.

| Tamanho (bytes) | Tempo (ms) | Razão |
|---|---|---|
| 1024 | 2,68 | – |
| 2048 | 5,30 | 1,97x |
| 4096 | 10,61 | 2,00x |
| 8192 | 20,79 | 1,96x |
| 16384 | 40,81 | 1,96x |
| 32768 | 83,96 | 2,06x |

*Os tempos variam conforme o computador.*

## Orientação a objetos

| Classe | Papel |
|---|---|
| `FuncaoHash` | Classe abstrata que define o contrato de qualquer função de hash (permite polimorfismo) |
| `SHA256` | Implementação concreta: herda de `FuncaoHash` e encapsula estado, buffer e contador |
| `TesteSHA256` | Valida a implementação com os vetores de teste oficiais do NIST |
| `MedidorDesempenho` | Mede o tempo de execução para verificar o O(n) |
| `Aplicacao` | Menu interativo que usa as classes acima |

## Referências

- STINSON, Douglas R. *Cryptography: theory and practice*. 3. ed. New York: CRC Press, 2005.
- NIST. *FIPS PUB 180-4 — Secure Hash Standard (SHS)*.
- RFC 6234 — *US Secure Hash Algorithms*.
