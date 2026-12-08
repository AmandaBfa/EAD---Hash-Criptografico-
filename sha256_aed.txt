"""
============================================================================
 PUC Goiás — Atividade Externa da Disciplina (AED)
 Implementação do algoritmo de Hash Criptográfico SHA-256 (FIPS 180-4)
 Linguagem: Python 3 (orientada a objetos) — sem bibliotecas de hash
 Aluna: Amanda Barbosa Ferreira Agapito

 Executar:  python sha256_aed.py            (menu interativo)
            python sha256_aed.py "texto"    (hash direto do texto)
============================================================================

 1. VISÃO GERAL DO ALGORITMO
 ---------------------------
 O SHA-256 recebe uma mensagem de tamanho arbitrário e produz um resumo
 (digest) de 256 bits (64 caracteres hexadecimais). As etapas são:

  a) Pré-processamento (padding): acrescenta-se o bit '1' (byte 0x80),
     depois bits '0' até o tamanho ficar congruente a 448 mod 512, e por
     fim o tamanho original da mensagem em bits (64 bits, big-endian).
     Resultado: mensagem com tamanho múltiplo de 512 bits (blocos de 64 bytes).

  b) Para cada bloco de 512 bits:
     - expande-se o bloco em 64 palavras de 32 bits (W[0..63]), usando as
       funções sigma0 e sigma1;
     - executam-se 64 rodadas de compressão sobre as variáveis a..h, usando
       as funções Ch, Maj, SIGMA0, SIGMA1 e as constantes K[t];
     - soma-se o resultado ao estado intermediário H[0..7] (módulo 2^32).

  c) O digest final é a concatenação de H[0..7] (8 x 32 bits = 256 bits).

 2. ANÁLISE DE COMPLEXIDADE (NOTAÇÃO BIG O)
 ------------------------------------------
 Seja n o tamanho da mensagem em bytes.

  - Número de blocos processados: B = teto((n + 9) / 64)  =>  B = Θ(n).

  - Custo de processar UM bloco (método _processar_bloco):
      * expansão: 48 iterações (t = 16..63), cada uma O(1)
      * compressão: 64 rodadas fixas, cada uma O(1)
      * atualização de H: 8 somas
    Como 48 e 64 são constantes que não dependem de n, o custo por bloco
    é O(1).

  - Método atualizar(): cada byte da entrada entra no buffer uma única vez
    e, a cada 64 bytes, um bloco é processado               -> O(n).

  - Método finalizar(): o padding acrescenta de 9 a 72 bytes e processa
    no máximo 2 blocos extras                               -> O(1).

  - Conversão para hexadecimal: saída fixa de 32 bytes      -> O(1).

  TEMPO TOTAL:  T(n) = B * O(1) + O(n) = O(n), mais precisamente Θ(n),
                pois todo byte precisa ser lido ao menos uma vez.

  ESPAÇO AUXILIAR (pior caso): O(n). Em atualizar(), o texto é convertido
                para bytes (encode cria uma cópia de n bytes) e os dados
                recebidos são acrescentados ao buffer antes de os blocos
                completos serem processados; numa única chamada com a
                mensagem inteira, o buffer chega a n + 63 bytes.
                As demais estruturas são de tamanho fixo: estado H
                (8 palavras), vetor W (64 palavras) e contador -> O(1).
                Se a mensagem for enviada em partes de tamanho limitado
                (como no teste de 1.000.000 de 'a' em partes de 1000),
                o buffer fica limitado ao tamanho da parte + 63 bytes.

  A opção 3 do menu mede o tempo para entradas que dobram de tamanho.
  Se o tempo também dobra, o resultado é compatível com o crescimento
  linear. A medição não é uma prova: a complexidade O(n) é demonstrada
  pela análise acima. O valor absoluto depende do computador e da carga.

 3. ORGANIZAÇÃO ORIENTADA A OBJETOS
 ----------------------------------
  - FuncaoHash   : classe abstrata (ABC) que define o contrato de qualquer
                   função de hash — permite polimorfismo (ex.: SHA-512).
  - SHA256       : implementação concreta; encapsula estado, buffer e
                   contador; expõe atualizar(), finalizar(), reiniciar(),
                   hexdigest() e o método de classe hash_hex().
  - TesteSHA256  : valida a implementação com vetores oficiais do NIST.
  - MedidorDesempenho : mede o tempo de execução para vários tamanhos.
  - Aplicacao    : menu interativo que usa os objetos acima.

 Referências: STINSON, D. R. Cryptography: theory and practice. 3. ed.
              New York: CRC Press, 2005.
              NIST FIPS PUB 180-4 — Secure Hash Standard (SHS).
              RFC 6234 — US Secure Hash Algorithms.
============================================================================
"""

import sys
from abc import ABC, abstractmethod
from statistics import median
from time import perf_counter


class FuncaoHash(ABC):
    """Classe abstrata: contrato comum a qualquer algoritmo de hash."""

    @property
    @abstractmethod
    def nome(self):
        """Nome do algoritmo."""

    @abstractmethod
    def atualizar(self, dados):
        """Acrescenta dados à mensagem (pode ser chamado várias vezes)."""

    @abstractmethod
    def finalizar(self):
        """Conclui o cálculo e devolve o digest em bytes."""

    @abstractmethod
    def reiniciar(self):
        """Volta ao estado inicial para reutilizar o objeto."""

    def hexdigest(self):
        """Devolve o digest em hexadecimal — O(tamanho do digest)."""
        return self.finalizar().hex()

    @classmethod
    def hash_hex(cls, texto):
        """Atalho: calcula o hash de um texto em uma única chamada."""
        algoritmo = cls()
        algoritmo.atualizar(texto)
        return algoritmo.hexdigest()


class SHA256(FuncaoHash):
    """Implementação do SHA-256 com processamento em fluxo (streaming)."""

    TAMANHO_BLOCO = 64    # 512 bits
    TAMANHO_DIGEST = 32   # 256 bits
    _MASCARA = 0xFFFFFFFF  # mantém os resultados em 32 bits

    # Estado inicial H(0): primeiros 32 bits das partes fracionárias das
    # raízes quadradas dos 8 primeiros números primos (2..19).
    _H_INICIAL = (
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    )

    # Constantes K[0..63]: primeiros 32 bits das partes fracionárias das
    # raízes cúbicas dos 64 primeiros números primos (2..311).
    _K = (
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    )

    def __init__(self):
        self.reiniciar()

    @property
    def nome(self):
        return "SHA-256"

    def reiniciar(self):
        self._estado = list(self._H_INICIAL)  # H0..H7
        self._buffer = bytearray()            # bloco parcial (< 64 bytes)
        self._total_bytes = 0                 # bytes já recebidos
        self._finalizado = False

    def atualizar(self, dados):
        """Acrescenta dados. Complexidade: O(tamanho dos dados)."""
        if self._finalizado:
            self.reiniciar()
        if isinstance(dados, str):
            dados = dados.encode("utf-8")
        self._total_bytes += len(dados)
        self._buffer.extend(dados)

        # Processa todos os blocos completos e mantém só o resto no buffer.
        blocos_completos = len(self._buffer) // self.TAMANHO_BLOCO
        for i in range(blocos_completos):
            inicio = i * self.TAMANHO_BLOCO
            self._processar_bloco(self._buffer[inicio:inicio + self.TAMANHO_BLOCO])
        del self._buffer[:blocos_completos * self.TAMANHO_BLOCO]

    def finalizar(self):
        """Aplica o padding e devolve o digest. Complexidade: O(1)."""
        if self._finalizado:
            return self._digest

        tamanho_bits = (self._total_bytes * 8) & 0xFFFFFFFFFFFFFFFF

        # 1) Bit '1'  2) zeros até 56 mod 64  3) tamanho em 64 bits big-endian.
        padding = bytearray(b"\x80")
        while (len(self._buffer) + len(padding)) % self.TAMANHO_BLOCO != 56:
            padding.append(0)
        padding.extend(tamanho_bits.to_bytes(8, "big"))

        final = self._buffer + padding  # 1 ou 2 blocos
        for inicio in range(0, len(final), self.TAMANHO_BLOCO):
            self._processar_bloco(final[inicio:inicio + self.TAMANHO_BLOCO])

        # 4) Digest = H0 || H1 || ... || H7 em big-endian.
        self._digest = b"".join(h.to_bytes(4, "big") for h in self._estado)
        self._buffer = bytearray()
        self._finalizado = True
        return self._digest

    # ---- Operações sobre palavras de 32 bits (todas O(1)) ----
    @classmethod
    def _rotr(cls, x, n):
        return ((x >> n) | (x << (32 - n))) & cls._MASCARA

    @staticmethod
    def _ch(x, y, z):
        return (x & y) ^ (~x & z)

    @staticmethod
    def _maj(x, y, z):
        return (x & y) ^ (x & z) ^ (y & z)

    @classmethod
    def _SIGMA0(cls, x):
        return cls._rotr(x, 2) ^ cls._rotr(x, 13) ^ cls._rotr(x, 22)

    @classmethod
    def _SIGMA1(cls, x):
        return cls._rotr(x, 6) ^ cls._rotr(x, 11) ^ cls._rotr(x, 25)

    @classmethod
    def _sigma0(cls, x):
        return cls._rotr(x, 7) ^ cls._rotr(x, 18) ^ (x >> 3)

    @classmethod
    def _sigma1(cls, x):
        return cls._rotr(x, 17) ^ cls._rotr(x, 19) ^ (x >> 10)

    def _processar_bloco(self, bloco):
        """Função de compressão de um bloco de 512 bits. Complexidade: O(1)."""
        m = self._MASCARA

        # Escalonamento: W[0..15] vêm do bloco; W[16..63] são derivadas.
        w = [int.from_bytes(bloco[t * 4:t * 4 + 4], "big") for t in range(16)]
        for t in range(16, 64):
            w.append((self._sigma1(w[t - 2]) + w[t - 7]
                      + self._sigma0(w[t - 15]) + w[t - 16]) & m)

        a, b, c, d, e, f, g, h = self._estado

        # 64 rodadas de compressão.
        for t in range(64):
            t1 = (h + self._SIGMA1(e) + self._ch(e, f, g) + self._K[t] + w[t]) & m
            t2 = (self._SIGMA0(a) + self._maj(a, b, c)) & m
            h, g, f, e = g, f, e, (d + t1) & m
            d, c, b, a = c, b, a, (t1 + t2) & m

        # Atualiza o valor de hash intermediário (módulo 2^32).
        self._estado = [(x + y) & m for x, y in
                        zip(self._estado, (a, b, c, d, e, f, g, h))]


class TesteSHA256:
    """Valida a implementação com vetores de teste oficiais (NIST)."""

    CASOS = (
        ('"" (mensagem vazia)', "",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ('"abc"', "abc",
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("448 bits (2 blocos)",
         "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        ("896 bits",
         "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
         "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
         "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
    )

    def __init__(self, classe_hash=SHA256):
        self._classe_hash = classe_hash
        self._falhas = 0

    def executar(self):
        self._falhas = 0
        for rotulo, entrada, esperado in self.CASOS:
            self._comparar(rotulo, self._classe_hash.hash_hex(entrada), esperado)

        # Um milhão de letras 'a', enviadas em 1000 partes (testa o streaming).
        algoritmo = self._classe_hash()
        parte = "a" * 1000
        for _ in range(1000):
            algoritmo.atualizar(parte)
        self._comparar("1.000.000 x 'a' (em partes)", algoritmo.hexdigest(),
                       "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")

        print("Todos os testes passaram." if self._falhas == 0
              else "Houve falhas nos testes!")
        return self._falhas == 0

    def _comparar(self, rotulo, obtido, esperado):
        ok = obtido == esperado
        if not ok:
            self._falhas += 1
        print(f"[{'OK' if ok else 'FALHA':5}] {rotulo}\n        {obtido}")


class MedidorDesempenho:
    """Mede o tempo para entradas que dobram de tamanho (verifica O(n))."""

    def __init__(self, classe_hash=SHA256, repeticoes=5):
        self._classe_hash = classe_hash
        self._repeticoes = repeticoes

    def executar(self, tamanhos=(1024, 2048, 4096, 8192, 16384, 32768)):
        print("\nTamanho (bytes) | Blocos | Tempo mediano (ms) | Razão")
        anterior = None
        for tamanho in tamanhos:
            mensagem = "a" * tamanho
            tempos = []
            for _ in range(self._repeticoes):
                inicio = perf_counter()
                self._classe_hash.hash_hex(mensagem)
                tempos.append(perf_counter() - inicio)
            tempo = median(tempos) * 1000
            blocos = (tamanho + 9 + 63) // 64
            razao = f"{tempo / anterior:5.2f}x" if anterior else "    -"
            print(f"{tamanho:15} | {blocos:6} | {tempo:18.3f} | {razao}")
            anterior = tempo
        print("\nCom a entrada dobrando, o tempo também dobra (razão ~2x):"
              " resultado compatível com O(n).")
        print("Espaço auxiliar (pior caso): O(n).")


class Aplicacao:
    """Menu interativo que usa as classes acima."""

    def __init__(self, algoritmo: FuncaoHash):
        self._algoritmo = algoritmo  # uso polimórfico via FuncaoHash

    def executar(self):
        opcoes = {
            "1": self._gerar_hash,
            "2": lambda: TesteSHA256(type(self._algoritmo)).executar(),
            "3": lambda: MedidorDesempenho(type(self._algoritmo)).executar(),
        }
        while True:
            print(f"\n--- {self._algoritmo.nome} ---")
            print("1 - Gerar hash de uma mensagem")
            print("2 - Testar o algoritmo (vetores NIST)")
            print("3 - Medir o tempo de execução")
            print("0 - Sair")
            opcao = input("Escolha uma opção: ").strip()
            if opcao == "0":
                break
            acao = opcoes.get(opcao)
            if acao:
                acao()
            else:
                print("Opção inválida.")

    def _gerar_hash(self):
        mensagem = input("Digite uma mensagem: ")
        self._algoritmo.reiniciar()
        self._algoritmo.atualizar(mensagem)
        print(f"{self._algoritmo.nome}: {self._algoritmo.hexdigest()}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(SHA256.hash_hex(" ".join(sys.argv[1:])))
    else:
        Aplicacao(SHA256()).executar()
