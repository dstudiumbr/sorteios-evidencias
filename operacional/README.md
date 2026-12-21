# Auditoria offline do lote 0002

O programa verifica uma extração entre 0002 e 0006. A 0001 está excluída. Este diretório contém apenas o programa e testes de laboratório. Não contém um compromisso, uma emissão ou um resultado oficial.

## Como conferir uma extração

1. Prepare uma máquina confiável com Python 3.13, OpenSSL 3 no PATH e os pacotes de `requirements.txt`. Valide a procedência do programa, dos pacotes e do executável OpenSSL. Para trabalhar sem rede desde a instalação, use um conjunto local de pacotes previamente autenticados para sua plataforma.
2. Guarde em `evidencias/` os arquivos brutos de uma revisão identificada de `dstudiumbr/sorteios-evidencias`. Para 0002, obtenha `prd-lote-0002.json`, `prd-divulgacao-0002.json`, `prd-resultado-0002.json` e todos os `prd-parte-<sha256>.json` referenciados. Em versões com testemunho, use `prd-recibo-0002.json` em lugar da divulgação. Para as demais, troque apenas o número do resultado. Preserve bytes e LF originais. O envelope da API GitHub Contents precisa ser decodificado antes. Não execute arquivos recebidos como evidência.
3. Obtenha o acervo externo descrito abaixo. Autentique o SHA-256 do catálogo **por canal independente**. Usar um hash calculado a partir do próprio pacote recebido permitiria que o remetente escolhesse as autoridades. Sem referência independente, interrompa a auditoria.
4. Desconecte a rede. No diretório do programa, execute os comandos abaixo, substituindo os caminhos e o último argumento pelo SHA-256 previamente autenticado, em hexadecimal minúsculo.

```sh
python -m pip install --no-index --find-links /pacotes -r requirements.txt
python -I -B verificar.py /evidencias 0002 /confianca SHA256_DO_CATALOGO
```

Código de saída zero indica concordância das evidências examinadas sob as premissas do catálogo. Compare os cinco números, na ordem e com zeros à esquerda, com o portal. Guarde a saída JSON junto da identificação da revisão, da versão do programa e da origem da confiança. A saída inclui os hashes do manifesto, lote, recibo, catálogo e resultado reconstruído. Qualquer falha, inclusive dependência ausente, gera saída diferente de zero. Não aprove uma verificação inconclusiva.

Para o ZIP do portal, extraia em pasta vazia com ferramenta segura e use o catálogo autenticado da extração escolhida.

```sh
python -I -B verificar.py pasta-extraida 0002 HASH_CATALOGO
```

## Confiança e versões

No perfil `github-bry-v1` com `assinatura` igual a `ed25519-unica-v1`, autentique primeiro a impressão da chave da política, estabelecida antes da operação. Compare essa impressão com o SHA-256 dos 32 bytes decodificados de `politica_pub` no catálogo. A impressão deve vir de fora do pacote. A assinatura única elimina o veto de um segundo administrador. O proprietário pode operar sozinho com chaves distintas para política, operação, custódia e auditoria.

- `catalogo.json` contém `politica` (SHA-256 de politica.json), `politica_pub` (chave Ed25519 em hexadecimal), `observado` (instante UTC), `revogacoes` (SHA-256 do nonce decodificado para instante de revogação) e `resultados` (ID para SHA-256 do resultado reconstruído). Confira a completude das revogações e os hashes das evidências públicas até a observação.
- `politica.sig` assina os bytes ASCII de `DSTUDIUM-SORTEIOS-PRD-TRUST-GITHUB-v1`, um byte zero e os bytes canônicos de `politica.json`. Preserve intervalos UTC, versões anteriores, assinaturas, documentos NIST referenciados por hash e `icp.pem`. A lista de chaves operacionais segue a ordem operador, custodiante e auditor.
- As políticas anteriores exigem as chaves `seguranca` e `governanca` no catálogo em lugar de `politica_pub`, ambas as assinaturas correspondentes e o domínio histórico. Para manifestos `DSTUDIUM-MANIFESTO-operacional-v1`, use a [versão histórica completa](https://github.com/dstudiumbr/sorteios-evidencias/tree/8a0027c4fff37262f658ea39ce0042f28a4e48a9/operacional) em ambiente isolado. Este programa confere `DSTUDIUM-MANIFESTO-automatico-v2`.

## Escopo da conclusão

O programa reconstrói índice e manifestos, verifica autorizações, carimbo RFC 3161, cadeia, revogações, dois pulsos NIST e seus vínculos e recalcula os cinco números. O auditor deve autenticar as fontes que autorizam as chaves e os períodos de vigência. Sem acervo histórico suficiente, a conclusão fica pendente.

O carimbo BRy data o índice. A divulgação no GitHub registra a releitura do publicador e a hora HTTP, sem testemunha externa. O verificador confere a coerência com o corte de 22/12/2026 às 21h UTC, mas não prova de forma independente a hora da primeira disponibilidade pública nem exclui uma restauração coordenada dos registros. Preserve a revisão observada.

## Testes locais

Execute `python -B -m unittest -v` neste diretório confiável. Os testes criam chaves efêmeras, uma cadeia sintética com três LCR, carimbo, dois pulsos e autorizações em pastas temporárias. Apenas relógio e âncoras são substituídos nos testes. A interface pública não aceita esses ajustes. O vetor de comparação matemática usa os 64 bytes de 0 a 63 e foi confrontado com a implementação JavaScript de referência. Os valores sintéticos não constituem resultado oficial.
