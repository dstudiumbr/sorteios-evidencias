# v0.1.0-demo — sem validade operacional

Três manifestos fictícios (`DEMO-001`, `DEMO-002`, `DEMO-003`) são associados a um índice de lote didático. O índice contém SHA-256 e SHA-512 dos bytes exatos de cada manifesto. Os arquivos `SHA256SUMS` e `SHA512SUMS` incluem também o próprio índice e os arquivos de documentação/verificação do pacote.

O formato demonstrativo usa JSON UTF-8 sem BOM, chaves ordenadas, separadores compactos, caracteres não ASCII escapados e LF final. Nenhum arquivo é uma evidência operacional ou um sorteio.

Execute na pasta extraída, com Python 3, sem dependências externas:

```sh
python verificar.py
```

A conferência rejeita alteração, omissão, arquivos inesperados, formato não canônico e inconsistência dos vínculos. Uma pessoa pode recalcular os hashes independentemente. Para comparar com uma publicação conhecida, obtenha os hashes por uma referência pública confiável. Não há comprovação temporal ou assinatura oficial.

BRy: não utilizada. NIST: não consultado. Não existem resultados de sorteios neste pacote.
