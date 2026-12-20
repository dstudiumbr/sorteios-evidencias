# Auditoria offline do lote 0002

O programa verifica uma extração entre 0002 e 0006. A 0001 está excluída. Este diretório contém apenas o programa e testes de laboratório. Não contém um compromisso, uma emissão ou um resultado oficial.

## Como conferir uma extração

1. Prepare uma máquina confiável com Python 3.11 ou superior, OpenSSL 3 no PATH e os pacotes de `requirements.txt`. Valide a procedência do programa, dos pacotes e do executável OpenSSL. Para trabalhar sem rede desde a instalação, use um conjunto local de pacotes previamente autenticados para sua plataforma.
2. Guarde em `evidencias/` os arquivos brutos de uma revisão identificada de `dstudiumbr/sorteios-evidencias`. Para 0002, obtenha `prd-lote-0002.json`, `prd-recibo-0002.json`, `prd-resultado-0002.json` e todos os `prd-parte-<sha256>.json` referenciados. Para as demais, troque apenas o número do resultado. Preserve bytes e LF originais. O envelope da API GitHub Contents precisa ser decodificado antes. Não execute arquivos recebidos como evidência.
3. Obtenha o acervo externo descrito abaixo. Autentique o SHA-256 do catálogo **por canal independente**. Usar um hash calculado a partir do próprio pacote recebido permitiria que o remetente escolhesse as autoridades. Sem referência independente, interrompa a auditoria.
4. Desconecte a rede. No diretório do programa, execute os comandos abaixo, substituindo os caminhos e o último argumento pelo SHA-256 previamente autenticado, em hexadecimal minúsculo.

```sh
python -m pip install --no-index --find-links /pacotes -r requirements.txt
python -I -B verificar.py /evidencias 0002 /confianca SHA256_DO_CATALOGO
```

Código de saída zero indica concordância das evidências examinadas sob as premissas do catálogo. Compare os cinco números, na ordem e com zeros à esquerda, com o portal. Guarde a saída JSON junto da identificação da revisão, da versão do programa e da origem da confiança. A saída inclui os hashes do manifesto, lote, recibo, catálogo e resultado reconstruído. Qualquer falha, inclusive dependência ausente, gera saída diferente de zero. Não aprove uma verificação inconclusiva.

## Acervo externo

O auditor ou custodiante independente prepara uma pasta separada com os itens abaixo. Os JSON são UTF-8 sem BOM, com chaves ordenadas, escapes ASCII, sem espaços entre campos e um LF final, conforme `canon` no programa. Datas em ISO 8601 UTC. Referências a material são SHA-256 em hexadecimal minúsculo de arquivos de mesmo nome, até 8 MiB cada.

- `catalogo.json` contém exatamente `politica` (SHA-256 de politica.json), `governanca` e `seguranca` (chaves públicas Ed25519 de 32 bytes em hexadecimal), `observado` (instante até o qual se conhece a situação das autorizações) e `resultados` (objeto que associa cada ID examinado de quatro dígitos ao SHA-256 do resultado reconstruído registrado por observação externa independente), além de `revogacoes` (objeto que associa SHA-256 dos bytes decodificados de cada nonce revogado ao primeiro instante de revogação). O instante de execução é protegido pelo registro externo do resultado. Obter esse hash do pacote questionado invalidaria essa proteção. Exija uma fonte completa e autenticada de revogações até a observação. Um objeto vazio requer comprovação de ausência. Recuse omissões e observações anteriores à execução.
- `politica.json`, `governanca.sig` e `seguranca.sig` são a política histórica e suas duas assinaturas Ed25519 brutas. Cada assinatura cobre os bytes ASCII de `DSTUDIUM-SORTEIOS-PRD-TRUST-v1`, um byte zero e os bytes da política.
- `icp.pem` é a raiz ICP-Brasil v5. A raiz ICP, a folha ACT e o arquivo PEM da raiz NIST têm impressões fixadas no verificador. A rotação de uma dessas âncoras requer revisão do programa.

A política possui os campos seguintes.

| Campo | Conteúdo |
| --- | --- |
| inicio, fim | Intervalo UTC que cobre os eventos, início incluso e fim exclusivo |
| chaves | Quatro chaves públicas Ed25519 hexadecimais na ordem operador, custodiante, testemunha e auditor |
| repositorio, testemunha | Identificador do repositório e nome DNS da testemunha independente |
| delegacao | Referência ao instrumento de delegação |
| nist | Lista ordenada sem sobreposição. Cada registro contém cadeia 2, inicio, fim, certificateId (SHA-512 do DER em hexadecimal minúsculo) e autorizacao (referência) |
| eat | Objeto com act (SHA-256 da folha DER), atributo (referência ao alvará DER), vinculo e revogacao (referências documentais), sas e sct (objetos) |
| eat.sas, eat.sct | Cada objeto contém as referências raiz, intermediarias, folha e listas em PEM |

## Escopo da conclusão

O verificador reconstrói os cinco manifestos canônicos e o índice. Confere a consulta e a assinatura do carimbo [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161), a cadeia, LCR, precisão, titular, emissão e assinatura do [certificado de atributo](https://www.rfc-editor.org/rfc/rfc5755). Verifica autorizações Ed25519, confirmações do auditor, testemunho independente sobre o pacote reconstruído e margem anterior ao corte de 22/12/2026 às 21h UTC. Valida a autorização temporal e a cadeia dos certificados dos dois pulsos do [NIST Beacon](https://csrc.nist.gov/projects/interoperable-randomness-beacons/beacon-20), as assinaturas RSA, o encadeamento e o compromisso do valor local. Recalcula a trilha completa de rejeição e os cinco números.

O auditor precisa autenticar a origem e o significado dos documentos externos, inclusive delegação, relação ACT/SCT, situação do alvará e autorização das chaves NIST. O programa verifica seus hashes aprovados. A situação específica do certificado de atributo depende do documento externo. A validação criptográfica de LCR cobre os certificados de chave pública. Uma política única deve cobrir todos os eventos examinados. Se faltarem os registros históricos, a auditoria fica inconclusiva.

A anterioridade depende da independência, chave e relógio da testemunha. O desafio consta do testemunho assinado. A reserva interna original e o instante efetivo de cada gravação remota não constam do pacote. A auditoria considera os instantes documentados e detecta reutilização de nonce nas três autorizações examinadas. Não prova ausência de outra execução em outro histórico, disponibilidade contínua na internet, ausência de alterações fora da revisão fornecida nem autorização regulatória.

## Testes locais

Execute `python -B -m unittest -v` neste diretório confiável. Os testes criam chaves efêmeras, uma cadeia sintética com três LCR, alvará, carimbo, dois pulsos e autorizações em pastas temporárias. Apenas relógio e âncoras são substituídos nos testes. A interface pública não aceita esses ajustes. O vetor de comparação matemática usa os 64 bytes de 0 a 63 e foi confrontado com a implementação JavaScript de referência. Os valores sintéticos não constituem resultado oficial.
