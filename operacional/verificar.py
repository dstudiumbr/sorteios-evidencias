"""Auditoria offline do lote DSTUDIUM 0002. Nenhum acesso à rede."""
import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from hashlib import sha256, sha512
from pathlib import Path
from tempfile import TemporaryDirectory

from asn1crypto import tsp, cms, x509 as ax
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

UTC = timezone.utc
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER
REPO = "dstudiumbr/sorteios-evidencias"
LOTE = "prd-lote-0002"
ICP = "caa53fc6091c6951887c976e378f6ef89aa6377c55d97b6475422b71ed7e9b17"
ACT = "a9f97e705c85772e3d1c87f2a49d2df530f5031cfc471eab223a30f5a78c56da"
NIST = "5d550643b6400d4341550a9b14aedd0b4fac33ae5deb7d8247b6b4f799c13306"
OID = "2.16.76.1.6.6"
ALVARA = "1.3.6.1.4.1.44588.100.4.2.1"
DOMINIO = b"DSTUDIUM-SORTEIOS-PRD-TRUST-v1\x00"
PAPEIS = ["operador", "custodiante", "testemunha", "auditor"]
DATAS = dict(zip(["0002", "0003", "0004", "0005", "0006"], [
    "2026-12-23T23:00:00.000Z", "2026-12-27T14:00:00.000Z", "2026-12-30T23:00:00.000Z",
    "2027-01-03T14:00:00.000Z", "2027-01-06T23:00:00.000Z"]))
MINUTO = timedelta(minutes=1)
MARGEM = timedelta(milliseconds=500)
BASE = "https://beacon.nist.gov/beacon/2.0/"


def exigir(ok, motivo="contrato inválido"):
    if not ok:
        raise ValueError(motivo)


def campos(obj, nomes):
    exigir(type(obj) is dict and set(obj) == set(nomes.split()), "campos inesperados")


def data(s):
    t = datetime.fromisoformat(s)
    exigir(t.tzinfo is UTC, "UTC obrigatório")
    return t


def canon(x):
    return (json.dumps(x, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode()


def objeto(raw, externo=False):
    def pares(lista):
        exigir(len(dict(lista)) == len(lista), "chave JSON repetida")
        return dict(lista)

    x = json.loads(raw.decode("utf8"), object_pairs_hook=pares)
    exigir(type(x) is dict and (externo or canon(x) == raw), "JSON não canônico")
    return x


def dec(s):
    b = base64.b64decode(s, validate=True)
    exigir(base64.b64encode(b).decode() == s, "base64 divergente")
    return b


def h(b):
    return sha256(b).hexdigest()


def hexadec(s, n=32):
    exigir(type(s) is str and re.fullmatch("[0-9a-fA-F]{%d}" % (2*n), s), "hexadecimal inválido")
    return bytes.fromhex(s)


def ler(pasta, nome, limite=8388608):
    exigir(re.fullmatch("[a-z0-9][a-z0-9.-]*", nome))
    arq = pasta / nome
    exigir(not arq.is_symlink() and arq.is_file() and 0 < arq.stat().st_size <= limite,
           "arquivo ausente ou tamanho inválido")
    with arq.open("rb") as f:
        raw = f.read(limite+1)
    exigir(0 < len(raw) <= limite)
    return raw


def parte(pasta, chave):
    exigir(re.fullmatch("prd-parte-[a-f0-9]{64}", chave))
    doc = objeto(ler(pasta, chave+".json", 1000000))
    campos(doc, "base64")
    raw = dec(doc["base64"])
    exigir(0 < len(raw) <= 600000 and chave == "prd-parte-"+h(raw), "fragmento divergente")
    return raw


def juntar(pasta, nomes, limite):
    exigir(type(nomes) is list and 0 < len(nomes) <= (limite+599999)//600000)
    blocos = [parte(pasta, nome) for nome in nomes]
    exigir(all(len(b) == 600000 for b in blocos[:-1]))
    raw = b"".join(blocos)
    exigir(len(raw) <= limite)
    return raw


def baixar_local(pasta, chave):
    raw = ler(pasta, chave+".json", 1000000)
    doc = objeto(raw)
    if "fragmentos" in doc:
        campos(doc, "fragmentos sha256")
        raw = juntar(pasta, ["prd-parte-"+s for s in doc["fragmentos"]], 128*600000)
        exigir(len(raw) > 1000000 and h(raw) == doc["sha256"], "reconstrução divergente")
        doc = objeto(raw)
    return raw, doc


class Confianca:
    def __init__(self, pasta, pin):
        self.pasta = pasta
        arquivo = ler(pasta, "catalogo.json")
        exigir(h(arquivo) == pin, "catálogo externo divergente")
        c = objeto(arquivo)
        campos(c, "politica seguranca governanca revogacoes observado resultados")
        self.resultados = c["resultados"]
        exigir(type(self.resultados) is dict and set(self.resultados) <= set(DATAS))
        self.agora = data(c["observado"])
        exigir(self.agora <= datetime.now(UTC), "observação futura")
        self.revogacoes = {}
        for digest, instante in c["revogacoes"].items():
            exigir(hexadec(digest).hex() == digest and data(instante) <= self.agora)
            self.revogacoes[digest] = data(instante)
        raw = ler(pasta, "politica.json")
        exigir(h(raw) == c["politica"], "versão da política")
        for papel in ("seguranca", "governanca"):
            chave = ed25519.Ed25519PublicKey.from_public_bytes(hexadec(c[papel]))
            chave.verify(ler(pasta, papel+".sig", 64), DOMINIO+raw)
        p = self.p = objeto(raw)
        campos(p, "inicio fim chaves repositorio testemunha nist eat delegacao")
        exigir(p["repositorio"] == REPO and re.fullmatch("[a-z0-9-]+(?:[.][a-z0-9-]+)+", p["testemunha"])
               and p["testemunha"] != "dstudium.com"
               and not p["testemunha"].endswith((".dstudium.com", ".local", ".test", ".invalid", ".localhost")))
        exigir(len(p["chaves"]) == 4 and len(set(map(hexadec, [
            *p["chaves"], c["seguranca"], c["governanca"]]))) == 6, "papéis sobrepostos")
        self.material(p["delegacao"])
        self.usados = set()
        anterior = None
        for e in p["nist"]:
            campos(e, "cadeia inicio fim certificateId autorizacao")
            a, b = data(e["inicio"]), data(e["fim"])
            exigir(e["cadeia"] == 2 and a < b and (anterior is None or anterior <= a)
                   and hexadec(e["certificateId"], 64).hex() == e["certificateId"], "rotação NIST")
            self.material(e["autorizacao"])
            anterior = b

    def material(self, digest):
        exigir(hexadec(digest).hex() == digest)
        raw = ler(self.pasta, digest)
        exigir(h(raw) == digest, "material externo divergente")
        return raw

    def vigente(self, t):
        exigir(data(self.p["inicio"]) <= t < data(self.p["fim"]) and t <= self.agora,
               "fora da janela de confiança")

    def assinatura(self, papel, uso, doc, assinatura):
        pk = hexadec(self.p["chaves"][PAPEIS.index(papel)])
        msg = canon(dict(ambiente="prd", finalidade=uso, dados=doc))
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(dec(assinatura), msg)

    def autorizar(self, prova, acao, alvo, t, ate=None):
        campos(prova, "dados operador custodiante")
        a = prova["dados"]
        campos(a, "inicio expira nonce indice repositorio acao"+(" documentos" if acao == "emitir" else ""))
        exigir((a["acao"], a["repositorio"], a["indice"]) == (acao, REPO, alvo), "escopo")
        self.vigente(t)
        limite = ate or t
        exigir(data(a["inicio"]) <= t <= limite < data(a["expira"]) <= data(a["inicio"])+15*MINUTO,
               "autorização vencida")
        nonce = dec(a["nonce"])
        exigir(len(nonce) == 32 and nonce not in self.usados, "replay")
        self.usados.add(nonce)
        exigir(h(nonce) not in self.revogacoes or self.revogacoes[h(nonce)] > limite, "revogação")
        for papel in PAPEIS[:2]:
            self.assinatura(papel, "autorizar", a, prova[papel])


def manifestos():
    m = {}
    itens = []
    for numero, t in DATAS.items():
        ms = int(data(t).timestamp())*1000
        m[numero] = canon(dict(id=numero, instante_utc=t, ambiente="prd", lote_id="0002",
            schema="DSTUDIUM-MANIFESTO-operacional-v1", metodo="DSTUDIUM-NIST-v1",
            algoritmo="SHA-512", fonte=BASE+"pulse/time/", cadeia=2, pulso_ms=ms,
            anterior_ms=ms-60000, periodo_ms=60000, quantidade=5, universo=100000,
            digitos=5, repeticoes=True, limiar=4294900000, candidatos=1024))
        itens.append(dict(id=numero, instante_utc=t, sha256=h(m[numero]), sha512=sha512(m[numero]).hexdigest()))
    return m, canon(dict(schema="DSTUDIUM-LOTE-BRY-v1", ambiente="prd", lote_id="0002", itens=itens))


def reproduzir(m, saida):
    exigir(m and len(saida) == 64)
    x = sha512(m).digest()
    z = sha512(x+saida).digest()
    v = sha512(bytes(1)+z).digest()
    trilha, numeros = [], []
    for i in range(1024):
        n = int.from_bytes(sha512(b"\1"+v+i.to_bytes(8, "big")).digest()[:4], "big")
        posicao = None
        if n < 4294900000:
            posicao = f"{n % 100000:05d}"
            numeros.append(posicao)
        trilha.append([n, posicao])
        if len(numeros) == 5:
            return dict(h=x.hex(), z=z.hex(), v=v.hex(), trilha=trilha, numeros=numeros)
    raise ValueError("candidatos esgotados")


def cadeia(raiz, cas, listas, folha, t, finalidade=None, token=None):
    """OpenSSL recebe somente arquivos locais com nomes constantes."""
    exe = shutil.which("openssl")
    exigir(exe and Path(exe).is_absolute(), "OpenSSL ausente")
    exigir(not folha.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
           folha.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature)
    ancora, = x509.load_pem_x509_certificates(raiz)
    exigir(ancora.subject == ancora.issuer and ancora != folha)
    instante = str(int(t.timestamp()))
    with TemporaryDirectory() as tmp:
        pasta = Path(tmp)
        arquivos = dict(raiz=ancora.public_bytes(PEM), cas=cas, listas=listas, folha=folha.public_bytes(PEM))
        if token:
            arquivos["pedido"], arquivos["resposta"] = token
        for nome, raw in arquivos.items():
            (pasta/nome).write_bytes(raw)

        def executar(*args):
            subprocess.run([exe, *args], cwd=tmp, check=True, timeout=20,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        opcoes = ["-purpose", finalidade] if finalidade else ["-x509_strict"]
        if finalidade == "sslserver":
            opcoes += ["-verify_hostname", "engine.beacon.nist.gov"]
        executar("verify", "-trusted", "raiz", "-untrusted", "cas", "-attime", instante,
                 "-check_ss_sig", "-CRLfile", "listas", "-crl_check_all", *opcoes, "folha")
        if token:
            executar("ts", "-verify", "-queryfile", "pedido", "-in", "resposta",
                     "-CAfile", "raiz", "-untrusted", "cas", "-attime", instante)


def verificar_alvara(trust, info, act, t):
    e = trust.p["eat"]
    campos(e, "act sas sct atributo vinculo revogacao")
    exigir(e["act"] == ACT)
    trust.material(e["vinculo"])
    trust.material(e["revogacao"])
    ext, = [x for x in info["extensions"] if x["extn_id"].dotted == ALVARA]
    raw = ext["extn_value"].contents
    exigir(raw == trust.material(e["atributo"]), "alvará não aprovado")
    ac = cms.AttributeCertificateV2.load(raw, strict=True)
    a = ac["ac_info"]
    exigir(ac.dump(force=True) == raw and a["version"].native == "v2"
           and a["signature"].dump() == ac["signature_algorithm"].dump()
           and a["signature"]["algorithm"].native == "sha256_rsa" and len(a["attributes"]) > 0)
    periodo = a["att_cert_validity_period"].native
    exigir(periodo["not_before_time"] <= t-MARGEM and t+MARGEM <= periodo["not_after_time"])

    def certificado(papel):
        reg = e[papel]
        campos(reg, "folha raiz intermediarias listas")
        folha, = x509.load_pem_x509_certificates(trust.material(reg["folha"]))
        cadeia(*(trust.material(reg[k]) for k in ("raiz", "intermediarias", "listas")), folha, t)
        return folha

    sas, sct = certificado("sas"), certificado("sct")
    exigir(len({sas.subject, sct.subject, act.subject}) == 3)
    key = sas.public_key()
    exigir(isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048)
    key.verify(ac["signature"].native, a.dump(), padding.PKCS1v15(), hashes.SHA256())
    issuer = a["issuer"]
    exigir(issuer.name == "v2_form" and issuer.chosen["base_certificate_id"].native is None
           and issuer.chosen["object_digest_info"].native is None)
    nome, = issuer.chosen["issuer_name"]
    exigir(nome.name == "directory_name" and nome.chosen == ax.Certificate.load(sas.public_bytes(DER)).subject)
    titular = a["holder"]
    base = titular["base_certificate_id"]
    exigir(titular["entity_name"].native is None and titular["object_digest_info"].native is None
           and base["serial"].native == sct.serial_number and base["issuer_uid"].native is None)
    nome, = base["issuer"]
    exigir(nome.name == "directory_name" and nome.chosen == ax.Certificate.load(sct.public_bytes(DER)).issuer)


def carimbo(trust, pacote, indice):
    q, r = dec(pacote["tsq"]), dec(pacote["tsr"])
    exigir(0 < len(q) <= 4096 and 0 < len(r) <= 1048576)
    req = tsp.TimeStampReq.load(q, strict=True)
    resp = tsp.TimeStampResp.load(r, strict=True)
    exigir(req.dump(force=True) == q and resp.dump(force=True) == r)
    exigir(req["cert_req"].native is True and req["extensions"].native is None
           and req["req_policy"].native == OID and req["nonce"].native > 0)
    exigir(resp["status"]["status"].native == "granted" and resp["status"]["fail_info"].native is None)
    token = resp["time_stamp_token"]
    exigir(token["content_type"].native == "signed_data")
    signed = token["content"]
    enc = signed["encap_content_info"]
    exigir(enc["content_type"].native == "tst_info")
    info = enc["content"].parsed
    exigir(info["nonce"].native == req["nonce"].native and info["policy"].native == OID)
    for obj in (req, info):
        marca = obj["message_imprint"]
        exigir(obj["version"].native == "v1" and marca["hash_algorithm"]["algorithm"].native == "sha256"
               and marca["hashed_message"].native == sha256(indice).digest(), "impressão do índice")
    precisao = info["accuracy"].native
    exigir(precisao["millis"] == 500 and not precisao["seconds"] and not precisao["micros"])
    t = info["gen_time"].native
    trust.vigente(t)
    exigir(data(pacote["inicio"])-MARGEM <= t <= data(pacote["fim"])+MARGEM)
    signer, = signed["signer_infos"]
    sid = signer["sid"]
    exigir(sid.name == "issuer_and_serial_number"
           and signer["digest_algorithm"]["algorithm"].native in {"sha256", "sha384", "sha512"})
    c, = [v.chosen for v in signed["certificates"] if v.name == "certificate"
          and v.chosen.issuer == sid.chosen["issuer"] and v.chosen.serial_number == sid.chosen["serial_number"].native]
    act = x509.load_der_x509_certificate(c.dump())
    eku = act.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    exigir(h(c.dump()) == ACT and eku.critical and list(eku.value) == [x509.ExtendedKeyUsageOID.TIME_STAMPING])
    raiz, = x509.load_pem_x509_certificates(ler(trust.pasta, "icp.pem"))
    exigir(h(raiz.public_bytes(DER)) == ICP)
    cas = [x509.load_der_x509_certificate(dec(s)) for s in pacote["intermediarias"]]
    listas = [x509.load_der_x509_crl(dec(s)) for s in pacote["lcrs"]]
    por_nome = {cert.subject: cert for cert in [raiz, *cas]}
    exigir(len(cas) == 2 and len(listas) == len(por_nome) == 3 and {l.issuer for l in listas} == set(por_nome))
    for crl in listas:
        exigir(crl.last_update_utc <= t < crl.next_update_utc and
               crl.is_signature_valid(por_nome[crl.issuer].public_key()), "LCR inválida")
    cadeia(raiz.public_bytes(PEM), b"".join(c.public_bytes(PEM) for c in cas),
           b"".join(l.public_bytes(PEM) for l in listas), act, t, "timestampsign", (q, r))
    verificar_alvara(trust, info, act, t)
    return t+MARGEM


def mensagem_pulso(p):
    """Codificação binária do Beacon 2.0, inclusive comprimentos em big endian."""
    def inteiro(x, n=4):
        exigir(type(x) is int)
        return x.to_bytes(n, "big")

    def var(raw):
        return inteiro(len(raw))+raw

    def bloco(s):
        return var(hexadec(s, 64))

    e = p["external"]
    return b"".join([var(p["uri"].encode()), var(p["version"].encode()), inteiro(p["cipherSuite"]),
                     inteiro(p["period"]), bloco(p["certificateId"]), inteiro(p["chainIndex"], 8),
                     inteiro(p["pulseIndex"], 8), var(p["timeStamp"].encode()), bloco(p["localRandomValue"]),
                     bloco(e["sourceId"]), inteiro(e["statusCode"]), bloco(e["value"]),
                     *(bloco(v["value"]) for v in p["listValues"]), bloco(p["precommitmentValue"]),
                     inteiro(p["statusCode"])])


def beacon(trust, raws, pki, nominal):
    exigir(len(raws) == 2 and h(pki["root.pem"]) == NIST)
    folhas = x509.load_pem_x509_certificates(pki["folha.pem"])
    mapa = {c.fingerprint(hashes.SHA512()).hex(): c for c in folhas}
    exigir(1 <= len(mapa) == len(folhas) <= 2)
    usadas = set()
    anterior = None
    uri = BASE+"chain/2/pulse/"
    for t, raw in zip((nominal-MINUTO, nominal), raws):
        exigir(0 < len(raw) <= 65536)
        trust.vigente(t)
        doc = objeto(raw, externo=True)
        campos(doc, "pulse")
        p = doc["pulse"]
        campos(p, "uri version cipherSuite period certificateId chainIndex pulseIndex timeStamp "
               "localRandomValue external listValues precommitmentValue statusCode signatureValue outputValue")
        i = p["pulseIndex"]
        exigir(type(i) is int and i >= 2 and p["uri"] == uri+str(i) and p["version"] == "2.0"
               and p["chainIndex"] == 2 and p["period"] == 60000 and p["cipherSuite"] == p["statusCode"] == 0
               and p["timeStamp"] == t.strftime("%Y-%m-%dT%H:%M:00.000Z"), "pulso nominal")
        campos(p["external"], "sourceId statusCode value")
        exigir(p["external"]["statusCode"] == 0)
        links = p["listValues"]
        exigir([v["type"] for v in links] == ["previous", "hour", "day", "month", "year"])
        for v in links:
            campos(v, "type uri value")
            exigir(re.fullmatch(re.escape(uri)+"[1-9][0-9]*", v["uri"]))
        exigir(links[0]["uri"] == uri+str(i-1))
        if anterior:
            exigir(anterior["pulseIndex"] == i-1 and hexadec(links[0]["value"], 64) == saida
                   and sha512(hexadec(p["localRandomValue"], 64)).digest() ==
                   hexadec(anterior["precommitmentValue"], 64), "encadeamento")
        cid = hexadec(p["certificateId"], 64).hex()
        exigir(any(e["certificateId"] == cid and data(e["inicio"]) <= t < data(e["fim"])
                   for e in trust.p["nist"]), "chave sem autorização NIST")
        cert = mapa[cid]
        usadas.add(cid)
        pk = cert.public_key()
        exigir(isinstance(pk, rsa.RSAPublicKey) and pk.key_size == 4096 and
               cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == "engine.beacon.nist.gov")
        cadeia(pki["root.pem"], pki["ca.pem"], pki["listas.pem"], cert, t, "sslserver")
        msg, sig = mensagem_pulso(p), hexadec(p["signatureValue"], 512)
        pk.verify(sig, msg, padding.PKCS1v15(), hashes.SHA512())
        saida = sha512(msg+sig).digest()
        exigir(saida == hexadec(p["outputValue"], 64), "saída NIST")
        anterior = p
    exigir(usadas == set(mapa))
    return saida


def compromisso(trust, pasta):
    raw, pacote = baixar_local(pasta, LOTE)
    campos(pacote, "ambiente indice manifestos emissao tsq tsr inicio fim intermediarias lcrs")
    m, indice = manifestos()
    exigir(pacote["ambiente"] == "prd" and dec(pacote["indice"]) == indice and
           {k: dec(v) for k, v in pacote["manifestos"].items()} == m, "manifestos ou índice")
    inicio, fim = data(pacote["inicio"]), data(pacote["fim"])
    corte = data(DATAS["0002"])-timedelta(hours=26)
    exigir(data("2026-12-20T02:00:00Z") < inicio <= fim < corte, "janela do lote")
    trust.autorizar(pacote["emissao"], "emitir", h(indice), inicio)
    docs = pacote["emissao"]["dados"]["documentos"]
    exigir(set(docs) == set(m))
    for numero in m:
        trust.assinatura("auditor", "confirmar-data",
                         dict(id=numero, instante=DATAS[numero], manifesto=h(m[numero])), docs[numero])
    superior = carimbo(trust, pacote, indice)
    recibo_raw, recibo = baixar_local(pasta, "prd-recibo-0002")
    campos(recibo, "dados assinatura divulgacao")
    d, prova = recibo["dados"], recibo["divulgacao"]
    campos(d, "utc erro_ms desafio caminho repositorio sha256")
    campos(prova, "instante autorizacao")
    trust.assinatura("testemunha", "anterioridade", d, recibo["assinatura"])
    exigir(d["repositorio"] == REPO and d["caminho"] == f"/repos/{REPO}/contents/evidencias/{LOTE}.json"
           and d["sha256"] == h(raw) and len(dec(d["desafio"])) == 32)
    exigir(type(d["erro_ms"]) is int and 0 <= d["erro_ms"] <= 60000)
    erro = timedelta(milliseconds=d["erro_ms"])
    visto, instante = data(d["utc"]), data(prova["instante"])
    exigir(superior <= instante <= visto and superior <= visto-erro and visto+erro < corte, "anterioridade")
    trust.vigente(visto)
    trust.autorizar(prova["autorizacao"], "divulgar", h(raw), instante, visto)
    return m, h(raw), h(recibo_raw), recibo


def auditar(pasta, numero, externa, pin):
    exigir(numero in DATAS and pasta.resolve() != externa.resolve())
    trust = Confianca(externa, pin)
    m, lote, hash_recibo, recibo = compromisso(trust, pasta)
    raw, r = baixar_local(pasta, "prd-resultado-"+numero)
    exigir(trust.resultados.get(numero) == h(raw), "resultado não autenticado pelo catálogo")
    campos(r, "ambiente id compromisso autorizacao recibo pulsos pki partes liberacao calculo")
    exigir(r["id"] == numero and r["ambiente"] == "prd" and canon(r["recibo"]) == canon(recibo)
           and r["compromisso"] == dict(chave=LOTE, sha256=lote), "resultado de outro compromisso")
    campos(r["partes"], "ca.pem folha.pem listas.pem root.pem")
    pki = {k: juntar(pasta, refs, 32*1024*1024) for k, refs in r["partes"].items()}
    exigir(r["pki"] == {k: h(b) for k, b in pki.items()}, "hash PKI")
    pulsos = list(map(dec, r["pulsos"]))
    fonte = dict(id=numero, lote=lote, recibo=hash_recibo, pulsos=list(map(h, pulsos)), pki=r["pki"])
    trust.assinatura("auditor", "validar-fonte", fonte, r["liberacao"])
    prova = r["autorizacao"]
    campos(prova, "autorizacao instante")
    nominal, executado = data(DATAS[numero]), data(prova["instante"])
    exigir(nominal <= executado)
    trust.autorizar(prova["autorizacao"], "executar", h(canon(fonte)), executado)
    calculo = reproduzir(m[numero], beacon(trust, pulsos, pki, nominal))
    exigir(canon(calculo) == canon(r["calculo"]), "cálculo divergente")
    return dict(id=numero, lote_sha256=lote, recibo_sha256=hash_recibo, resultado_sha256=h(raw),
                manifesto_sha256=h(m[numero]), testemunho=recibo["dados"]["utc"],
                numeros=calculo["numeros"], catalogo_sha256=pin)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidencias", type=Path)
    cli.add_argument("numero", choices=list(DATAS))
    cli.add_argument("confianca", type=Path)
    cli.add_argument("sha256_catalogo")
    args = cli.parse_args()
    try:
        resultado = auditar(args.evidencias, args.numero, args.confianca, args.sha256_catalogo)
    except Exception as erro:
        sys.exit(f"Auditoria inconclusiva ou recusada ({type(erro).__name__}).")
    print(json.dumps(resultado, sort_keys=True))
