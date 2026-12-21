"""Somente laboratório. Todas as chaves são efêmeras e as pastas descartáveis."""
from base64 import b64encode
from datetime import datetime, timedelta
from hashlib import sha256, sha512
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from asn1crypto import cms, core, tsp, x509 as ax
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

import verificar as v

INICIO = "2026-12-19T00:00:00Z"
FIM = "2027-02-01T00:00:00Z"
T = v.data("2026-12-21T14:00:00Z")
N = v.data(v.DATAS["0002"])
SEG = timedelta(seconds=1)


class Relogio(datetime):
    @classmethod
    def now(cls, tz=None):
        return v.data("2027-01-01T00:00:00Z")


def b64(b):
    return b64encode(b).decode()


def cert(nome, pai=None, ca=False, bits=2048, fim=FIM):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    dn = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, nome)])
    assinatura = pai[1] if pai else key
    c = (x509.CertificateBuilder().subject_name(dn).issuer_name(pai[0].subject if pai else dn)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(v.data(INICIO)).not_valid_after(v.data(fim))
         .add_extension(x509.BasicConstraints(ca, None), True)
         .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(assinatura.public_key()), False))
    if nome == "engine.beacon.nist.gov":
        c = c.add_extension(x509.SubjectAlternativeName([x509.DNSName(nome)]), False)
        c = c.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False)
    if nome == "ACT TESTE":
        c = c.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING]), True)
    return c.sign(assinatura, hashes.SHA256()), key


def crl(par):
    return (x509.CertificateRevocationListBuilder().issuer_name(par[0].subject)
            .last_update(v.data(INICIO)).next_update(v.data(FIM)).sign(par[1], hashes.SHA256()))


def alvara(sas, sct):
    def nomes(nome):
        return [ax.GeneralName(name="directory_name", value=nome)]
    alg = dict(algorithm="sha256_rsa")
    a = cms.AttributeCertificateInfoV2(dict(
        version="v2", serial_number=3, signature=alg,
        issuer=dict(v2_form=dict(issuer_name=nomes(ax.Certificate.load(sas[0].public_bytes(v.DER)).subject))),
        holder=dict(base_certificate_id=dict(serial=sct[0].serial_number,
            issuer=nomes(ax.Certificate.load(sct[0].public_bytes(v.DER)).issuer))),
        attributes=[dict(type="1.3.6.1.4.1.44588.100.4.1.3", values=[core.Integer(500000000)])],
        att_cert_validity_period=dict(not_before_time=T-60*SEG, not_after_time=T+60*SEG)))
    sig = sas[1].sign(a.dump(), padding.PKCS1v15(), hashes.SHA256())
    return cms.AttributeCertificateV2(dict(ac_info=a, signature_algorithm=alg, signature=sig)).dump()


def selar(act, der, indice, pedido=None, *, critica=False, extras=(), tipo="signing_certificate_v2"):
    c = ax.Certificate.load(act[0].public_bytes(v.DER))
    algoritmo = dict(algorithm="sha256")
    marca = dict(hash_algorithm=algoritmo, hashed_message=sha256(indice).digest())
    req = tsp.TimeStampReq(dict(version="v1", message_imprint=marca, req_policy=v.OID, nonce=565, cert_req=True))
    if pedido is not None:
        req = tsp.TimeStampReq.load(pedido, strict=True)
    info = tsp.TSTInfo(dict(version="v1", message_imprint=marca, nonce=req["nonce"].native, policy=v.OID,
        gen_time=T, serial_number=66, accuracy=dict(millis=500),
        extensions=None if der is None else [dict(extn_id="1.3.6.1.4.1.44588.100.4.2.1",
                                                 critical=critica, extn_value=der)]))
    import hashlib
    h = "sha256" if tipo == "signing_certificate_v2" else "sha1"
    refs = [dict(cert_hash=hashlib.new(h, valor).digest()) for valor in (c.dump(), *extras)]
    attrs = cms.CMSAttributes([
        dict(type="content_type", values=["tst_info"]),
        dict(type="message_digest", values=[sha256(info.dump()).digest()]),
        dict(type=tipo, values=[dict(certs=refs)])])
    signer = dict(version="v1", digest_algorithm=algoritmo, signed_attrs=attrs,
        sid=dict(issuer_and_serial_number=dict(issuer=c.issuer, serial_number=c.serial_number)),
        signature_algorithm=dict(algorithm="rsassa_pkcs1v15"),
        signature=act[1].sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256()))
    content = dict(version="v3", certificates=[c], digest_algorithms=[algoritmo],
                   encap_content_info=dict(content_type="tst_info", content=info), signer_infos=[signer])
    r = tsp.TimeStampResp(dict(status=dict(status="granted"),
        time_stamp_token=dict(content_type="signed_data", content=content)))
    return b64(req.dump()), b64(r.dump())


def pulso(par, i, anterior, nominal=N):
    url = v.BASE+"chain/2/pulse/"
    vazio = bytes(64).hex()
    d = dict(uri=url+str(i), version="2.0", cipherSuite=0, period=60000, chainIndex=2, pulseIndex=i,
        timeStamp=(nominal if anterior else nominal-v.MINUTO).strftime("%Y-%m-%dT%H:%M:00.000Z"),
        certificateId=par[0].fingerprint(hashes.SHA512()).hex(),
        localRandomValue=vazio, external=dict(sourceId=vazio, statusCode=0, value=vazio),
        listValues=[dict(type=k, uri=url+str(i-1), value=anterior or vazio)
                    for k in ("previous", "hour", "day", "month", "year")],
        precommitmentValue=sha512(bytes(64)).hexdigest(), statusCode=0)
    msg = v.mensagem_pulso(d)
    sig = par[1].sign(msg, padding.PKCS1v15(), hashes.SHA512())
    d.update(signatureValue=sig.hex(), outputValue=sha512(msg+sig).hexdigest())
    return v.canon(dict(pulse=d)), d["outputValue"]


def montar(ev, ext, executar=None, *, github=False):
    def material(b):
        (ext/v.h(b)).write_bytes(b)
        return v.h(b)

    raiz = cert("RAIZ TESTE", ca=True)
    a = cert("CA TESTE", raiz, True)
    b = cert("SUB TESTE", a, True)
    act = cert("ACT TESTE", b)
    nist = cert("engine.beacon.nist.gov", b, bits=4096)
    listas = list(map(crl, [raiz, a, b]))
    root = raiz[0].public_bytes(v.PEM)
    (ext/"icp.pem").write_bytes(root)
    cas = [a[0], b[0]]
    pki = {"ca.pem": b"".join(x.public_bytes(v.PEM) for x in cas),
           "listas.pem": b"".join(x.public_bytes(v.PEM) for x in listas), "root.pem": root,
           "folha.pem": nist[0].public_bytes(v.PEM)}

    der = None
    marca = material(b"SINTETICO SEM VALIDADE")
    papeis = [p for p in v.PAPEIS if not github or p != "testemunha"]
    chaves = {k: ed25519.Ed25519PrivateKey.generate() for k in [*papeis, *(("politica",) if github else ("seguranca", "governanca"))]}

    def pub(k):
        return chaves[k].public_key().public_bytes_raw().hex()

    politica = v.canon(dict(inicio=INICIO, fim=FIM, repositorio=v.REPO,
        chaves=list(map(pub, papeis)),
        **(dict(registro="github-bry-v1", assinatura="ed25519-unica-v1") if github else
           dict(testemunha="testemunha.example.org", delegacao=marca)),
        nist=[dict(inicio=INICIO, fim=FIM, cadeia=2, autorizacao=marca,
                   certificateId=nist[0].fingerprint(hashes.SHA512()).hex())]))
    (ext/"politica.json").write_bytes(politica)
    if github:
        (ext/"politica.sig").write_bytes(chaves["politica"].sign(v.DOMINIO_UNICO+politica))
    else:
        for k in ("seguranca", "governanca"):
            (ext/(k+".sig")).write_bytes(chaves[k].sign(v.DOMINIO+politica))

    def assinar(papel, finalidade, dados):
        return b64(chaves[papel].sign(v.canon(dict(ambiente="prd", finalidade=finalidade, dados=dados))))

    def autorizar(acao, alvo, t, **extras):
        d = dict(acao=acao, indice=alvo, repositorio=v.REPO, inicio=t.isoformat(),
                 expira=(t+45*SEG).isoformat(), nonce=b64(sha256(acao.encode()).digest()), **extras)
        return dict(dados=d, operador=assinar("operador", "autorizar", d),
                    custodiante=assinar("custodiante", "autorizar", d))

    if executar is not None:
        return executar(chaves, politica, act, der, cas, listas, nist, pki, assinar)
    m, indice = v.manifestos()
    docs = {k: assinar("auditor", "programar-extracao", dict(id=k, instante=v.DATAS[k], manifesto=v.h(x)))
            for k, x in m.items()}
    q, r = selar(act, der, indice)
    lote = v.canon(dict(ambiente="prd", indice=b64(indice), manifestos={k:b64(x) for k,x in m.items()},
        emissao=autorizar("emitir", v.h(indice), T-SEG, documentos=docs), tsq=q, tsr=r,
        inicio=(T-SEG).isoformat(), fim=(T+SEG).isoformat(),
        intermediarias=[b64(c.public_bytes(v.DER)) for c in cas], lcrs=[b64(l.public_bytes(v.DER)) for l in listas]))
    (ev/"prd-lote-0002.json").write_bytes(lote)
    d = dict(utc=(T+3*SEG).isoformat(), erro_ms=50, desafio=b64(bytes(32)), repositorio=v.REPO,
             sha256=v.h(lote), caminho=f"/repos/{v.REPO}/contents/evidencias/prd-lote-0002.json")
    recibo = dict(dados=d, assinatura=assinar("testemunha", "anterioridade", d),
        divulgacao=dict(instante=(T+2*SEG).isoformat(), autorizacao=autorizar("divulgar", v.h(lote), T+2*SEG)))
    (ev/"prd-recibo-0002.json").write_bytes(v.canon(recibo))
    p1, anterior = pulso(nist, 71, None)
    p2, saida = pulso(nist, 72, anterior)
    fonte = dict(id="0002", lote=v.h(lote), recibo=v.h(v.canon(recibo)), pulsos=list(map(v.h, [p1, p2])),
                 pki={k:v.h(x) for k,x in pki.items()})
    partes = {}
    for k, x in pki.items():
        ref = "prd-parte-"+v.h(x)
        (ev/(ref+".json")).write_bytes(v.canon(dict(base64=b64(x))))
        partes[k] = [ref]
    resultado = dict(id="0002", ambiente="prd", compromisso=dict(chave=v.LOTE, sha256=v.h(lote)),
        autorizacao=dict(manifesto=v.h(m["0002"]), instante=(N+SEG).isoformat()),
        recibo=recibo, pulsos=list(map(b64, [p1, p2])), pki=fonte["pki"], partes=partes,
        liberacao=docs["0002"], calculo=v.reproduzir(m["0002"], bytes.fromhex(saida)))
    (ev/"prd-resultado-0002.json").write_bytes(v.canon(resultado))
    catalogo = v.canon(dict(politica=v.h(politica), seguranca=pub("seguranca"), governanca=pub("governanca"),
                           revogacoes={}, observado="2026-12-24T00:00:00Z", resultados={"0002":v.h(v.canon(resultado))}))
    (ext/"catalogo.json").write_bytes(catalogo)
    return v.h(catalogo), dict(ACT=v.h(act[0].public_bytes(v.DER)), ICP=v.h(raiz[0].public_bytes(v.DER)), NIST=v.h(root),
                               datetime=Relogio)


class Auditoria(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raiz = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.ev, cls.ext = raiz/"ev", raiz/"externa"
        cls.ev.mkdir()
        cls.ext.mkdir()
        cls.pin, cls.ancoras = montar(cls.ev, cls.ext)

    def setUp(self):
        self.enterContext(patch.multiple(v, **self.ancoras))

    def auditar(self):
        return v.auditar(self.ev, "0002", self.ext, self.pin)

    def test_fluxo(self):
        self.assertEqual(len(self.auditar()["numeros"]), 5)
        with patch.object(v, "ICP", "00"*32), self.assertRaises(ValueError):
            self.auditar()

    def test_alteracoes(self):
        for nome, caminho in [
            ("prd-lote-0002", "tsq"), ("prd-lote-0002", "tsr"),
            ("prd-lote-0002", "manifestos.0005"), ("prd-lote-0002", "emissao.operador"),
            ("prd-recibo-0002", "assinatura"), ("prd-recibo-0002", "dados.desafio"),
            ("prd-resultado-0002", "autorizacao.manifesto"),
            ("prd-resultado-0002", "calculo.v"), ("prd-resultado-0002", "liberacao")]:
            with self.subTest(caminho=caminho):
                arquivo = self.ev/(nome+".json")
                original = arquivo.read_bytes()
                d = obj = v.objeto(original)
                *pais, chave = caminho.split(".")
                for k in pais:
                    obj = obj[k]
                s = obj[chave]
                obj[chave] = s[:8]+("A" if s[8] != "A" else "B")+s[9:]
                try:
                    arquivo.write_bytes(v.canon(d))
                    with self.assertRaises((ValueError, InvalidSignature)):
                        self.auditar()
                finally:
                    arquivo.write_bytes(original)

    def test_revogacao(self):
        c = v.Confianca(self.ext, self.pin)
        a = v.objeto((self.ev/"prd-lote-0002.json").read_bytes())["emissao"]
        c.revogacoes[v.h(v.dec(a["dados"]["nonce"]))] = T-SEG
        with self.assertRaisesRegex(ValueError, "revogação"):
            c.autorizar(a, "emitir", a["dados"]["indice"], T-SEG)
        with self.assertRaises(ValueError):
            v.Confianca(self.ext, "ff"*32)

    def test_fragmentacao(self):
        with TemporaryDirectory() as tmp:
            pasta = Path(tmp)
            corpo = v.canon(dict(texto="s"*1250000))
            hashes = []
            for i in range(0, len(corpo), 600000):
                b = corpo[i:i+600000]
                hashes.append(v.h(b))
                arq = pasta/("prd-parte-"+v.h(b)+".json")
                arq.write_bytes(v.canon(dict(base64=b64(b))))
            (pasta/"prd-lote-0002.json").write_bytes(v.canon(dict(fragmentos=hashes, sha256=v.h(corpo))))
            self.assertEqual(v.baixar_local(pasta, v.LOTE)[0], corpo)
            arq.write_bytes(v.canon(dict(base64="QQ==")))
            with self.assertRaises(ValueError):
                v.baixar_local(pasta, v.LOTE)

    def test_diferencial_referencia_js(self):
        m = v.manifestos()[0]["0002"]
        self.assertEqual(v.h(m), "3d38e6d33aadb2faed0941d6febe95839ca1e5e6c567b23ee5b08add4cf6eed5")
        self.assertEqual(v.reproduzir(m, bytes(range(64)))["numeros"],
                         ["45728", "23986", "70216", "17068", "04877"])

    def test_pulsos_e_lcr(self):
        trust = v.Confianca(self.ext, self.pin)
        r = v.objeto((self.ev/"prd-resultado-0002.json").read_bytes())
        pki = {k: v.juntar(self.ev, refs, 32*1024*1024) for k, refs in r["partes"].items()}
        par = list(map(v.dec, r["pulsos"]))
        with self.assertRaises(ValueError):
            v.beacon(trust, par[::-1], pki, N)
        for chave in ("signatureValue", "outputValue", "statusCode"):
            doc = v.objeto(par[1])
            s = doc["pulse"][chave]
            doc["pulse"][chave] = 6 if chave == "statusCode" else ("0" if s[0] != "0" else "1")+s[1:]
            with self.assertRaises((ValueError, InvalidSignature)):
                v.beacon(trust, [par[0], v.canon(doc)], pki, N)
        trust.p["nist"][0]["fim"] = N.isoformat()
        with self.assertRaisesRegex(ValueError, "sem autorização"):
            v.beacon(trust, par, pki, N)
        lote = v.objeto((self.ev/"prd-lote-0002.json").read_bytes())
        lote["lcrs"][0] = lote["lcrs"][1]
        with self.assertRaises(ValueError):
            v.carimbo(trust, lote, v.manifestos()[1])

    def test_limites_de_autorizacao(self):
        trust = v.Confianca(self.ext, self.pin)
        a = v.objeto((self.ev/"prd-lote-0002.json").read_bytes())["emissao"]
        alvo = a["dados"]["indice"]
        with self.assertRaisesRegex(ValueError, "vencida"):
            trust.autorizar(a, "emitir", alvo, v.data(a["dados"]["expira"]))
        trust.revogacoes[v.h(v.dec(a["dados"]["nonce"]))] = T+SEG
        trust.autorizar(a, "emitir", alvo, T-SEG)
        with self.assertRaisesRegex(ValueError, "replay"):
            trust.autorizar(a, "emitir", alvo, T-SEG)

    def test_instante_adulterado(self):
        arq = self.ev/"prd-resultado-0002.json"
        original = arq.read_bytes()
        r = v.objeto(original)
        r["autorizacao"]["instante"] = (N+8*SEG).isoformat()
        try:
            arq.write_bytes(v.canon(r))
            with self.assertRaisesRegex(ValueError, "resultado não autenticado"):
                self.auditar()
        finally:
            arq.write_bytes(original)

    def test_politica_unica(self):
        with TemporaryDirectory() as tmp:
            ext = Path(tmp)

            def conferir(chaves, politica, *_):
                pub = chaves["politica"].public_key().public_bytes_raw().hex()
                catalogo = v.canon(dict(politica=v.h(politica), politica_pub=pub,
                    revogacoes={}, observado="2026-12-24T00:00:00Z", resultados={}))
                (ext/"catalogo.json").write_bytes(catalogo)
                self.assertEqual(v.Confianca(ext, v.h(catalogo)).pub, pub)
                (ext/"politica.sig").write_bytes(chaves["operador"].sign(v.DOMINIO_UNICO+politica))
                with self.assertRaises(InvalidSignature):
                    v.Confianca(ext, v.h(catalogo))

            montar(ext, ext, conferir, github=True)
