"""Verificador local de integridade de uma demonstração DSTUDIUM."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
IDS = tuple(f"DEMO-{i:03d}" for i in range(1, 4))
NAMES = tuple(f"manifesto-{i}.json" for i in IDS)
PAYLOAD = tuple(sorted((*NAMES, "lote-demo.json", "README.md", "verificar.py")))
CHECKSUMS = {"sha256": "SHA256SUMS", "sha512": "SHA512SUMS"}
FILES = set(PAYLOAD) | set(CHECKSUMS.values())


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(raw, alg):
    return hashlib.new(alg, raw).hexdigest()


def verify(root):
    require({p.name for p in root.iterdir()} == FILES, "Inventário divergente")
    require(all((root / f).is_file() and not (root / f).is_symlink()
                for f in FILES), "Arquivo inválido")
    raw = {f: (root / f).read_bytes() for f in FILES}
    for alg, filename in CHECKSUMS.items():
        expected = "".join(f"{digest(raw[f], alg)}  {f}\n" for f in PAYLOAD)
        require(raw[filename] == expected.encode("ascii"), f"{alg}: divergência")
    members = []
    for item_id, filename in zip(IDS, NAMES):
        obj = {"schema": "DSTUDIUM-EVIDENCIAS-DEMO-v1", "ambiente": "demonstrativo",
               "id": item_id, "validade_operacional": False, "dados": "ficticios"}
        require(raw[filename] == canonical(obj), f"Manifesto divergente: {filename}")
        members.append({"id": item_id, "arquivo": filename,
                        **{alg: digest(raw[filename], alg) for alg in CHECKSUMS}})
    index = {"schema": "DSTUDIUM-EVIDENCIAS-DEMO-LOTE-v1",
             "id": "DEMO-LOTE-001", "ambiente": "demonstrativo",
             "validade_operacional": False, "membros": members}
    require(raw["lote-demo.json"] == canonical(index), "Índice divergente")
    return len(members)


if __name__ == "__main__":
    try:
        count = verify(ROOT)
        print(f"OK: {count} manifestos fictícios e índice íntegros; sem validade operacional.")
    except (OSError, ValueError) as exc:
        print(f"FALHA: {exc}", file=sys.stderr)
        sys.exit(1)
