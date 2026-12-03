#!/usr/bin/env python3
"""Verify official NIST ACVP FIPS 202 (SHA-3/SHAKE) and FIPS 203 (ML-KEM)
test vectors against Python hashlib / OpenSSL 3.5+/4.x and (when COAX_REPO is
provided) the zero-dependency Coax C11 implementation (`pqc_envelope.coax`).
"""
import ctypes as C
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ACVP_DIR = HERE / "acvp"


def load_acvp(name: str):
    gz = ACVP_DIR / f"{name}.json.gz"
    with gzip.open(gz, "rt", encoding="utf-8") as f:
        return json.load(f)


def verify_python_hashlib():
    total = 0
    for name, fn, fixed in [
        ("SHA3-256", lambda b, n: hashlib.sha3_256(b).digest(), 32),
        ("SHA3-512", lambda b, n: hashlib.sha3_512(b).digest(), 64),
        ("SHAKE-128", lambda b, n: hashlib.shake_128(b).digest(n), None),
        ("SHAKE-256", lambda b, n: hashlib.shake_256(b).digest(n), None),
    ]:
        doc = load_acvp(name)
        cnt = 0
        for tg in doc["testGroups"]:
            if tg.get("testType") not in ("AFT", "VOT"):
                continue
            for tc in tg["tests"]:
                if tc["len"] % 8 != 0:
                    continue
                out_bits = fixed * 8 if fixed else tc["outLen"]
                if out_bits % 8 != 0:
                    continue
                msg = bytes.fromhex(tc["msg"])[: tc["len"] // 8]
                want = bytes.fromhex(tc["md"])
                assert fn(msg, len(want)) == want, f"{name} tcId={tc['tcId']} failed"
                cnt += 1
        total += cnt
    print(f"PASS Python hashlib FIPS 202 ACVP baseline: {total} KATs")


def verify_coax(coax_repo: Path):
    coax_bin = coax_repo / "coax/bin/coax"
    src_coax = coax_repo / "coax/lib/crypto/pqc_envelope.coax"
    if not coax_bin.is_file() or not src_coax.is_file():
        raise RuntimeError(f"missing coax compiler or pqc_envelope.coax under {coax_repo}")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        c_src = td / "pqc.c"
        dylib = td / ("pqc.dylib" if sys.platform == "darwin" else "pqc.so")
        out = subprocess.run(
            [str(coax_bin), "c", str(src_coax), "--library", "--release"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        c_src.write_text(out.stdout)
        subprocess.run(
            ["cc", "-std=c11", "-O2", "-shared", "-fPIC", str(c_src), "-lm", "-o", str(dylib)],
            check=True, timeout=60,
        )
        lib = C.CDLL(str(dylib))

        class View(C.Structure):
            _fields_ = [("data", C.POINTER(C.c_uint8)), ("count", C.c_int64)]

        def mk(b: bytes):
            arr = (C.c_uint8 * max(1, len(b)))(*b) if b else (C.c_uint8 * 1)()
            return arr, View(C.cast(arr, C.POINTER(C.c_uint8)), len(b))

        def v(arr):
            return View(C.cast(arr, C.POINTER(C.c_uint8)), len(arr))

        for fn in ["sha3_256_bytes", "sha3_512_bytes", "shake128_bytes", "shake256_bytes"]:
            getattr(lib, fn).argtypes = [View, View]
            getattr(lib, fn).restype = C.c_bool
        for p in ["512", "768", "1024"]:
            getattr(lib, f"mlkem{p}_keygen_internal").argtypes = [View, View, View]
            getattr(lib, f"mlkem{p}_keygen_internal").restype = C.c_bool
            getattr(lib, f"mlkem{p}_encaps_internal").argtypes = [View, View, View, View]
            getattr(lib, f"mlkem{p}_encaps_internal").restype = C.c_bool
            getattr(lib, f"mlkem{p}_decaps_internal").argtypes = [View, View, View]
            getattr(lib, f"mlkem{p}_decaps_internal").restype = C.c_bool

        f202 = 0
        for name, fn_name, fixed in [
            ("SHA3-256", "sha3_256_bytes", 32),
            ("SHA3-512", "sha3_512_bytes", 64),
            ("SHAKE-128", "shake128_bytes", None),
            ("SHAKE-256", "shake256_bytes", None),
        ]:
            doc = load_acvp(name)
            fn = getattr(lib, fn_name)
            for tg in doc["testGroups"]:
                if tg.get("testType") not in ("AFT", "VOT"):
                    continue
                for tc in tg["tests"]:
                    if tc["len"] % 8 != 0:
                        continue
                    out_bits = fixed * 8 if fixed else tc["outLen"]
                    if out_bits % 8 != 0:
                        continue
                    msg = bytes.fromhex(tc["msg"])[: tc["len"] // 8]
                    want = bytes.fromhex(tc["md"])
                    _, mv = mk(msg)
                    out_arr = (C.c_uint8 * max(1, len(want)))()
                    ov = View(C.cast(out_arr, C.POINTER(C.c_uint8)), len(want))
                    assert fn(mv, ov) and bytes(out_arr[: len(want)]) == want
                    f202 += 1

        kg = load_acvp("ML-KEM-keyGen-FIPS203")
        kg_cnt = 0
        for tg in kg["testGroups"]:
            p = tg["parameterSet"].split("-")[-1]
            fn = getattr(lib, f"mlkem{p}_keygen_internal")
            for tc in tg["tests"]:
                _, sv = mk(bytes.fromhex(tc["d"]) + bytes.fromhex(tc["z"]))
                want_ek = bytes.fromhex(tc["ek"])
                want_dk = bytes.fromhex(tc["dk"])
                ek_arr = (C.c_uint8 * len(want_ek))()
                dk_arr = (C.c_uint8 * len(want_dk))()
                assert fn(sv, v(ek_arr), v(dk_arr))
                assert bytes(ek_arr) == want_ek and bytes(dk_arr) == want_dk
                kg_cnt += 1

        ed = load_acvp("ML-KEM-encapDecap-FIPS203")
        ed_cnt = 0
        for tg in ed["testGroups"]:
            p = tg["parameterSet"].split("-")[-1]
            func = tg["function"]
            enc_fn = getattr(lib, f"mlkem{p}_encaps_internal")
            dec_fn = getattr(lib, f"mlkem{p}_decaps_internal")
            ct_len = {"512": 768, "768": 1088, "1024": 1568}[p]
            for tc in tg["tests"]:
                if func == "encapsulation":
                    _, ekv = mk(bytes.fromhex(tc["ek"]))
                    _, mv = mk(bytes.fromhex(tc["m"]))
                    want_c = bytes.fromhex(tc["c"])
                    want_k = bytes.fromhex(tc["k"])
                    c_arr = (C.c_uint8 * len(want_c))()
                    k_arr = (C.c_uint8 * 32)()
                    assert enc_fn(ekv, mv, v(c_arr), v(k_arr))
                    assert bytes(c_arr) == want_c and bytes(k_arr) == want_k
                    _, dkv = mk(bytes.fromhex(tc["dk"]))
                    k2 = (C.c_uint8 * 32)()
                    assert dec_fn(dkv, v(c_arr), v(k2)) and bytes(k2) == want_k
                elif func == "decapsulation":
                    _, dkv = mk(bytes.fromhex(tc["dk"]))
                    _, cv = mk(bytes.fromhex(tc["c"]))
                    k_arr = (C.c_uint8 * 32)()
                    want_k = bytes.fromhex(tc["k"])
                    assert dec_fn(dkv, cv, v(k_arr)) and bytes(k_arr) == want_k
                elif func == "encapsulationKeyCheck":
                    _, ekv = mk(bytes.fromhex(tc["ek"]))
                    _, mv = mk(b"\x00" * 32)
                    c_arr = (C.c_uint8 * ct_len)()
                    k_arr = (C.c_uint8 * 32)()
                    assert enc_fn(ekv, mv, v(c_arr), v(k_arr)) == tc["testPassed"]
                elif func == "decapsulationKeyCheck":
                    _, dkv = mk(bytes.fromhex(tc["dk"]))
                    _, cv = mk(b"\x00" * ct_len)
                    k_arr = (C.c_uint8 * 32)()
                    assert dec_fn(dkv, cv, v(k_arr)) == tc["testPassed"]
                ed_cnt += 1
        print(f"PASS Coax C11 NIST ACVP: FIPS 202={f202} KATs, FIPS 203 KeyGen={kg_cnt}, EncapDecap/KeyCheck={ed_cnt}")


if __name__ == "__main__":
    verify_python_hashlib()
    coax_env = os.environ.get("COAX_REPO", "")
    if coax_env and Path(coax_env).is_dir():
        verify_coax(Path(coax_env))
