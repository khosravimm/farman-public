#!/usr/bin/env python3
"""End-to-end signature test. Ephemeral test keys only; no credentials or signed artifact exported."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from release_common import EXPECTED, sha
from verify_release_artifacts import verify_release

def run(args, env=None):
    return subprocess.run([str(a) for a in args], env=env, check=True, capture_output=True, text=True).stdout.strip()

def keypair(signer, flag, private_name, public_name):
    rows = dict(line.split("=", 1) for line in run([signer, flag]).splitlines())
    return rows[private_name], rows[public_name]

def must_reject(root, ed, ec, label):
    try:
        verify_release(root, ed, ec, "0.13.3-farman.3")
    except (ValueError, OSError, AssertionError):
        print(label+" PASS")
        return
    raise AssertionError(label+" unexpectedly accepted")

def main(signer, draft):
    signer=Path(signer).resolve()
    draft=Path(draft).resolve()
    assert sha(draft/"SHA256SUMS")=="6345644610664a0f59c225bed56f969defbcdd02fb0f5e481ca743cfeab0d180"
    with tempfile.TemporaryDirectory(prefix="farman-test-sign-") as temp:
        p=Path(temp)
        root=p/"release"
        shutil.copytree(draft,root)
        priv,pub=keypair(signer,"-gen-key","RMM_SIGNING_KEY","RMM_UPDATE_PUBLIC_KEY")
        ecpriv,ecpub=keypair(signer,"-gen-key-p256","RMM_SIGNING_KEY_P256","RMM_MANIFEST_PUBLIC_KEY")
        ed_env=dict(os.environ,RMM_SIGNING_KEY=priv)
        ec_env=dict(os.environ,RMM_SIGNING_KEY_P256=ecpriv)
        assert run([signer,"-print-public-key"],ed_env)==pub
        assert run([signer,"-print-public-key-p256"],ec_env)==ecpub
        run([signer,*[root/n for n in sorted(EXPECTED)],root/"SHA256SUMS"],ed_env)
        run([signer,"-p256",root/"SHA256SUMS"],ec_env)
        def pem(name, data):
            der=p/(name+".der")
            key=p/(name+".pem")
            der.write_bytes(data)
            run(["openssl","pkey","-pubin","-inform","DER","-in",der,"-pubout","-out",key])
            return key
        ed=pem("ed",bytes.fromhex("302a300506032b6570032100")+base64.b64decode(pub,validate=True))
        ec=pem("ec",base64.b64decode(ecpub,validate=True))
        result=verify_release(root,ed,ec,"0.13.3-farman.3")
        print(json.dumps(result))
        # Independent negative tests: wrong Ed25519 key, modified payload, missing signature.
        _,wrong=keypair(signer,"-gen-key","RMM_SIGNING_KEY","RMM_UPDATE_PUBLIC_KEY")
        wrong_ed=pem("wrong",bytes.fromhex("302a300506032b6570032100")+base64.b64decode(wrong,validate=True))
        must_reject(root,wrong_ed,ec,"WRONG_KEY")
        binary=root/"rmm-agent-windows-amd64.exe"
        with binary.open("ab") as f: f.write(b"tamper")
        must_reject(root,ed,ec,"TAMPERED_PAYLOAD")
        shutil.copyfile(draft/binary.name,binary)
        sig=root/(binary.name+".sig")
        saved=sig.read_bytes()
        sig.unlink()
        must_reject(root,ed,ec,"MISSING_SIGNATURE")
        sig.write_bytes(saved)
        (root/"unexpected.exe").write_bytes(b"unexpected")
        must_reject(root,ed,ec,"UNMANIFESTED_PAYLOAD")
        (root/"unexpected.exe").unlink()
        verify_release(root,ed,ec,"0.13.3-farman.3")
    print("EPHEMERAL_SIGNING_PIPELINE_PASS; no signed payload uploaded")
if __name__=="__main__":
    main(*sys.argv[1:])
