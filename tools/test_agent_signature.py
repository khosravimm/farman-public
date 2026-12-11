#!/usr/bin/env python3
"""Test the pinned native signature contract using throwaway keys only.
Never publish or enroll the candidate; never load production signing keys.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

def run(argv, env, expected=0):
    result = subprocess.run([str(a) for a in argv], env=env, capture_output=True, text=True, timeout=60)
    if (result.returncode == 0) != (expected == 0):
        raise RuntimeError("Unexpected exit status: " + str(result.returncode))
    return result.stdout

def main(signer, agent):
    signer, agent = Path(signer).resolve(), Path(agent).resolve()
    env = {k:v for k,v in os.environ.items() if not k.startswith("RMM_")}
    def keypair():
        values = dict(line.split("=",1) for line in run([signer, "-gen-key"], env).splitlines())
        return values["RMM_UPDATE_PUBLIC_KEY"], values["RMM_SIGNING_KEY"]
    public, private = keypair()
    other, _ = keypair()
    with tempfile.TemporaryDirectory(prefix="farman-signature-ci-") as d:
        d = Path(d)
        binary = d / agent.name
        shutil.copy2(agent, binary)
        run([signer, binary], {**env, "RMM_SIGNING_KEY": private})
        signature = Path(str(binary)+".sig")
        def verify(key, sig, expected=0):
            run([binary, "-update-verify", "strict", "-update-public-key", key,
                 "-verify-own-signature", sig], env, expected)
        verify(public, signature)
        print("VALID_SIGNATURE_PASS")
        verify(other, signature, 1)
        print("WRONG_KEY_REJECTED")
        verify(public, d / "missing.sig", 1)
        print("MISSING_SIGNATURE_REJECTED")
        tampered = d / "tampered.sig"
        tampered.write_text("invalid signature\n", encoding="ascii")
        verify(public, tampered, 1)
        print("MALFORMED_SIGNATURE_REJECTED")
        verify(other + "," + public, signature)
        print("OVERLAPPING_TRUST_SET_PASS")
    print("EPHEMERAL_SIGNING_CONTRACT_PASS (not a signed release)")

if __name__ == "__main__":
    main(*sys.argv[1:])
