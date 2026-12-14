"""Synthetic assembly regression; no signing keys or actual binaries."""
import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
os.environ.setdefault("FARMAN_RELEASE_VERSION","0.13.3-farman.8")
import assemble_agent_release as a

COMMIT="a"*40
TREE="b"*40
SOURCE={"engineering_revision":"c"*40,"product_tree":TREE}
class AssemblyTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        cwd=Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir,cwd)
        self.addCleanup(patch.stopall)
        patch.dict(os.environ,{"GITHUB_SHA":COMMIT,"GITHUB_RUN_ID":"1"}).start()
        patch.object(a,"git",return_value=TREE).start()
        patch.object(a,"verify_lineage",return_value=SOURCE).start()
        p=self.root/"product"
        (p/"deploy/public").mkdir(parents=True)
        for n in a.META-{"SBOM.spdx.json"}:(p/"deploy/public"/n).write_text("synthetic installer")
        for n in ("LICENSE","THIRD_PARTY_NOTICES"):(p/n).write_text("fixture")
        self.downloaded=self.root/"downloaded"
        self.downloaded.mkdir()
        for platform in a.PLATFORMS:
            d=self.downloaded/("agent-platform-"+platform)
            d.mkdir()
            for n in a.EXPECTED:
                if "-"+platform+"-" in n:(d/n).write_text("synthetic "+n)
            for n,v in {"SOURCE-COMMIT":COMMIT,"PRODUCT-TREE":TREE,"VERSION":a.VERSION,"NATIVE-EXECUTION":platform+"/amd64","NATIVE-SIDECAR-VERSION":a.SIDECAR_VERSION}.items():(d/n).write_text(v)
            (d/"SHA256SUMS").write_text("".join(a.sha(f)+"  "+f.name+"\n" for f in sorted(d.iterdir())),encoding="ascii")
        # Reproduce the checked-out repository layout: release/ is tracked configuration.
        request_dir=self.root/"release"
        request_dir.mkdir()
        (request_dir/"agent-release.json").write_text(json.dumps({"version":a.VERSION}))
        self.release=self.root/"agent-release-payload"
    def build(self):
        a.assemble(self.downloaded,self.release)
        (self.release/"SBOM.spdx.json").write_text(json.dumps({"spdxVersion":"SPDX-2.3","packages":[{"name":"synthetic"}]}))
        a.finish(self.release)
    def test_complete(self):
        self.build()
        data=json.loads((self.release/"FARMAN-RELEASE.json").read_text())
        self.assertEqual(data["version"],a.VERSION)
        self.assertEqual(set(data["agent_versions"]),a.AGENTS)
        self.assertFalse(data["deployment_authorized"])
    def test_request_directory_collision(self):
        with self.assertRaisesRegex(ValueError,"release output path already exists"):
            a.assemble(self.downloaded,self.root/"release")
        self.assertTrue((self.root/"release"/"agent-release.json").is_file())
    def test_unexpected_platform(self):
        (self.downloaded/"unexpected").mkdir()
        with self.assertRaisesRegex(ValueError,"extra=.*unexpected"):
            a.assemble(self.downloaded,self.release)
    def test_missing_mac_bundle(self):
        d=self.downloaded/"agent-platform-darwin"
        next(d.glob("*.adhoc.app.tar.gz")).unlink()
        with self.assertRaises((ValueError,OSError)):a.assemble(self.downloaded,self.release)
    def test_tamper(self):
        self.build()
        (self.release/next(iter(a.AGENTS))).write_text("tampered")
        with self.assertRaises(ValueError):a.verify(self.release,COMMIT,TREE,"1",a.sha(self.release/"SHA256SUMS"))
    def test_wrong_version(self):
        d=self.downloaded/"agent-platform-linux"
        (d/"VERSION").write_text("0.0.0-farman.0")
        (d/"SHA256SUMS").write_text("".join(a.sha(f)+"  "+f.name+"\n" for f in sorted(d.iterdir()) if f.name!="SHA256SUMS"),encoding="ascii")
        with self.assertRaises(ValueError):a.assemble(self.downloaded,self.release)
if __name__=="__main__":unittest.main(verbosity=2)
