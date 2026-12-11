"""Check skill package shape and contract coherence; build reproducible ZIP, never include credentials.
Usage: python tools/build_agent_skill.py [--out dist] [--schema-dir path]
Optional schema-dir contains authoritative Agent Plugins 1.0.0 plugin.schema.json and mcp.schema.json.
"""
import argparse,hashlib,json,re,zipfile
from pathlib import Path
from urllib.parse import urlparse

def require(ok,msg):
    if not ok: raise ValueError(msg)
root=Path(__file__).resolve().parents[1]
pkg=root/'agent-plugin'
def readj(p): return json.loads(p.read_text(encoding='utf-8'))
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,default=root/'dist');ap.add_argument('--schema-dir',type=Path);args=ap.parse_args()
    manifest=readj(pkg/'plugin.json');mcp=readj(pkg/'mcp.json')
    require(set(manifest)<= {'$schema','name','version','description','author','homepage','repository','license','keywords','extensions'},'Nonportable manifest keys')
    require(manifest['$schema']=='https://agent-plugins.org/schemas/1.0.0/plugin.schema.json','Wrong plugin schema')
    require(mcp['$schema']=='https://agent-plugins.org/schemas/1.0.0/mcp.schema.json','Wrong MCP schema')
    require(set(mcp)=={'$schema','mcpServers'},'Unexpected MCP fields')
    require(set(mcp['mcpServers'])=={'farman'},'Unexpected server mapping')
    server=mcp['mcpServers']['farman'];require(set(server)=={'type','url'},'No embedded credentials/headers')
    baseline=readj(root/'deployment/connection-baseline.json');require(server['url']==baseline['canonical']['endpoint'],'Canonical deployment endpoint mismatch')
    u=urlparse(server['url']);require(server['type']=='streamable-http' and u.scheme=='https' and u.hostname and not u.username and not u.password and not u.query and not u.fragment and u.path=='/mcp','Bad canonical endpoint')
    if args.schema_dir:
        import jsonschema
        for obj,name in ((manifest,'plugin.schema.json'),(mcp,'mcp.schema.json')):
            jsonschema.Draft202012Validator(readj(args.schema_dir/name)).validate(obj)
        print('AUTHORITATIVE_JSON_SCHEMA_PASS')
    skill=pkg/'skills/farman-operations/SKILL.md'
    raw=skill.read_text(encoding='utf-8');parts=raw.split('---',2)
    require(len(parts)==3 and not parts[0].strip(),'Missing frontmatter')
    fm=parts[1];name=re.search(r'^name: ([a-z0-9-]+)$',fm,re.M).group(1)
    desc=re.search(r'^description: (.+)$',fm,re.M).group(1)
    ver=re.search(r'^  version: "([^"]+)"$',fm,re.M).group(1)
    contract=re.search(r'^  farman-contract: "([^"]+)"$',fm,re.M).group(1)
    require(name==skill.parent.name and len(name)<=64 and '--' not in name and not name.startswith('-') and not name.endswith('-'),'Invalid skill name')
    require(0<len(desc)<=1024 and ver==manifest['version'],'Invalid skill description or version mismatch')
    require(contract in (skill.parent/'references/capabilities.md').read_text(encoding='utf-8'),'Stale capability reference')
    require(server['url'] in (skill.parent/'agents/openai.yaml').read_text(encoding='utf-8'),'Skill endpoint mismatch')
    for token in ('list_devices','get_inventory','get_job_status','propose_script','query_device','list_preapproved_actions','run_preapproved_action'):
        require('`'+token+'`' in raw,'Required workflow absent: '+token)
    cases=readj(pkg/'tests/skill-cases.json')['cases'];require(len(cases)>=10 and len({c['id'] for c in cases})==len(cases),'Incomplete skill tests')
    files=[pkg/'plugin.json',pkg/'mcp.json',skill,skill.parent/'references/capabilities.md',skill.parent/'agents/openai.yaml']
    args.out.mkdir(parents=True,exist_ok=True)
    out=args.out/('farman-agent-plugin-'+ver+'-candidate.zip')
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in sorted(files):
            require(not p.is_symlink(),'Unexpected symlink')
            data=p.read_bytes()
            require(not re.search(rb'(?i)-----BEGIN [^-]*PRIVATE KEY-----|Bearer [A-Za-z0-9_\-]{24,}|gh[op]_[A-Za-z0-9]{20,}',data),'Potential secret')
            info=zipfile.ZipInfo(p.relative_to(pkg).as_posix(),(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,data)
    digest=hashlib.sha256(out.read_bytes()).hexdigest()
    print('SKILL_PACKAGE_STATIC_PASS',out.name,digest)
    print('Agent activation and real ChatGPT connection are separate acceptance gates.')
if __name__=='__main__':main()
