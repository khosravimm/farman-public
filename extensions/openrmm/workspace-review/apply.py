#!/usr/bin/env python3
"""UI review for typed approved workspace jobs; retain native review gate."""
import argparse,hashlib,json
from pathlib import Path
def exact(s,a,b):
    assert s.count(a)==1,a
    return s.replace(a,b)
def apply(root):
    p=root/"openrmm/src/screens-jobs.jsx"
    raw=p.read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()=="34f3bc23384e64d35acea10a8fd92515f6379cce"
    full=raw.decode()
    start=full.index("function JobCard(")
    end=full.index("// BatchCard groups",start)
    s=full[start:end]
    s=exact(s,"  const destructive = DESTRUCTIVE.test(job.script);","  const workspaceJob = job.type === 'farman_workspace_action';\n  const destructive = workspaceJob || DESTRUCTIVE.test(job.script);\n  const canReview = can('jobs.manage') && (!workspaceJob || (can('devices.view') && can('devices.files')));")
    s=exact(s,"job.type === 'device_query' ? t('jobs.deviceQuery') : job.shell","workspaceJob ? t('jobs.workspaceAction') : job.type === 'device_query' ? t('jobs.deviceQuery') : job.shell")
    s=exact(s,"{can('jobs.manage') && (\n                  <>","{canReview && (\n                  <>")
    s=exact(s,"{can('jobs.manage') && <div className=\"flex items-center gap-2\">\n                <Button variant=\"ghost\" icon=\"approve\" onClick={() => setAskComplete(true)} disabled={busy}>{t('jobs.markComplete')}</Button>","{canReview && <div className=\"flex items-center gap-2\">\n                {!workspaceJob && <Button variant=\"ghost\" icon=\"approve\" onClick={() => setAskComplete(true)} disabled={busy}>{t('jobs.markComplete')}</Button>}")
    s=exact(s,"title={t('jobs.destructiveTitle')} body={t('jobs.destructiveBody', { host: device?.hostname || job.agent_id })} />","title={t(workspaceJob ? 'jobs.workspaceReviewTitle' : 'jobs.destructiveTitle')} body={t(workspaceJob ? 'jobs.workspaceReviewBody' : 'jobs.destructiveBody', { host: device?.hostname || job.agent_id })} />")
    s=exact(s,"<CodeBlock code={job.script} shell={job.shell} dryRun={isAwaiting} maxHeight={280} />","<CodeBlock code={job.script} shell={workspaceJob ? 'json' : job.shell} dryRun={isAwaiting} maxHeight={280} />")
    p.write_text(full[:start]+s+full[end:],encoding="utf-8",newline="\n")
    values={
       "en":["Workspace action","Review workspace operation","Review the exact operation and relative paths for {host}. Type RUN only to approve this single operation."],
       "de":["Arbeitsbereichsaktion","Arbeitsbereichsaktion prüfen","Prüfen Sie die genaue Aktion und relative Pfade für {host}. Geben Sie RUN nur zur Freigabe dieser einzelnen Aktion ein."],
       "es":["Acción del espacio de trabajo","Revisar operación del espacio de trabajo","Revise la operación exacta y las rutas relativas para {host}. Escriba RUN solo para aprobar esta operación."],
       "ja":["ワークスペース操作","ワークスペース操作の確認","{host} の操作内容と相対パスを確認し、この操作だけを承認する場合に RUN と入力してください。"],
       "ko":["작업 공간 작업","작업 공간 작업 검토","{host}의 정확한 작업과 상대 경로를 검토하세요. 이 작업만 승인하려면 RUN을 입력하세요."],
       "ms":["Tindakan ruang kerja","Semak operasi ruang kerja","Semak operasi dan laluan relatif untuk {host}. Taip RUN hanya untuk meluluskan operasi ini."],
       "pt-BR":["Ação no espaço de trabalho","Revisar operação do espaço de trabalho","Confira a operação exata e os caminhos relativos de {host}. Digite RUN apenas para aprovar esta operação."],
       "ru":["Операция в рабочей области","Проверка операции","Проверьте операцию и относительные пути для {host}. Введите RUN только для подтверждения этой операции."],
       "zh-CN":["工作区操作","审核工作区操作","请核对 {host} 的具体操作及相对路径。仅在批准此单项操作时输入 RUN。"]
    }
    for loc,rows in values.items():
        p=root/"openrmm/src/locales"/(loc+".jsx");s=p.read_text(encoding="utf-8")
        anchor="  'jobs.deviceQuery':"
        assert s.count(anchor)==1
        insert="".join("  "+repr("jobs."+k)+": "+json.dumps(v,ensure_ascii=False)+",\n" for k,v in zip(("workspaceAction","workspaceReviewTitle","workspaceReviewBody"),rows))
        p.write_text(s.replace(anchor,insert+anchor),encoding="utf-8",newline="\n")
    (root/"openrmm/tests/farman-workspace-review.test.mjs").write_bytes((Path(__file__).parent/"review.test.mjs").read_bytes())
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("root",type=Path);apply(p.parse_args().root)
