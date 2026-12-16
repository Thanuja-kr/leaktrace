"""Presentation timeline over persisted study operations."""
import hashlib
import json
from pathlib import Path

from src.blockchain.chain import require
from src.blockchain.validator import save
from .research_v2 import IDS, advance, isolated, synthetic, fixture


def demo_step(settings, net, run, index, case, progress):
    svc = isolated(settings,run)
    path = svc.settings.runtime_dir/'state.json'
    state = json.loads(path.read_text()) if path.exists() else {}
    timeline = state.get('timeline',[])
    if 0 <= index < len(timeline):
        return state
    require(index==len(timeline) and index<14,'Complete the previous step first')
    def perform(n):
        nonlocal state
        state = advance(settings,net,run,n,case,progress)
        return state['steps'][n]

    if index==0:
        info=perform(0)
    elif index==1:
        original=svc.settings.data_dir/'original.pdf'
        if not original.exists():
            original.write_bytes(synthetic(run))
        pdf=original.read_bytes()
        info=dict(file='Synthetic directive',bytes=len(pdf),sha256=hashlib.sha256(pdf).hexdigest())
    elif index==2:
        info=perform(1)
    elif index==3:
        info=perform(2)
    elif index==4:
        for rid in IDS:
            svc.recipients.require_authorized(rid)
            svc.distribution.get_recipient_capsule(state['document'],rid)
        info=dict(authorized_requests=len(IDS),document=state['document'],access='Recipient permissions and capsules checked')
    elif index==5:
        perform(3)
        perform(4)
        status=net.status(run)
        info=dict(sessions=[v['session'] for v in state['copies'].values()],
                  blocks=len(status['blocks'])-1,latest=status['blocks'][-1]['hash'],
                  approvals=list(status['blocks'][-1]['certificate']))
    elif index==6:
        info={f'Copy {k} bytes':len(svc.decryption.get_marked_pdf_bytes(v['session'])[0]) for k,v in state['copies'].items()}
    elif index==7:
        status=net.status(run)
        info=dict(height=len(status['blocks'])-1,quorum=status['quorum'],
                  validators=[k for k,v in status['nodes'].items() if v['online']],verification_ms=status['verification_ms'])
    elif index==8:
        raw=svc.decryption.get_marked_pdf_bytes(state['copies']['A']['session'])[0]
        inv=svc.forensics.analyze_pdf(raw,'Individual.pdf')
        info={k:inv.get(k) for k in ('investigation_id','outcome','extraction_status','recipient_signature_status','merkle_proof_status','ledger_quorum_status','analysis_latency_ms')}
    elif index==9:
        info=dict(perform(5))
        sample=fixture(svc,state,state['case'])
        info['fixture_bytes']=len(sample)
        (svc.settings.data_dir/'mixture.pdf').write_bytes(sample)
    elif index==10:
        info={**perform(6),**perform(7)}
    elif index==11:
        info=perform(8)
    elif index==12:
        info=perform(9)
    else:
        info=perform(10)
    state['timeline']=timeline+[info]
    save(path,state)
    return state

def manifest(root):
    files=[p for name in ('src','frontend') for p in (root/name).rglob('*')
           if p.suffix in {'.py','.js','.css','.html','.svg','.woff2'}]
    files.extend(root/name for name in ('lab/run.py','LeakTrace_Desktop.py','Launch_LeakTrace.bat'))
    # Git may check out the same validated sources with LF or CRLF.
    def checksum(path):
        raw = path.read_bytes()
        if path.suffix != ".woff2":
            raw = raw.replace(b"\r\n", b"\n")
        return hashlib.sha256(raw).hexdigest()
    return {p.relative_to(root).as_posix(): checksum(p) for p in sorted(files)}
