"""Local synthetic benchmark for Thanuja-kr/leaktrace. No server required."""
from pathlib import Path
import csv, itertools, json, hashlib, sys, tempfile, os, webbrowser
from datetime import datetime
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.services.main import ServiceContainer
from src.services.config import get_settings
from src.services.demo import generate_demo_directive_pdf
from src.services.evidence import verify_using_local_trust_store
from src.watermark.render import render_pdf_to_images, reassemble_images_to_pdf
from src.watermark.dct_extract import extract_soft_scores_from_image

MAX_ERROR = 0.40
MIN_GAP = 0.085

def signal(pages):
    pairs = [extract_soft_scores_from_image(page) for page in pages]
    return sum(s for s,c in pairs) / np.maximum(1, sum(c for s,c in pairs))

def estimate(observed, refs):
    """Search equal mixtures of one to three verified references. No truth labels provided."""
    ranked = []
    for size in range(1, min(len(refs),3)+1):
        for subset in itertools.combinations(sorted(refs),size):
            model = np.mean([refs[k] for k in subset],axis=0)
            error = np.linalg.norm(observed-model)/max(1e-9,np.linalg.norm(model))
            ranked.append((float(error), ''.join(subset)))
    ranked.sort()
    if len(ranked)<2 or not all(np.isfinite(e) for e,k in ranked):
        return '', None, None
    err, guess = ranked[0]
    gap = ranked[1][0]-err
    return (guess if err<=MAX_ERROR and gap>=MIN_GAP else ''), round(err,5),round(gap,5)

def run(folder):
    # Each CLI invocation has a private, disposable V1 database, ledger and keys.
    for key in list(os.environ):
        if key.startswith('LEAKTRACE_'):
            del os.environ[key]
    os.environ['LEAKTRACE_ROOT_DIR']=str(folder)
    get_settings.cache_clear()
    app=ServiceContainer(get_settings())
    pdf=generate_demo_directive_pdf()
    ids={k:'recipient-'+k.lower() for k in 'ABCDE'}
    for k,rid in ids.items():
        app.recipients.register_recipient('Lab '+k,'Synthetic',rid,True)
    doc=app.distribution.distribute_pdf(pdf,'sample.pdf','Synthetic lab',list(ids.values()))
    did=doc['document_id']
    refs, images, sessions, marked={}, {}, {}, {}
    for k,rid in ids.items():
        print('Issuing and verifying',k,flush=True)
        sid=app.decryption.execute_decryption_session(did,rid)['session_id']
        raw,_=app.decryption.get_marked_pdf_bytes(sid)
        inv=app.forensics.analyze_pdf(raw,k+'.pdf')
        check=verify_using_local_trust_store(inv['evidence_package'],app.key_store,raw)
        if (inv['outcome']!='MATCHED_COPY' or inv['decryption_session_id']!=sid
            or check['final_status']!='VERIFIED_WITH_FILE'):
            raise RuntimeError('Reference failed verification: '+k)
        sessions[k]=sid
        rendered=render_pdf_to_images(raw)
        images[k]=rendered.images
        marked[k]=raw
        if k!='E':
            refs[k]=signal(images[k])
    invalid=verify_using_local_trust_store(
        app.forensics.analyze_pdf(marked['A'],'a.pdf')['evidence_package'],app.key_store,marked['B'])
    if invalid['final_status']=='VERIFIED_WITH_FILE':
        raise RuntimeError('Mismatched evidence accepted')
    rows=[]
    def trial(label,raw,truth):
        guess,err,gap=estimate(signal(render_pdf_to_images(raw).images),refs)
        baseline=app.forensics.analyze_pdf(raw,'trial.pdf')
        first=next((k for k,v in sessions.items() if baseline.get('decryption_session_id')==v
                    and baseline['outcome']=='MATCHED_COPY'),'')
        row=dict(case=label,expected=truth or 'none',v1=first or baseline['outcome'],
                 estimate=guess or 'INCONCLUSIVE',error=err,margin=gap,
                 wrong_candidate=bool(set(guess)-set(truth)),passed=guess==truth,
                 sha256=hashlib.sha256(raw).hexdigest())
        print(label,row['estimate'],err,gap,flush=True)
        rows.append(row)
    trial('Original without a mark',pdf,'')
    trial('Held-out E',marked['E'],'')
    for k in refs:
        trial('Issued '+k,marked[k],k)
    for group in ['AB','AC','AD','BC','BD','CD','ABC','BCD','AE']:
        pages=[np.rint(np.mean(p,axis=0)).astype('uint8') for p in zip(*(images[k] for k in group))]
        def pack(p,q=None):
            return reassemble_images_to_pdf(p,rendered.page_sizes_pts,jpeg_quality=q)
        truth=group if 'E' not in group else ''
        trial('Mean '+group,pack(pages),truth)
        if group in ('AB','ABC'):
            masked=[p.copy() for p in pages]
            for p in masked:
                p[:,:p.shape[1]//4]=255
            trial(group+' / 25% masked',pack(masked),truth)
            trial(group+' / JPEG 60',pack(pages,60),truth)
            trial(group+' / mask + JPEG 60',pack(masked,60),truth)
    return dict(document=did,sessions=sessions,verified_references=5,
                mismatched_file_status=invalid['final_status'],max_error=MAX_ERROR,min_gap=MIN_GAP,rows=rows)

def main():
    with tempfile.TemporaryDirectory(prefix='leaktrace-lab-') as tmp:
        data=run(Path(tmp))
    out=HERE/'runs'/datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    out.mkdir(parents=True)
    with (out/'scores.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(data['rows'][0]))
        writer.writeheader()
        writer.writerows(data['rows'])
    payload=json.dumps(data,indent=2)
    (out/'results.json').write_text(payload,encoding='utf-8')
    page=(HERE/'report.html').read_text(encoding='utf-8').replace('/*DATA*/null',payload.replace('<',r'\u003c'))
    (out/'report.html').write_text(page,encoding='utf-8')
    print('Results:',out)
    if '--no-open' not in sys.argv:
        webbrowser.open((out/'report.html').as_uri())

if __name__=='__main__':
    main()
