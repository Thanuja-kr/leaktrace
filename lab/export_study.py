"""Export only research measurements from a synthetic study."""
from pathlib import Path
import json,csv,sys
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.colors import HexColor

out=Path('LeakTrace_Research_Results')
out.mkdir(exist_ok=True)
data=json.loads(Path(sys.argv[1]).read_text())
b=data['benchmark']
rows=b['rows']
q=b['quality']
m=b['metrics']['C']
d=data['steps'][1]
h=data['steps'][9]
def export(name,records):
    with (out/(name+'_Results.csv')).open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)

methods={'A':'Blind extraction','B':'Reference mixture','C':'Tardos-style'}
export('Fingerprinting',[dict(method=methods[k],**r,exact_set=int(set(r['truth'])==set(r['selected'])),true_contributors=len(set(r['truth'])&set(r['selected'])),extra_candidates=len(set(r['selected'])-set(r['truth']))) for k,v in rows.items() for r in v])
export('False_Accusation',[dict(method=methods[k],metric=name,numerator=r['numerator'],denominator=r['denominator'],value=r.get('value'),wilson_lower=r.get('wilson95',[''])[0],wilson_upper=r.get('wilson95',[''])[-1]) for k,metrics in b['metrics'].items() for name,r in metrics.items()])
export('Performance',[dict(**r,ber=r['bit_errors']/r['bits'],study_encryption_ms=d['encryption_ms'],study_distribution_ms=d['distribution_ms'],study_chain_verification_ms=h['verification_ms'],study_chain_bytes=h['chain_bytes']) for r in q])

pdf=Canvas(str(out/'Experimental_Results.pdf'),pagesize=(595,842))
pdf.setTitle('LeakTrace | Experimental results')
pdf.setAuthor('LeakTrace')
def text(x,y,s,size=11,color='#183453',bold=False):
    pdf.setFillColor(HexColor(color))
    pdf.setFont('Helvetica-Bold' if bold else 'Helvetica',size)
    pdf.drawString(x,y,str(s))
def rect(x,y,w,height,color):
    pdf.setFillColor(HexColor(color))
    pdf.rect(x,y,w,height,fill=1,stroke=0)
def page(n,title):
    rect(0,700,595,142,'#0a1830')
    rect(38,796,30,4,'#44e4ee')
    text(78,793,'LeakTrace    /    SYNTHETIC RESEARCH',10,'#4ce4ee',True)
    text(38,743,title,24,'#ffffff',True)
    text(38,719,'Secure Distribution. Verifiable Attribution.',11,'#cbdef3')
    rect(38,54,519,1,'#c1d3e4')
    text(38,33,'Study '+data['run']+'    /    One source document',9)
    text(515,33,str(n)+'   /   2',10)
def table(y,xs,lines):
    for i,line in enumerate(lines):
        rect(38,y-9,519,26,'#103655' if i==0 else '#edf5fb' if i%2 else '#f8fafc')
        for x,v in zip(xs,line):
            text(x,y,v,10,'#ffffff' if i==0 else '#16334d',i==0)
        y-=27
def rate(k):
    r=m[k]
    return f"{r['numerator']}/{r['denominator']}"
page(1,'Which issued copies were recovered?')
for i,(label,key) in enumerate([('At least one contributor','at_least_one'),('Exact set recovered','exact'),('Trials with extra candidates','family_wise')]):
    x=38+176*i
    rect(x,597,166,76,'#e8f5f8')
    text(x+10,635,rate(key),22,'#0c6775',True)
    text(x+10,612,label,10)
text(38,559,'Six fixtures, three algorithms',16,bold=True)
table(525,[48,158,232,318,432],[['Fixture','Truth','Blind','Reference','Tardos-style']]+[[r['case'].title(),r['truth'] or 'None']+[''.join(sorted(rows[k][i]['selected'])) or '-' for k in 'ABC'] for i,r in enumerate(rows['C'])])
text(38,332,'Letters denote synthetic copies. A dash means the method returned no association.',10)
text(38,310,'The reference estimator searches mixtures of at most three known copies.',10)
text(38,267,'Statistical decision control',16,bold=True)
text(38,240,'Precision '+rate('precision')+'     Recall '+rate('recall')+'     F1 '+str(round(m['F1']['value'],3))+'     Inconclusive '+rate('inconclusive'))
text(38,216,'Correct control rejections '+rate('correct_rejection')+'     Extra associations per innocent opportunity '+rate('false_accusation'))
text(38,190,'0 observed false accusations in 6 evaluated trials' if not m['family_wise']['numerator'] else 'Trials with extra associations '+rate('family_wise'),12,'#0c6775',True)
rect(38,72,519,91,'#fff5df')
text(49,141,'EXPERIMENTAL - INSUFFICIENT CALIBRATION',11,'#81500e',True)
text(49,119,'The threshold uses 399 simulated null populations. These fixtures share one source.',10)
text(49,101,'A separate earlier experiment returned an extra candidate on a single copy.',10)
text(49,83,'An association with an issued copy cannot establish personal guilt.',10)
pdf.showPage()
page(2,'Distribution, fidelity and provenance')
text(38,660,'Five encrypted delivery capsules',16,bold=True)
text(38,633,f"Encryption {d['encryption_ms']:.2f} ms     Full distribution {d['distribution_ms']} ms     Ciphertext {d['ciphertext_bytes']} bytes")
table(593,[48,96,165,226,314,396,479],[['Copy','PSNR dB','SSIM','Errors / bits','Decrypt ms','Commit ms','Total ms']]+[[r['copy'],round(r['psnr_db'],2),round(r['ssim'],4),f"{r['bit_errors']} / {r['bits']}",round(r['decryption_ms'],2),r['commit_ms'],r['release_ms']] for r in q])
text(38,423,'Total release time includes signing, both commitment checks, decryption and marking.',10)
text(38,402,'Bit mismatches include erasures. Size change is measured against the original PDF.',10)
text(38,379,'Marked file growth (bytes)     '+'     '.join(r['copy']+'  +'+str(r['storage_delta_bytes']) for r in q),10)
text(38,335,'Local permissioned history',16,bold=True)
text(38,306,f"{h['blocks']} committed blocks     Verification {h['verification_ms']} ms     Serialized history {h['chain_bytes']} bytes")
text(38,281,'Quorum at verification     '+str(h['quorum'])+'       Altered root     '+h['disposable_tamper_check'],10)
text(38,250,'Each block contains a single transaction. The leaf is the Merkle root.',10)
text(38,227,'The three validator processes share one computer and administrative boundary.',10)
text(38,182,'Individual investigation',16,bold=True)
inv=data['timeline'][8]
for i,k in enumerate(['outcome','recipient_signature_status','merkle_proof_status','ledger_quorum_status']):
    text(38,152-20*i,k.replace('_',' ').title(),10)
    text(262,152-20*i,inv[k],10,'#0c6775',True)
pdf.save()
