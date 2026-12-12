import tempfile,secrets,json,hashlib
from pathlib import Path
from aes_lab import operate,parse

def main():
    out=Path('reports');out.mkdir(exist_ok=True); results=[]
    with tempfile.TemporaryDirectory() as t:
        d=Path(t); pw=secrets.token_urlsafe(24); src=d/'plain'; src.write_bytes(b'HelpDesk archive demo\n'*200); log=d/'events'; db=d/'keys.db'; ids=set()
        for mode in ('GCM','CBC','CTR'):
            enc=d/(mode+'.aes'); dec=d/(mode+'.txt')
            operate('encrypt',src,enc,pw,mode,256,db,log); h,*_=parse(enc.read_bytes()); assert h['key_id'] not in ids; ids.add(h['key_id'])
            operate('decrypt',enc,dec,pw,db=db,log=log); assert dec.read_bytes()==src.read_bytes(); results.append({'mode':mode,'case':'roundtrip','result':'PASS','sha256':hashlib.sha256(dec.read_bytes()).hexdigest()})
            for case in ('ciphertext','tag','wrong-password'):
                b=bytearray(enc.read_bytes()); bad=d/(mode+case); target=d/(mode+case+'.out')
                if case=='ciphertext': b[-(17 if mode=='GCM' else 33)]^=1
                if case=='tag': b[-1]^=1
                bad.write_bytes(b)
                try: operate('decrypt',bad,target,pw if case!='wrong-password' else pw+'x',db=db,log=log)
                except Exception as e:
                    assert not target.exists(); results.append({'mode':mode,'case':case,'result':'REJECTED','error':type(e).__name__})
                else: raise AssertionError('Tamper accepted')
        assert len(ids)==3
        (out/'demo-events.jsonl').write_text(log.read_text())
    (out/'demo.json').write_text(json.dumps(results,indent=2)+'\n')
    for r in results: print(r['mode'],r['case'],r['result'])
    print('Scenarios passed:',len(results),'/',12)
if __name__=='__main__': main()
