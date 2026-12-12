import csv,json,os,platform,resource,secrets,statistics,subprocess,sys,tempfile,time
from pathlib import Path
import cryptography
from aes_lab import operate

def worker():
    op,src,dst,mode,bits,db,log=sys.argv[2:]; pw=sys.stdin.read(); a=time.perf_counter_ns(); c=time.process_time_ns(); operate(op,src,dst,pw,mode,int(bits),db,log); print(json.dumps({'wall_ms':(time.perf_counter_ns()-a)/1e6,'cpu_ms':(time.process_time_ns()-c)/1e6,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--repeats',type=int,default=3);p.add_argument('--sizes',type=int,nargs='+',default=[1024,1048576,10485760]);a=p.parse_args(); assert a.repeats>0
    out=Path('reports');out.mkdir(exist_ok=True); rows=[];pw=secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t); src=d/'input'; enc=d/'encrypted'; dec=d/'decrypted'
        for size in a.sizes:
            src.write_bytes(os.urandom(size))
            for mode in ('GCM','CBC','CTR'):
                for trial in range(1,a.repeats+1):
                    for op,inp,dst in [('encrypt',src,enc),('decrypt',enc,dec)]:
                        v=json.loads(subprocess.check_output([sys.executable,__file__,'worker',op,str(inp),str(dst),mode,'256',str(d/'keys'),str(d/'events')],input=pw,text=True)); rows.append(dict(mode=mode,bits=256,bytes=size,trial=trial,operation=op,**v))
                    assert dec.read_bytes()==src.read_bytes();enc.unlink();dec.unlink()
    meta={'python':platform.python_version(),'cryptography':cryptography.__version__,'platform':platform.platform(),'repeats':a.repeats,'scope':'File read/write + PBKDF2 + AES + registry/log; RSS peak whole isolated Linux process','trials':rows}
    (out/'benchmark.json').write_text(json.dumps(meta,indent=2)+'\n')
    with (out/'benchmark.csv').open('w',newline='') as f: w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    lines=['# Вимірювання AES','',f"Python {meta['python']}, cryptography {meta['cryptography']}, {a.repeats} повтори. Медіани. RSS: пікове споживання процесу, не лише AES.",'','| Режим | Байти | Операція | Час, мс | CPU, мс | RSS, КіБ | МіБ/с |','|---|---:|---|---:|---:|---:|---:|']
    for size in a.sizes:
        for mode in ('GCM','CBC','CTR'):
            for op in ('encrypt','decrypt'):
                g=[r for r in rows if (r['mode'],r['bytes'],r['operation'])==(mode,size,op)]; w,c,m=(statistics.median(r[k] for r in g) for k in ('wall_ms','cpu_ms','peak_rss_kib')); lines.append(f'| {mode} | {size} | {op} | {w:.3f} | {c:.3f} | {m:.0f} | {size/1048576/(w/1000):.3f} |')
    lines+=['','## Порівняння для найбільшого файла','']
    size=max(a.sizes)
    for op in ('encrypt','decrypt'):
        med={mode:statistics.median(r['wall_ms'] for r in rows if (r['mode'],r['bytes'],r['operation'])==(mode,size,op)) for mode in ('GCM','CBC','CTR')}
        fastest=min(med,key=med.get)
        lines.append(f'- {op}: найменша медіана {fastest} ({med[fastest]:.3f} мс); CBC/GCM = {med["CBC"]/med["GCM"]:.2f}; CTR/GCM = {med["CTR"]/med["GCM"]:.2f}.')
    lines+=['','Показники характеризують весь файловий цикл з KDF, а не лише швидкість AES. GCM є зручним AEAD-режимом; CBC і CTR у цьому проєкті застосовуються лише з HMAC.','',f'Виконано {len(rows)} операцій. Усі відновлені файли порівняно побайтово.']
    (out/'benchmark.md').write_text('\n'.join(lines)+'\n'); print('\n'.join(lines))
if __name__=='__main__': worker() if len(sys.argv)>1 and sys.argv[1]=='worker' else main()
