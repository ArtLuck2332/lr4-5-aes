"""Local educational AES file container. Never store passwords or raw keys."""
import os, json, hashlib, hmac, struct, sqlite3, uuid, time, base64
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC=b'ALAB1'; ITER=310000; LIMIT=64*1024*1024
MODES=('GCM','CBC','CTR')
def utc(): return datetime.now(timezone.utc).isoformat()
def params(mode,bits,block=128,pad='auto'):
    if mode not in MODES or bits not in (128,192,256) or block!=128: raise ValueError('Invalid AES parameters')
    expected='PKCS7' if mode=='CBC' else 'none'
    if pad not in ('auto',expected): raise ValueError('Incompatible padding')
    return expected

def keys(password,salt,bits,mode):
    if not password: raise ValueError('Empty password')
    master=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,ITER,32)
    material=HKDF(algorithm=hashes.SHA256(),length=bits//8+32,salt=None,info=('AES-LAB-v1/'+mode).encode()).derive(master)
    return material[:bits//8],material[bits//8:]

def reserve(db,salt,identifier,mode,bits):
    db=Path(db); db.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(db,os.O_CREAT|os.O_WRONLY,0o600); os.close(fd); os.chmod(db,0o600)
    with sqlite3.connect(db) as c:
        c.execute('CREATE TABLE IF NOT EXISTS used (id TEXT PRIMARY KEY, salt TEXT UNIQUE, mode TEXT, bits INTEGER, created TEXT, state TEXT)')
        c.execute('INSERT INTO used VALUES (?,?,?,?,?,?)',(identifier,salt.hex(),mode,bits,utc(),'reserved'))

def encrypt(data,password,mode='GCM',bits=256,db='local/keys.db',block=128,pad='auto'):
    pad=params(mode,bits,block,pad)
    if len(data)>LIMIT: raise ValueError('File exceeds 64 MiB')
    salt=os.urandom(16); iv=os.urandom(12 if mode=='GCM' else 16); kid=uuid.uuid4().hex
    reserve(db,salt,kid,mode,bits)
    hdr={'v':1,'mode':mode,'bits':bits,'block':128,'padding':pad,'iterations':ITER,'salt':salt.hex(),'iv':iv.hex(),'key_id':kid}
    raw=json.dumps(hdr,sort_keys=True,separators=(',',':')).encode(); aad=MAGIC+struct.pack('>I',len(raw))+raw
    key,mac=keys(password,salt,bits,mode)
    if mode=='GCM': body=AESGCM(key).encrypt(iv,data,aad)
    else:
        if mode=='CBC':
            p=padding.PKCS7(128).padder(); data=p.update(data)+p.finalize()
        enc=Cipher(algorithms.AES(key),modes.CBC(iv) if mode=='CBC' else modes.CTR(iv)).encryptor()
        ct=enc.update(data)+enc.finalize(); body=ct+hmac.digest(mac,aad+ct,'sha256')
    with sqlite3.connect(db) as c: c.execute("UPDATE used SET state='spent' WHERE id=?",(kid,))
    return aad+body

def parse(blob):
    if len(blob)>LIMIT+8192 or len(blob)<9 or blob[:5]!=MAGIC: raise ValueError('Invalid container')
    n=struct.unpack('>I',blob[5:9])[0]
    if not 1<=n<=4096 or 9+n>len(blob): raise ValueError('Invalid header size')
    aad=blob[:9+n]; h=json.loads(aad[9:]); body=blob[9+n:]
    if not isinstance(h,dict) or set(h)!={'v','mode','bits','block','padding','iterations','salt','iv','key_id'}: raise ValueError('Invalid header fields')
    if h['v']!=1 or h['iterations']!=ITER: raise ValueError('Unsupported version or KDF')
    params(h['mode'],h['bits'],h['block'],h['padding'])
    salt=bytes.fromhex(h['salt']); iv=bytes.fromhex(h['iv']); kid=bytes.fromhex(h['key_id'])
    if len(salt)!=16 or len(kid)!=16 or len(iv)!=(12 if h['mode']=='GCM' else 16): raise ValueError('Invalid salt, ID or IV')
    if len(body)<(16 if h['mode']=='GCM' else 32): raise ValueError('Truncated container')
    return h,aad,body,salt,iv

def decrypt(blob,password):
    h,aad,body,salt,iv=parse(blob); mode=h['mode']; key,mac=keys(password,salt,h['bits'],mode)
    if mode=='GCM': return AESGCM(key).decrypt(iv,body,aad)
    ct,tag=body[:-32],body[-32:]
    if not hmac.compare_digest(hmac.digest(mac,aad+ct,'sha256'),tag): raise ValueError('Authentication failed')
    dec=Cipher(algorithms.AES(key),modes.CBC(iv) if mode=='CBC' else modes.CTR(iv)).decryptor(); data=dec.update(ct)+dec.finalize()
    if mode=='CBC':
        p=padding.PKCS7(128).unpadder(); data=p.update(data)+p.finalize()
    return data

def operate(op,src,dst,password,mode='GCM',bits=256,db='local/keys.db',log='local/events.jsonl',block=128,pad='auto'):
    start=time.perf_counter_ns(); event={'utc':utc(),'operation':op,'mode':mode if op=='encrypt' else None,'bits':bits if op=='encrypt' else None,'bytes':None}
    try:
        if op not in ('encrypt','decrypt'): raise ValueError('Unknown operation')
        if Path(src).stat().st_size>LIMIT+(8192 if op=='decrypt' else 0): raise ValueError('Input too large')
        data=Path(src).read_bytes(); event['bytes']=len(data)
        if op=='encrypt': result=encrypt(data,password,mode,bits,db,block,pad)
        else:
            h,*_=parse(data); event.update(mode=h['mode'],bits=h['bits']); result=decrypt(data,password)
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f: f.write(result)
        event['result']='ok'
    except Exception as e:
        event.update(result='error',error_type=type(e).__name__); raise
    finally:
        event['ms']=round((time.perf_counter_ns()-start)/1e6,5)
        path=Path(log); path.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
        with os.fdopen(fd,'a') as f: f.write(json.dumps(event)+'\n')
    return event
