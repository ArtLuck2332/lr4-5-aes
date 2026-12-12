import argparse, getpass, shlex, json
from aes_lab import operate,params

def main():
    p=argparse.ArgumentParser(); p.add_argument('--mode',choices=['GCM','CBC','CTR'],default='GCM'); p.add_argument('--bits',type=int,choices=[128,192,256],default=256); p.add_argument('--block',type=int,default=128); p.add_argument('--padding',choices=['auto','PKCS7','none'],default='auto'); p.add_argument('operation',choices=['encrypt','decrypt','shell']); p.add_argument('source',nargs='?'); p.add_argument('destination',nargs='?'); a=p.parse_args()
    mode,bits,pad=a.mode,a.bits,a.padding; params(mode,bits,a.block,pad)
    if a.operation!='shell':
        if not a.source or not a.destination: p.error('source and destination required')
        try: print(json.dumps(operate(a.operation,a.source,a.destination,getpass.getpass(),mode,bits,block=a.block,pad=pad)))
        except Exception as e: p.exit(1,f'Operation rejected: {type(e).__name__}\n')
        return
    print('Commands: mode GCM|CBC|CTR [128|192|256], params, encrypt INPUT OUTPUT, decrypt INPUT OUTPUT, quit')
    while True:
        try:
            x=shlex.split(input('aes> '))
            if not x: continue
            if x[0]=='quit': break
            if x[0]=='mode' and len(x) in (2,3):
                newbits=int(x[2]) if len(x)==3 else bits; params(x[1],newbits); mode,bits,pad=x[1],newbits,'auto'; print('Mode changed:',mode,bits)
            elif x==['params']: print(mode,bits,'block=128','IV bytes=',12 if mode=='GCM' else 16,'padding=',params(mode,bits,128,pad))
            elif len(x)==3 and x[0] in ('encrypt','decrypt'): print(json.dumps(operate(x[0],x[1],x[2],getpass.getpass(),mode,bits,pad=pad)))
            else: print('Invalid command')
        except (EOFError,KeyboardInterrupt): break
        except Exception as e: print('Operation rejected:',type(e).__name__)
if __name__=='__main__': main()
