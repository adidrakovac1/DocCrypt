import sys,time,os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from redoslijed import *
from statistics import median
def main():
    m=lambda v:round(median(v)*1e3,2)
    with backend.use('c'):
        ops=operations(1024,2048)
        for first in ('sign','rsa_unwrap','hybrid_encrypt'):
            res={}
            for r in range(5):
                time.sleep(1)
                for n in [first]+[x for x in ('sign','rsa_unwrap','hybrid_encrypt') if x!=first]:
                    res.setdefault(n,[]).extend(timed(ops[n]) for _ in range(9))
            print('1KiB prvo',first,{k:m(v) for k,v in res.items()})
        ops=operations(1<<20,3072)
        res={}
        for r in range(5):
            with backend.use('bitsliced'):
                ops['hybrid_decrypt'](); ops['hybrid_encrypt'](); ops['hybrid_decrypt']()
            for n,f in ops.items(): res.setdefault(n,[]).extend(timed(f) for _ in range(3))
        print('1MiB nakon bitsliced',{k:m(v) for k,v in res.items()})
if __name__=='__main__': main()
