"""Measure C AES-GCM on 1 GiB; run with DOCCRYPT_WORKERS=1 for one thread."""
import os,time,statistics
from doccrypt.crypto.primitives import backend,gcm
if __name__=="__main__":
    backend.use("c"); k=os.urandom(32); d=os.urandom(1<<20)*1024; n=os.urandom(12)
    fn=gcm.gcm_encrypt
    t=time.perf_counter()
    while time.perf_counter()-t<.3: fn(k,n,d[:1<<20],b"")
    r=[]
    for _ in range(5):
        t=time.perf_counter(); fn(k,n,d,b""); r.append(time.perf_counter()-t)
    print(os.environ.get("DOCCRYPT_WORKERS"),[round(x,3) for x in r],round(statistics.median(r),3))
