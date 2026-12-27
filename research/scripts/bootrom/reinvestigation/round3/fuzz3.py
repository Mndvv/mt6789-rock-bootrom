import struct, sys, itertools, random
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT=0x3ff00
LO,HI=0x103080,0x1030b0
WATCH={0x102ddc:'SLA_PASS',0x102e0e:'WR_SEEN',0x102cf4:'MARKER',0x102c70:'CHUNK5'}
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x102d58, struct.pack('<II',0x15a28,0xa))
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    return uc
def stub(uc,addr,fn):
    uc.mem_write(addr,b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)
def fuzz(entry, name, seeds):
    results={}
    random.seed(1234)
    for i,seed in enumerate(seeds):
        uc=new_uc()
        # place seed in a scratch buffer at 0x60010000, pass r0=buf,r1=len typical
        uc.mem_write(0x60010000, seed)
        hits=[]
        def wcb(u,access,address,size,value,user):
            if LO<=address<HI: hits.append(('OVR',address,u.reg_read(UC_ARM_REG_PC),value&0xffffffff))
            for a,nm in WATCH.items():
                if a&~3<=address<(a&~3)+4: hits.append((nm,address,u.reg_read(UC_ARM_REG_PC),value&0xffffffff))
        uc.hook_add(UC_HOOK_MEM_WRITE,wcb)
        q=iter([0x60010000,len(seed)])
        def h_r0(u): u.reg_write(UC_ARM_REG_R0,next(q,0x60010000))
        stub(uc,0xf330,h_r0); stub(uc,0xf338,lambda u:None); stub(uc,0xf328,lambda u:None)
        uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
        err=None
        try: uc.emu_start((entry|1)&0xffffffff,SENT,count=3_000_000)
        except Exception as e: err='pc=%x'%uc.reg_read(UC_ARM_REG_PC)
        ovr=[h for h in hits if h[0]=='OVR']
        if ovr:
            key=(tuple((a,v) for _,a,_,v in ovr))
            if key not in results:
                results[key]=(i,err,[(p) for _,_,p,_ in ovr])
                print('%s seed#%d OVERFLOW WRITE to %s err=%s pcs=%s'%(name,i,[hex(a) for _,a,_,_ in ovr],err,[hex(p) for _,_,p,_ in ovr]))
    if not results:
        print('%s: no writes into 0x103080-0x1030af in %d runs'%(name,len(seeds)))
# build seeds: struct-ish patterns with magic headers seen in the ROM, lengths and offsets varied
pats=[]
for magic in (b'\x4d\x4d\x4d\x00', b'MMM1', b'\x00\x00\x00\x00', b'\x44\x53\x45\x00', bytes.fromhex('465aac39'), bytes.fromhex('e8dfd220')):
    for ln in (0x10,0x30,0x40,0x80,0x100):
        body=bytearray(magic*4)
        body+=bytes(random and 0 or 0 for _ in range(0))
        pats.append(bytes(body)+struct.pack('<IIII',1,ln,0x60010000,ln)*(1))
        pats.append(bytes(body)+struct.pack('<IIII',2,ln,0x60010000,ln))
        pats.append(bytes(body)+struct.pack('<IIII',4,0,ln,0x60010000))
pats+=[bytes(0x200), b'\xff'*0x200, (b'\x00\x00\x00\x40')*64]
for e,nm in ((0x5c2e,'0x5c2e'),(0x6fe8,'0x6fe8'),(0x12168,'0x12168')):
    fuzz(e,nm,pats)
