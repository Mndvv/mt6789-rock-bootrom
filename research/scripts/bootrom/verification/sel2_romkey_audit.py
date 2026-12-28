"""Audit the E0 selector-2 ROM-key-slot path (2026-12-28).

E0 selector-2 package with block4+0x40 = 0x81 (bit7 = keyblock/ROM-slot
selector, bit0 = SLA override) and root[0x34] top nibble != 0xc routes
0x5f42 to 0x5bc2() -> ROM slot 0x14b80 + ([0x11c10130]&3)*0x20c and 0x8f2a
to key descriptor 0x157e8 (software bignum, NOT the hardware RSA family).
state+0x14 is loaded from block4+0x40 before verification, so a passing
verify leaves bit0 set -> 0x5b54()==0 (SLA not required) -> 0xD7/0xD5 allowed.

Emulation (f60=0x800a forces software hash descriptor 0x15828):
  5f42 -> 5bc2 (keyptr=0x14b80+idx*0x20c)
  8f2a -> 859a -> 82c6 -> 9328 (validate ROM slot; passes)
         -> 93f6 -> a1f4 (ARM bignum over tail[0:0x100], modulus at
            slot+0x10c, exp at slot+0xc=0x10001) -> 93ec
  then 82c6 memcmp(0x106aac, sha256(main), 0x20)  [0x850c]
  post-check 0x5f20 compares block4+0x30 (16B) with [0x1033d4] (E1 token)
The 8 ROM slots (4 at 0x14b80, 4 at 0x153b0) are byte-identical across all
modern MTK BROM dumps (mt6739..mt6895).  No private key / match found in
mtkclient sla_keys (162 ints) or grep.app for the modulus.  Open: exact
bignum transform (0xa1f4/0x9f20/0xa124) and whether the ROM slot key has a
known private half.
"""
import struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE)); sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
AUTH = (REPO/'research/inputs/auth_sv5.auth').read_bytes()
FUSE = (REPO/'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]
def build_sel2(root34=0x00000000, b40=0x81, token=b'\x00'*16, tail=b'\x00'*0x100):
    sb=0x288; tl=0x100; total=sb+tl
    blob=bytearray(total); root=bytearray(AUTH[:0x38]); root[0x1b]=2
    struct.pack_into('<I',root,0x20,total); struct.pack_into('<I',root,0x24,0x40000)
    struct.pack_into('<I',root,0x28,sb); struct.pack_into('<I',root,0x2c,tl)
    struct.pack_into('<I',root,0x30,0); struct.pack_into('<I',root,0x34,root34)
    blob[0:0x38]=root
    b4=bytearray(0x250); b4[0:4]=b'MMM\x01'
    struct.pack_into('<H',b4,4,0x250); struct.pack_into('<H',b4,6,4)
    b4[8:12]=b'SCTL'; b4[12:16]=b'CERT'; b4[0x30:0x40]=token; b4[0x40]=b40
    blob[0x38:0x288]=b4; blob[sb:sb+tl]=tail
    return bytes(blob)
def run(b40=0x81, root34=0x00000000, tail=b'\x00'*0x100):
    uc=E.new_uc(real_ctx=True,f60=0x800a,fuse_hash=FUSE,force_sha=True)
    uc.mem_write(E.BLOB, build_sel2(root34=root34,b40=b40,tail=tail))
    for a in (0xee90,0xfbc,0x1004,0x743e): E.stub(uc,a,0)
    for a in (0x338,0x3c8): E.stub(uc,a,0,arm=True)
    uc.mem_write(0xd804,b'\x70\x47'); uc.mem_write(0xd626,b'\x70\x47')
    def h804(u,a,s,us): u.reg_write(UC_ARM_REG_R0,0)
    def h626(u,a,s,us):
        sp=u.reg_read(UC_ARM_REG_SP); out=struct.unpack('<I',u.mem_read(sp,4))[0]
        r1=u.reg_read(UC_ARM_REG_R1); r2=u.reg_read(UC_ARM_REG_R2)
        if r1<0x100000 or r2<0x100000: u.reg_write(UC_ARM_REG_R0,0); return
        a_int=int.from_bytes(u.mem_read(r1,0x100),'little'); n_int=int.from_bytes(u.mem_read(r2,0x100),'little')
        m=pow(a_int,0x10001,n_int) if n_int else 0
        u.mem_write(out,m.to_bytes(0x100,'little')); u.reg_write(UC_ARM_REG_R0,0)
    uc.hook_add(UC_HOOK_CODE,h804,begin=0xd804,end=0xd804)
    uc.hook_add(UC_HOOK_CODE,h626,begin=0xd626,end=0xd626)
    uc.hook_add(UC_HOOK_CODE,E.engine_ok,begin=0xc168,end=0xc168)
    watch={0x5f42:'5f42',0x5bc2:'5bc2',0x8f2a:'8f2a',0x859a:'859a',0x82c6:'82c6',0x9328:'9328',0x93f6:'93f6',0x93ec:'93ec',0x5f20:'5f20'}
    log=[]
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: log.append(watch[a]) if a in watch else None)
    r,err=E.call(uc,0x63d4,(E.BLOB,1),count=60_000_000)
    r2,_=E.call(uc,0x5b54,count=5_000_000)
    return r&0xffffffff, r2&0xffffffff, log, bytes(uc.mem_read(0x106aac,0x20))
if __name__=='__main__':
    for b40 in (0x81,0x80,0x01,0x00):
        r,r2,log,out=run(b40=b40)
        print('b40=%#x r63d4=%#x 5b54=%#x trace=%s out0=%s'%(b40,r,r2,'>'.join(log),out.hex()))
