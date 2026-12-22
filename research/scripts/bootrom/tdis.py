import sys,struct; sys.path.insert(0,'/tmp/pydeps')
import capstone
d=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
def dis(a,n=0x80,label=''):
    print('==== %s @%x'%(label,a))
    for i in md.disasm(d[a:a+n],a):
        s=i.op_str
        if i.mnemonic=='ldr' and '[pc,' in s:
            try:
                imm=int(s.split('#')[1].rstrip(']'),0)
                la=((i.address+4)&~3)+imm
                v=struct.unpack_from('<I',d,la)[0]
                s+='  ; lit[%x]=%08x'%(la,v)
            except Exception: pass
        print('%x: %-8s %s'%(i.address,i.mnemonic,s))
if __name__=='__main__':
    for arg in sys.argv[1:]:
        a,*rest=arg.split(':')
        n=int(rest[0],0) if rest else 0x80
        dis(int(a,0),n)
