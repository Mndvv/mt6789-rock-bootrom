import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
# who writes 0x102dcc = 0x25252525? search literal 0x25252525 sites
print("literal 0x25252525 sites:",[hex(i) for i in range(0,len(ROM)-4,2) if struct.unpack_from('<I',ROM,i)[0]==0x25252525])
for s in [0x3e78,0x5ed4,0x7720,0xeb0c,0x11064,0x11450]:
    print("\n=== around %#x ==="%s); dis(max(0,s-0x70),0xc0)
