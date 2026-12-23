import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if i.mnemonic in ('ldr','str','ldrb','strb') and 'pc' in i.op_str:
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print("=== 0x5b54"); dis(0x5b54,0x40)
print("=== 0x7fb0"); dis(0x7fb0,0x40)
# MT6855 diff
b=open(r"C:\Users\Stark\Documents\brom_research\research\reference\bootroms\mt6855.bootrom.bin","rb").read()
print("MT6855 size",len(b),"same-bytes",sum(1 for x,y in zip(ROM,b) if x==y),"/",min(len(ROM),len(b)), "pct=%.1f"%(100*sum(1 for x,y in zip(ROM,b) if x==y)/len(ROM)))
