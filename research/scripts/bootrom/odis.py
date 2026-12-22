import sys,struct; sys.path.insert(0,'/tmp/pydeps')
import capstone
f=sys.argv[1]; a=int(sys.argv[2],16); n=int(sys.argv[3],16)
d=open(f'/tmp/broms/repo/mediatek/{f}.bootrom.bin','rb').read()
md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
pc=a
while pc < a+n:
    got=False
    for ins in md.disasm(d[pc:pc+4],pc,count=1):
        print(f"{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")
        pc+=ins.size; got=True
    if not got:
        print(f"{pc:x}: .hword {struct.unpack_from('<H',d,pc)[0]:04x}"); pc+=2
