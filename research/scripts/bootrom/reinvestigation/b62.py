import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
ca=Cs(CS_ARCH_ARM,CS_MODE_ARM)
for i in ca.disasm(ROM[0x14410:0x14440],0x14410): print('%06x %-10s %s'%(i.address,i.mnemonic,i.op_str))
print('--- 0x14410 is in Thumb? try thumb')
ct=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for i in ct.disasm(ROM[0x14410:0x14440],0x14410): print('%06x %-10s %s'%(i.address,i.mnemonic,i.op_str))
print('--- 0x4b0 / 0x48e / 0x414 (ARM reset?)')
for a in (0x4b0,0x48e,0x414,0x338,0x3c8):
    for i in ca.disasm(ROM[a:a+0x20],a): print('%06x %-10s %s'%(i.address,i.mnemonic,i.op_str))
    print('--')
