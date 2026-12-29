from pathlib import Path
import capstone, struct, sys
BASE=0x200f10; p=Path('research/inputs/preloader_rock.production.bin').read_bytes(); size=len(p)
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB); md.detail=True
def getstr(va):
 off=va-BASE
 if 0<=off<size:
  e=p.find(b'\0',off,min(size,off+160))
  if e>off:
   s=p[off:e]
   if len(s)>=2 and all(0x20<=c<0x7f for c in s): return s.decode()
 return None
def val(va):
 off=va-BASE
 if 0<=off<=size-4: return struct.unpack_from('<I',p,off)[0]
def ann(ins):
 for op in ins.operands:
  if op.type==capstone.arm.ARM_OP_MEM and op.mem.base==capstone.arm.ARM_REG_PC:
   a=((ins.address+4)&~3)+op.mem.disp; v=val(a)
   if v is None: return ''
   s=getstr(v)
   return f' ; [{a:#x}]={v:#x}'+(f' "{s}"' if s else '')
 return ''
def dis(start,n=400):
 for k,ins in enumerate(md.disasm(p[start-BASE:],start)):
  print(f'{ins.address:08x}: {ins.bytes.hex():8s} {ins.mnemonic} {ins.op_str}{ann(ins)}')
  if k>=n: break
for a,n in [(int(x.split(':')[0],16),int(x.split(':')[1])) for x in sys.argv[1:]]:
 print(f'\n===== {a:#x} ====='); dis(a,n)
