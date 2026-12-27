p=r'C:\Users\Stark\AppData\Local\Temp\opencode\brom_reinv\fuzz2.py'
t=open(p).read()
t=t.replace("below==b'\\xee'*0x10","below==(bytes([0xee]*0x10))")
t=t.replace("above==b'\\xee'*0x20","above==(bytes([0xee]*0x20))")
t=t.replace("tbl!=b'\\x99'*0x40","tbl!=(bytes([0x99]*0x40))")
open(p,'w').write(t)
print("patched ok")
