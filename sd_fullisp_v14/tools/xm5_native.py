"""X-M5 v1.30. Replay unmodified color functions using their original parameter bank."""
import struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_PC, UC_ARM64_REG_SP

class Native:
    ctx=0x8004000
    out=0x8008000
    def __init__(self,root,bank):
        self.u=u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        for i,base in ((6,0x11c1000),(7,0x2d9b000)):
            data=(root/('unpacked_xm5/xm5_slot%d.bin'%i)).read_bytes()
            u.mem_map(base,len(data))
            u.mem_write(base,data)
        u.mem_map(0x8000000,0x100000)
        u.mem_map(0x22b8000,0x1000)
        u.mem_write(0x22b84e8,struct.pack('<Q',0x8020000))
        u.mem_write(0x8020000,bank)

    def run(self,va,*args):
        u=self.u
        for i,a in enumerate(args):
            u.reg_write(UC_ARM64_REG_X0+i,a)
        u.reg_write(UC_ARM64_REG_SP,0x801f000)
        u.reg_write(UC_ARM64_REG_X30,0x8000000)
        try:
            u.emu_start(va,0x8000000,count=60000)
        except Exception:
            print('X-M5',hex(va),hex(u.reg_read(UC_ARM64_REG_PC)))
            raise
        assert u.reg_read(UC_ARM64_REG_PC)==0x8000000
        return u.reg_read(UC_ARM64_REG_X0)

    def context(self,cl,a,b,on=1):
        self.u.mem_write(self.ctx,bytes(0x800))
        self.u.mem_write(self.ctx+0x11c,struct.pack('<II',a,b))
        self.u.mem_write(self.ctx+0x12c,struct.pack('<II',on,cl))

    def lut(self,mode):
        self.u.mem_write(self.out,bytes([0xff])*24)
        self.run(0x336fed8,self.ctx,mode,self.out,self.out+4)
        idx=self.u.mem_read(self.out+4,1)[0]
        assert self.run(0x1488c60,self.out+8,idx)==1
        return idx,struct.unpack('<Q',self.u.mem_read(self.out+8,8))[0]

    def tone(self,row,col,manual,sel,mode,w):
        self.u.mem_write(self.ctx+0x114,struct.pack('<2I',16-w,w))
        self.u.mem_write(self.ctx+0x180,struct.pack('<I',mode))
        self.u.mem_write(self.ctx+0x1000,struct.pack('<BBBxI',row,col,manual,sel))
        return self.callout(0x3369648,80,self.ctx,self.ctx+0x1000,self.out)

    def callout(self,va,size,*args):
        self.u.mem_write(self.out-16,b'\xa5'*(size+32))
        self.run(va,*args)
        data=bytes(self.u.mem_read(self.out-16,size+32))
        assert data[:16]==data[-16:]==b'\xa5'*16
        return data[16:-16]

    def render(self,va,size,fill=0xa5):
        self.u.mem_write(self.out-16,bytes([fill])*(size+32))
        self.run(va,self.ctx,self.out)
        data=bytes(self.u.mem_read(self.out-16,size+32))
        assert data[:16]==data[-16:]==bytes([fill])*16
        return data[16:-16]

def tones():
    from itertools import product
    for sel in range(4):
        for mode,row,col,w in product(range(2),range(5),range(7),range(17)):
            yield row,col,0,sel,mode,w
        for mode,row,col,m in product(range(2),range(5),range(7),range(1,43)):
            yield row,col,m,sel,mode,8

def read_bank(root):
    from isp_overlay import packer
    return (root/'firmware/FWUP0034_XM5.DAT').read_bytes()[0x6602bc:0x6602bc+0x72000].translate(packer.COMPLEMENT)

def donor_tables(image7,bank):
    def read(va,n,width=1):
        pids=struct.unpack_from('<%dI'%n,image7,va-0x2d9b000)
        return [int.from_bytes(bank[p:p+width],'little') for p in pids]
    assert read(0x38b7bd0,20)[12:14]==[8,0] and read(0x38b7c20,20)[12:14]==[0,0]
    nn=struct.pack('<21H6B',*read(0x38b6758+7*84,21,2),*read(0x38b76c8+7*24,6))
    def signed(values,bits):
        assert max(values)<1<<bits
        return struct.pack('<%dh'%len(values),*(v-(1<<bits) if v>=1<<(bits-1) else v for v in values))
    def six(a,b):
        desc=bytearray(156)
        desc[1]=1
        key=int(a!=0)+2*int(b!=0)
        idx=bank[0x1f759+key]
        desc[2:26]=signed(read(0x38bbcd8+idx*48,12,2),13)
        row=image7[0x38bbcb0-0x2d9b000+3*a+b]
        for axis in range(6):
            pos=0x38bcab0+row*264+axis*44
            desc[26+3*axis:29+3*axis]=bytes(read(pos,3))
            desc[44+8*axis:52+8*axis]=signed(read(pos+12,4,2),11)
            desc[92+8*axis:100+8*axis]=signed(read(pos+28,4,2),15)
        struct.pack_into('<8H',desc,140,*read(0x38bbeb8+key*24,6,2),512,512)
        return bytes(desc)
    assert bank[0x1f755]==1
    return nn,b''.join(six(a,b) for a in range(3) for b in range(3))
