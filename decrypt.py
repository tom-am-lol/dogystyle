import base64,hashlib,struct,sys
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes

K=base64.b64decode("BgIAAACkAABSU0ExAAgAAAEAAQDNiuMM+XiH3Vd9HNY2dGW8GFAvI6pQ6CaABZZ2MB5tcItRRqlo0MnUJN6eRdAM9F66QhoVDJFytzcbj4n5QPFkygFcQ0jrRRI0NUoPZIwzk7y5ayJmjPie9dBXDcHkaQVnnjL1c7YxAVW2EACRj14Kv7PbMbv3o5x/U43FseU0srFuED2uAZ4UWgKMNTnAoz0W1xqr5OXBbzuU4KNFXy4ySK/oAQIPw14tiUq28k+srUchUgPfvY33XD+sdVO43GFKxkKmH9IFwlBTMzMEab0IXZfbj33SQ5dsAQpPqktZIp8fkVkX+cYKCoBQK4aQsNoeJIc/wpYpnyVg1q/dPPKx==")
N=int.from_bytes(K[20:276],'little')

def mgf1(s,n):
 return b''.join(hashlib.sha256(s+struct.pack('>I',i)).digest() for i in range((n+31)//32))[:n]

def dec(p,o=None):
 f=open(p,'rb').read()
 assert f[:4]==b'\xa5\xa5\xa5\xa5'
 h=bytearray(f[:0xC00]);h[0x130:0x230]=b'\0'*256
 e=pow(int.from_bytes(f[0x130:0x230],'little'),65537,N).to_bytes(256,'big')
 if e[-1]==0xBC:
  s=e[223:255];d=bytearray(a^b for a,b in zip(e[:223],mgf1(s,223)));d[0]&=~0x80
  t=bytes(d[d.index(1)+1:])
  assert hashlib.sha256(b'\0'*8+hashlib.sha256(f[0xC00:]).digest()+t).digest()==s
  c=f[0xC00:]
  b=Cipher(algorithms.AES(t[:16]),modes.CBC(t[16:32])).decryptor().update(c[:len(c)&~15])
 else:
  assert hashlib.md5(f[0x1040:]).digest()==f[0x30:0x40]
  b=f[0xC00:]
 assert b'"up-ptn-table"' in b[0x400:0x1400]
 open(o or p+'.dec','wb').write(h+b)

dec(sys.argv[1],sys.argv[2] if len(sys.argv)>2 else None)
