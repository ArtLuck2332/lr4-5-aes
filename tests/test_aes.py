import tempfile,unittest,sqlite3
from pathlib import Path
from aes_lab import encrypt,decrypt,params,parse,operate
class Tests(unittest.TestCase):
    def setUp(self): self.t=tempfile.TemporaryDirectory();self.d=Path(self.t.name);self.db=self.d/'keys'
    def tearDown(self): self.t.cleanup()
    def test_modes_sizes(self):
        for mode in ('GCM','CBC','CTR'):
            for bits in (128,192,256):
                with self.subTest(mode=mode,bits=bits): self.assertEqual(decrypt(encrypt(b'odd bytes!','test',mode,bits,self.db),'test'),b'odd bytes!')
    def test_empty(self):
        for mode in ('GCM','CBC','CTR'): self.assertEqual(decrypt(encrypt(b'','test',mode,db=self.db),'test'),b'')
    def test_tamper(self):
        for mode in ('GCM','CBC','CTR'):
            b=bytearray(encrypt(b'hello','test',mode,db=self.db)); b[-1]^=1
            with self.assertRaises(Exception): decrypt(bytes(b),'test')
    def test_password(self):
        with self.assertRaises(Exception): decrypt(encrypt(b'hello','test',db=self.db),'wrong')
    def test_unique(self):
        a=encrypt(b'x','test',db=self.db);b=encrypt(b'x','test',db=self.db); self.assertNotEqual(parse(a)[0]['salt'],parse(b)[0]['salt']);self.assertNotEqual(parse(a)[0]['key_id'],parse(b)[0]['key_id']);
        with sqlite3.connect(self.db) as c: self.assertEqual(c.execute("SELECT count(*) FROM used WHERE state='spent'").fetchone()[0],2)
    def test_invalid(self):
        for args in [('CBC',100,128,'auto'),('GCM',256,256,'auto'),('CTR',256,128,'PKCS7')]:
            with self.assertRaises(ValueError): params(*args)
    def test_header(self):
        b=encrypt(b'hello','test',db=self.db);b=b.replace(b'"bits":256',b'"bits":192',1)
        with self.assertRaises(Exception): decrypt(b,'test')
    def test_no_output(self):
        src=self.d/'src';dst=self.d/'dst';log=self.d/'log';src.write_bytes(encrypt(b'hello','test',db=self.db))
        with self.assertRaises(Exception): operate('decrypt',src,dst,'wrong',db=self.db,log=log)
        self.assertFalse(dst.exists());self.assertIn('"result": "error"',log.read_text())
