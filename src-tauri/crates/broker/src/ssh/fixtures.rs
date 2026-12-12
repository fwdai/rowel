//! Keys for the SSH agent's tests: made here from fixed seeds, so every run
//! signs with the same ones; an RSA key `ssh-keygen` wrote, since no RSA key
//! can be made in a build without RSA; and an ECDSA key it wrote.

use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{Cipher, Kdf, LineEnding, PrivateKey};

/// An Ed25519 key from `seed`, with `comment`.
pub fn ed25519(seed: u8, comment: &str) -> PrivateKey {
    let pair = Ed25519Keypair::from_seed(&[seed; 32]);
    PrivateKey::new(KeypairData::Ed25519(pair), comment).unwrap()
}

/// `key` in OpenSSH's form, as an `ssh` item holds it.
pub fn openssh(key: &PrivateKey) -> String {
    key.to_openssh(LineEnding::LF).unwrap().to_string()
}

/// `key` in OpenSSH's form, encrypted under `passphrase` as `ssh-keygen`
/// encrypts one — with one bcrypt round, so the tests stay quick.
pub fn encrypted(key: &PrivateKey, passphrase: &str) -> String {
    let kdf = Kdf::Bcrypt {
        salt: vec![7; 16],
        rounds: 1,
    };
    openssh(
        &key.encrypt_with(Cipher::Aes256Ctr, kdf, 7, passphrase)
            .unwrap(),
    )
}

/// A throwaway RSA key `ssh-keygen` wrote.
pub const OPENSSH_RSA: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAIEAxKHe2s9qukhhQ0/EI8e/MqwDm+o9IPCJ4+QCb1NnJ23LHP9UUdeM
wBqbyNcGMNHc9Lm2YOLABE2SLSGHgskFIeiApyr0ZlviRqgYZxsSreWnbBOcb41jtkvSbQ
fQ+M8Uk49zO7DMs2lgLl9AGs9dBTNgVTgT9ve3WnSQMNRWNIkAAAIACybC4AsmwuAAAAAH
c3NoLXJzYQAAAIEAxKHe2s9qukhhQ0/EI8e/MqwDm+o9IPCJ4+QCb1NnJ23LHP9UUdeMwB
qbyNcGMNHc9Lm2YOLABE2SLSGHgskFIeiApyr0ZlviRqgYZxsSreWnbBOcb41jtkvSbQfQ
+M8Uk49zO7DMs2lgLl9AGs9dBTNgVTgT9ve3WnSQMNRWNIkAAAADAQABAAAAgQCdQ9m5p6
r00m74JxP4igmhvXIlgXLipX+jhPltkIcwQd/xkUUfMAainqV6PH/3C+Js2RvE4ZYx2tjO
v8JiF+TBkwIzwQjVNtPoJSXibMla8lro7TfC4yjYQ8PbdcW1rFnp+n3wmn1vseFp4kv87+
uM6xOCkIEvjlv7MDnuCcu/AQAAAEAH3dPZGPgQ6eBc474hz/oUdfFsJKDWnlpQw4wfjI9p
rsExEZHICi1KDq4Ap5V1epaGvY+SFk+yZ3b6QLIEjG1MAAAAQQDkNVUeLQeXC9wSqjGfy9
53mIxcq8F7yxZJm/8vaWuDn5zv8ockGd5fFxl1rOKIYxJ7EEUM78W41xE36Yd58qh3AAAA
QQDclB4lfS5SO9o1FqaLARFniyVhInUMYaJKl8zmTvVzY/mmLzmWeeTAHw+UmpGxrgHs+t
HKOXJ/heenSu3KAkr/AAAACXJzYUByb3dlbAE=
-----END OPENSSH PRIVATE KEY-----
";

/// A throwaway ECDSA P-384 key `ssh-keygen` wrote.
pub const OPENSSH_P384: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQRRbRIMvMMiZCN+Abf0EqK+WriXgYLo
rodqjkGJXMTw+1UNuBT6V/3TxMyInU23Bx26c8kbd9Bix/hVw4Y8wPXtlPWXVRjH7HcM5O
KCUnaeb4aUayX9aCOKZHHOJZqSJ+0AAADQNNtt4jTbbeIAAAATZWNkc2Etc2hhMi1uaXN0
cDM4NAAAAAhuaXN0cDM4NAAAAGEEUW0SDLzDImQjfgG39BKivlq4l4GC6K6Hao5BiVzE8P
tVDbgU+lf908TMiJ1NtwcdunPJG3fQYsf4VcOGPMD17ZT1l1UYx+x3DOTiglJ2nm+GlGsl
/WgjimRxziWakiftAAAAMQDF+iWJ/uDKcNu5StxfMjexA7IOAcjQhWN6tY1Pt3iFke9i6f
deAgqSWCIvw2iMCvMAAAAAAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";
