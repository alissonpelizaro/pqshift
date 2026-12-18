using System.Security.Cryptography;

class Keys
{
    void Make()
    {
        using var rsa = RSA.Create(2048); // expect: RSA
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ECDSA
        using var ecdh = ECDiffieHellman.Create(); // expect: ECDH
        var tdes = new TripleDESCryptoServiceProvider(); // expect: 3DES
        var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: ML-KEM-768
    }
}
