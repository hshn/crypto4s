package crypto4s

import crypto4s.algorithm.ES384
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.pkcs.RSAESOAEPparams
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import zio.Scope
import zio.test.*

object BouncyCastleKeySpec extends ZIOSpecDefault {
  private val bouncyCastle = new BouncyCastleProvider()

  private def p384KeyPair(algorithm: String) = {
    val generator = KeyPairGenerator.getInstance(algorithm, bouncyCastle)
    generator.initialize(new ECGenParameterSpec("secp384r1"))
    generator.generateKeyPair()
  }

  private val oaepOnly = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP, new RSAESOAEPparams())

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("BouncyCastle keys") {
    test("a P-384 key pair signs and verifies whatever algorithm name it was generated under") {
      checkAll(Gen.fromIterable(Seq("EC", "ECDSA", "ECDH"))) { name =>
        val keyPair = p384KeyPair(name)

        val verified = for {
          privateKey <- PrivateKey.P384(keyPair.getPrivate)
          publicKey  <- PublicKey.P384(keyPair.getPublic)
        } yield publicKey.verify("data", privateKey.sign[String, ES384]("data"))

        assertTrue(verified == Right(true))
      }
    }
    test("RSA rejects a public key restricted to OAEP") {
      val rsa         = SubjectPublicKeyInfo.getInstance(KeyPair.RSA(keySize = 2048).publicKey.asJava.getEncoded)
      val encoded     = new SubjectPublicKeyInfo(oaepOnly, rsa.parsePublicKey()).getEncoded
      val oaepOnlyKey = KeyFactory.getInstance("RSA", bouncyCastle).generatePublic(new X509EncodedKeySpec(encoded))

      assertTrue(oaepOnlyKey.getAlgorithm == "RSA", PublicKey.RSA(oaepOnlyKey).isLeft)
    }
    test("RSA rejects a private key restricted to OAEP") {
      val rsa         = PrivateKeyInfo.getInstance(KeyPair.RSA(keySize = 2048).privateKey.asJava.getEncoded)
      val encoded     = new PrivateKeyInfo(oaepOnly, rsa.parsePrivateKey()).getEncoded
      val oaepOnlyKey = KeyFactory.getInstance("RSA", bouncyCastle).generatePrivate(new PKCS8EncodedKeySpec(encoded))

      assertTrue(oaepOnlyKey.getAlgorithm == "RSA", PrivateKey.RSA(oaepOnlyKey).isLeft)
    }
  }
}
