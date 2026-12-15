package crypto4s

import crypto4s.algorithm.ES384
import crypto4s.algorithm.P384
import java.math.BigInteger
import java.nio.charset.StandardCharsets.UTF_8
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey as JPrivateKey
import java.security.PublicKey as JPublicKey
import java.security.Signature as JSignature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.util.Base64
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.util.BigIntegers
import scala.compiletime.testing.typeChecks
import zio.Scope
import zio.ZIO
import zio.test.*

object KeyPairSpec extends ZIOSpecDefault {
  private def oaepWithSha256(label: Array[Byte] = Array.emptyByteArray) =
    new OAEPEncoding(new RSAEngine(), new SHA256Digest(), new SHA256Digest(), label)

  // RSA-3072 with OAEP SHA-256 fits 318 bytes; 106 chars stay within it even at 3 UTF-8 bytes each
  private val rsaPlaintext = Gen.stringBounded(0, 106)(Gen.unicodeChar)

  private val distinctContexts = (Gen.string <*> Gen.string).filter((bound, other) => bound != other)

  private def rsaCiphertext(bytes: Array[Byte]) = Encrypted[algorithm.RSAOAEP256, Array[Byte]](Blob.wrap(bytes))

  private def modulusBits(keyPair: KeyPair[algorithm.RSA]) =
    keyPair.publicKey.asJava.asInstanceOf[RSAPublicKey].getModulus.bitLength

  // ES384 signature of "padded" whose R and S both begin with 0x00, found by signing until it occurred (~1 in 65,536)
  private val zeroLedPublicKey = Base64.getDecoder.decode(
    "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEv5r1JEkwCmJipf0BgLjhGiVNnJNTmYxAhcQCatyrh3IZ+a8cxydBV1/uM6Ru7eRjtmlIJUeMUkiBdiqXDM5SQajO85eWdpcjtlt8O3MfpDFierGEm5j8UMZsU6dhYBUE"
  )
  private val zeroLedSignature = Base64.getDecoder.decode(
    "AJHVRlgmxXTMAlmPAreeicu9Htbu2rnhbWbnA+qBsMU6XLN+2jTqNC2zM9yPhDO2APsY9bCyYwmerL/JbCQGklLfzAkpCIZbXJ1noIxlrEvzio9ZyoSDInW0B8Ae4cLX"
  )

  private def es384Signature(bytes: Array[Byte]) = Signed[ES384, String](Blob.wrap(bytes))

  private def sha384(data: String) = MessageDigest.getInstance("SHA-384").digest(data.getBytes(UTF_8))

  private def p256KeyPair() = {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(new ECGenParameterSpec("secp256r1"))
    generator.generateKeyPair()
  }

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("KeyPairSpec") {
    suiteAll("RSA key generation") {
      test("generates a 3072-bit key by default") {
        assertTrue(modulusBits(KeyPair.RSA()) == 3072)
      }
      test("generates a 2048-bit key when asked for one") {
        assertTrue(modulusBits(KeyPair.RSA(keySize = 2048)) == 2048)
      }
    }

    suiteAll("P-384 keys") {
      test("generates a key on P-384") {
        val publicKey = KeyPair.P384().publicKey.asJava.asInstanceOf[ECPublicKey]

        assertTrue(publicKey.getParams.getOrder.bitLength == 384)
      }
      test("reads back a generated public key") {
        val keyPair = KeyPair.P384()

        assertTrue(PublicKey.P384(keyPair.publicKey.asJava.getEncoded) == Right(keyPair.publicKey))
      }
      test("reads back a generated private key") {
        val keyPair = KeyPair.P384()

        assertTrue(PrivateKey.P384(keyPair.privateKey.asJava.getEncoded) == Right(keyPair.privateKey))
      }
      test("rejects a public key on another curve") {
        assertTrue(PublicKey.P384(p256KeyPair().getPublic.getEncoded).isLeft)
      }
      test("rejects a private key on another curve") {
        assertTrue(PrivateKey.P384(p256KeyPair().getPrivate.getEncoded).isLeft)
      }
      test("rejects an RSA public key") {
        assertTrue(PublicKey.P384(KeyPair.RSA(keySize = 2048).publicKey.asJava.getEncoded).isLeft)
      }
      test("rejects an RSA private key") {
        assertTrue(PrivateKey.P384(KeyPair.RSA(keySize = 2048).privateKey.asJava.getEncoded).isLeft)
      }
      test("rejects bytes that are not a public key") {
        check(Gen.listOf(Gen.byte)) { bytes =>
          assertTrue(PublicKey.P384(bytes.toArray).isLeft)
        }
      }
      test("rejects bytes that are not a private key") {
        check(Gen.listOf(Gen.byte)) { bytes =>
          assertTrue(PrivateKey.P384(bytes.toArray).isLeft)
        }
      }
      test("deserializes a P-384 private key") {
        val keyPair = KeyPair.P384()

        assertTrue(keyPair.privateKey.blob.toByteArray.deserialize[PrivateKey[P384]] == Right(keyPair.privateKey))
      }
      test("a P-256 private key is reported as invalid key bytes") {
        assertTrue(
          p256KeyPair().getPrivate.getEncoded
            .deserialize[PrivateKey[P384]]
            .is(_.left)
            .isInstanceOf[DeserializationException.InvalidKeyBytes]
        )
      }
    }

    suiteAll("Java keys") {
      test("accepts an RSA public key") {
        val keyPair = KeyPair.RSA(keySize = 2048)

        assertTrue(PublicKey.RSA(keyPair.publicKey.asJava) == Right(keyPair.publicKey))
      }
      test("accepts an RSA private key") {
        val keyPair = KeyPair.RSA(keySize = 2048)

        assertTrue(PrivateKey.RSA(keyPair.privateKey.asJava) == Right(keyPair.privateKey))
      }
      test("accepts a P-384 public key") {
        val keyPair = KeyPair.P384()

        assertTrue(PublicKey.P384(keyPair.publicKey.asJava) == Right(keyPair.publicKey))
      }
      test("accepts a P-384 private key") {
        val keyPair = KeyPair.P384()

        assertTrue(PrivateKey.P384(keyPair.privateKey.asJava) == Right(keyPair.privateKey))
      }
      test("RSA rejects an EC public key") {
        assertTrue(PublicKey.RSA(KeyPair.P384().publicKey.asJava).isLeft)
      }
      test("RSA rejects an EC private key") {
        assertTrue(PrivateKey.RSA(KeyPair.P384().privateKey.asJava).isLeft)
      }
      test("RSA rejects an RSASSA-PSS public key") {
        assertTrue(PublicKey.RSA(KeyPairGenerator.getInstance("RSASSA-PSS").generateKeyPair().getPublic).isLeft)
      }
      test("RSA rejects an RSASSA-PSS private key") {
        assertTrue(PrivateKey.RSA(KeyPairGenerator.getInstance("RSASSA-PSS").generateKeyPair().getPrivate).isLeft)
      }
      test("RSA rejects a key named RSA that does not carry an RSA modulus") {
        val namedOnly = new JPublicKey {
          override def getAlgorithm: String    = "RSA"
          override def getFormat: String       = "X.509"
          override def getEncoded: Array[Byte] = Array.emptyByteArray
        }

        assertTrue(PublicKey.RSA(namedOnly).isLeft)
      }
      test("RSA rejects a null public key") {
        assertTrue(PublicKey.RSA(null: JPublicKey).isLeft)
      }
      test("RSA rejects a null private key") {
        assertTrue(PrivateKey.RSA(null: JPrivateKey).isLeft)
      }
      test("RSA rejects a public key that does not reveal its encoding") {
        val rsa    = KeyPair.RSA(keySize = 2048).publicKey.asJava.asInstanceOf[RSAPublicKey]
        val opaque = new RSAPublicKey {
          override def getModulus: BigInteger        = rsa.getModulus
          override def getPublicExponent: BigInteger = rsa.getPublicExponent
          override def getAlgorithm: String          = rsa.getAlgorithm
          override def getFormat: String             = null
          override def getEncoded: Array[Byte]       = null
        }

        assertTrue(PublicKey.RSA(opaque).isLeft)
      }
      test("RSA rejects a private key that does not reveal its encoding") {
        val rsa    = KeyPair.RSA(keySize = 2048).privateKey.asJava.asInstanceOf[RSAPrivateKey]
        val opaque = new RSAPrivateKey {
          override def getModulus: BigInteger         = rsa.getModulus
          override def getPrivateExponent: BigInteger = rsa.getPrivateExponent
          override def getAlgorithm: String           = rsa.getAlgorithm
          override def getFormat: String              = null
          override def getEncoded: Array[Byte]        = null
        }

        assertTrue(PrivateKey.RSA(opaque).isLeft)
      }
      test("P384 rejects a public key that does not reveal its encoding") {
        val p384   = KeyPair.P384().publicKey.asJava.asInstanceOf[ECPublicKey]
        val opaque = new ECPublicKey {
          override def getW: ECPoint              = p384.getW
          override def getParams: ECParameterSpec = p384.getParams
          override def getAlgorithm: String       = p384.getAlgorithm
          override def getFormat: String          = null
          override def getEncoded: Array[Byte]    = null
        }

        assertTrue(PublicKey.P384(opaque).isLeft)
      }
      test("P384 rejects a private key that does not reveal its encoding") {
        val p384   = KeyPair.P384().privateKey.asJava.asInstanceOf[ECPrivateKey]
        val opaque = new ECPrivateKey {
          override def getS: BigInteger           = p384.getS
          override def getParams: ECParameterSpec = p384.getParams
          override def getAlgorithm: String       = p384.getAlgorithm
          override def getFormat: String          = null
          override def getEncoded: Array[Byte]    = null
        }

        assertTrue(PrivateKey.P384(opaque).isLeft)
      }
      test("P384 rejects a public key on another curve") {
        assertTrue(PublicKey.P384(p256KeyPair().getPublic).isLeft)
      }
      test("P384 rejects a private key on another curve") {
        assertTrue(PrivateKey.P384(p256KeyPair().getPrivate).isLeft)
      }
      test("P384 rejects an EC key that carries no domain parameters") {
        // BouncyCastle's keys for an implicitlyCA curve report no parameters
        val implicitlyCA = new ECPublicKey {
          override def getW: ECPoint              = ECPoint.POINT_INFINITY
          override def getParams: ECParameterSpec = null
          override def getAlgorithm: String       = "EC"
          override def getFormat: String          = "X.509"
          override def getEncoded: Array[Byte]    = Array.emptyByteArray
        }

        assertTrue(PublicKey.P384(implicitlyCA).isLeft)
      }
      test("P384 rejects an RSA public key") {
        assertTrue(PublicKey.P384(KeyPair.RSA(keySize = 2048).publicKey.asJava).isLeft)
      }
      test("P384 rejects an RSA private key") {
        assertTrue(PrivateKey.P384(KeyPair.RSA(keySize = 2048).privateKey.asJava).isLeft)
      }
    }

    suiteAll("encrypt and decrypt") {
      test("string: algorithm=RSA") {
        val keyPair = KeyPair.RSA()

        checkAll(Gen.string) { data =>
          val encrypted = keyPair.encrypt(data)
          val decrypted = keyPair.decrypt(encrypted)

          for {
            decrypted <- ZIO.fromEither(decrypted)
          } yield {
            assertTrue(
              data == decrypted
            )
          }
        }
      }
      test("secretKey: algorithm=RSA") {
        val dek     = SecretKey.AES()
        val keyPair = KeyPair.RSA()

        check(Gen.string) { data =>
          val encryptedData      = dek.encrypt(data)
          val encryptedSecretKey = keyPair.encrypt(dek)

          for {
            decryptedSecretKey <- keyPair.decrypt(encryptedSecretKey)
            decryptedData      <- decryptedSecretKey.decrypt(encryptedData)
          } yield {
            assertTrue(data == decryptedData)
          }
        }
      }
    }

    test("decrypting with another key fails authentication") {
      val encrypted = KeyPair.RSA().encrypt("secret")

      assertTrue(KeyPair.RSA().decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
    }

    test("bytes that are not a PKCS#8 RSA private key are reported as invalid key bytes") {
      assertTrue(
        "not a key"
          .getBytes("UTF-8")
          .deserialize[PrivateKey[algorithm.RSA]]
          .is(_.left)
          .isInstanceOf[DeserializationException.InvalidKeyBytes]
      )
    }

    suiteAll("context") {
      test("decrypts with the same context") {
        val keyPair = KeyPair.RSA()

        check(rsaPlaintext, Gen.string) { (data, context) =>
          val encrypted = keyPair.encrypt(data, context = context)

          assertTrue(keyPair.decrypt(encrypted, context = context) == Right(data))
        }
      }
      test("rejects a different context") {
        val keyPair = KeyPair.RSA()

        check(rsaPlaintext, distinctContexts) { case (data, (bound, other)) =>
          val encrypted = keyPair.encrypt(data, context = bound)

          assertTrue(keyPair.decrypt(encrypted, context = other).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("rejects a missing context") {
        val keyPair = KeyPair.RSA()

        check(rsaPlaintext, Gen.string1(Gen.unicodeChar)) { (data, context) =>
          val encrypted = keyPair.encrypt(data, context = context)

          assertTrue(keyPair.decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("rejects a context the ciphertext was not bound to") {
        val keyPair = KeyPair.RSA()

        check(rsaPlaintext, Gen.string1(Gen.unicodeChar)) { (data, context) =>
          val encrypted = keyPair.encrypt(data)

          assertTrue(keyPair.decrypt(encrypted, context = context).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("treats an empty context as no context") {
        val keyPair = KeyPair.RSA()

        check(rsaPlaintext) { data =>
          val boundToEmpty: Encrypted[algorithm.RSAOAEP256, String] = keyPair.encrypt(data, context = "")
          val unbound: Encrypted[algorithm.RSAOAEP256, String]      = keyPair.encrypt(data)

          assertTrue(
            keyPair.decrypt(boundToEmpty) == Right(data),
            keyPair.decrypt(unbound, context = "") == Right(data)
          )
        }
      }
    }

    suiteAll("RSA ciphertext format") {
      test("a PKCS#1 v1.5 block forged from the public key is not accepted") {
        val keyPair   = KeyPair.RSA()
        val publicKey = keyPair.publicKey.asJava.asInstanceOf[RSAPublicKey]
        val keyLength = (publicKey.getModulus.bitLength + 7) / 8

        val message = "forged".getBytes("UTF-8")
        val filler  = Array.fill[Byte](keyLength - message.length - 3)(0x42)
        val block   = Array[Byte](0x00, 0x02) ++ filler ++ Array[Byte](0x00) ++ message

        val forged = new BigInteger(1, block).modPow(publicKey.getPublicExponent, publicKey.getModulus)

        val decrypted = keyPair.decrypt(rsaCiphertext(BigIntegers.asUnsignedByteArray(keyLength, forged)))

        assertTrue(decrypted.is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
      }
      test("decrypts OAEP SHA-256 ciphertext from another implementation") {
        val keyPair   = KeyPair.RSA()
        val plaintext = "interoperable".getBytes("UTF-8")

        val encoding = oaepWithSha256()
        encoding.init(true, PublicKeyFactory.createKey(keyPair.publicKey.asJava.getEncoded))
        val ciphertext = encoding.processBlock(plaintext, 0, plaintext.length)

        val decrypted = keyPair.decrypt(rsaCiphertext(ciphertext))

        assertTrue(decrypted.map(_.toSeq) == Right(plaintext.toSeq))
      }
      test("produces OAEP SHA-256 ciphertext another implementation can decrypt") {
        val keyPair   = KeyPair.RSA()
        val plaintext = "interoperable"

        val encrypted: Encrypted[algorithm.RSAOAEP256, String] = keyPair.encrypt(plaintext)
        val ciphertext                                         = encrypted.blob.toByteArray

        val encoding = oaepWithSha256()
        encoding.init(false, PrivateKeyFactory.createKey(keyPair.privateKey.asJava.getEncoded))
        val decrypted = encoding.processBlock(ciphertext, 0, ciphertext.length)

        assertTrue(new String(decrypted, "UTF-8") == plaintext)
      }
      test("binds the context as the OAEP label for another implementation") {
        val keyPair   = KeyPair.RSA()
        val plaintext = "interoperable"

        val ciphertext = keyPair.encrypt(plaintext, context = "users/42").blob.toByteArray

        val encoding = oaepWithSha256(label = "users/42".getBytes("UTF-8"))
        encoding.init(false, PrivateKeyFactory.createKey(keyPair.privateKey.asJava.getEncoded))
        val decrypted = encoding.processBlock(ciphertext, 0, ciphertext.length)

        assertTrue(new String(decrypted, "UTF-8") == plaintext)
      }
      test("decrypts OAEP ciphertext labelled by another implementation") {
        val keyPair   = KeyPair.RSA()
        val plaintext = "interoperable".getBytes("UTF-8")

        val encoding = oaepWithSha256(label = "users/42".getBytes("UTF-8"))
        encoding.init(true, PublicKeyFactory.createKey(keyPair.publicKey.asJava.getEncoded))
        val ciphertext = encoding.processBlock(plaintext, 0, plaintext.length)

        val decrypted = keyPair.decrypt(rsaCiphertext(ciphertext), context = "users/42")

        assertTrue(decrypted.map(_.toSeq) == Right(plaintext.toSeq))
      }
      test("ciphertext not exactly the modulus length is reported as invalid ciphertext") {
        val keyPair    = KeyPair.RSA()
        val ciphertext = keyPair.encrypt("secret").blob.toByteArray

        val truncated = ciphertext.dropRight(1)
        val extended  = ciphertext :+ 0x00.toByte

        checkAll(Gen.fromIterable(Seq(truncated, extended, Array.emptyByteArray))) { malformed =>
          assertTrue(keyPair.decrypt(rsaCiphertext(malformed)).is(_.left).isInstanceOf[DecryptionException.InvalidCiphertext])
        }
      }
      test("tampered ciphertext of the modulus length fails authentication") {
        val keyPair    = KeyPair.RSA()
        val ciphertext = keyPair.encrypt("secret").blob.toByteArray

        val tampered = ciphertext.updated(ciphertext.length - 1, (ciphertext.last ^ 0x01).toByte)

        assertTrue(keyPair.decrypt(rsaCiphertext(tampered)).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
      }
      test("a ciphertext that names only the key algorithm does not compile as decryptable") {
        val namingScheme = typeChecks("""KeyPair.RSA().decrypt(Encrypted[algorithm.RSAOAEP256, String](Blob.wrap(Array.emptyByteArray)))""")
        val namingKeyOnly = typeChecks("""KeyPair.RSA().decrypt(Encrypted[algorithm.RSA, String](Blob.wrap(Array.emptyByteArray)))""")

        assertTrue(namingScheme, !namingKeyOnly)
      }
    }

    suiteAll("sign and verify") {
      test("string: algorithm=RSA") {
        val keyPair = KeyPair.RSA()

        checkAll(Gen.const("test")) { data =>
          val signature = keyPair.sign(data)
          val verified  = keyPair.verify(data, signature)

          assertTrue(verified)
        }
      }
      test("secretKey: algorithm=RSA") {
        val dek     = SecretKey.AES()
        val keyPair = KeyPair.RSA()

        check(Gen.string) { data =>
          val encryptedData      = dek.encrypt(data)
          val encryptedSecretKey = keyPair.encrypt(dek)

          for {
            decryptedSecretKey <- keyPair.decrypt(encryptedSecretKey)
            decryptedData      <- decryptedSecretKey.decrypt(encryptedData)
            signature = keyPair.sign(decryptedData)
          } yield {
            assertTrue(keyPair.verify(decryptedData, signature))
          }
        }
      }

      suiteAll("ES384") {
        test("verifies what it signed") {
          val keyPair = KeyPair.P384()

          check(Gen.string) { data =>
            assertTrue(keyPair.verify(data, keyPair.sign[String, ES384](data)))
          }
        }
        test("signs in the 96-byte JOSE R||S form") {
          val signature = KeyPair.P384().sign[String, ES384]("data")

          assertTrue(signature.underlying.toByteArray.length == 96)
        }
        test("rejects a modified value") {
          val keyPair = KeyPair.P384()

          assertTrue(!keyPair.verify("modified", es384Signature(keyPair.sign[String, ES384]("data").underlying.toByteArray)))
        }
        test("rejects a signature made by another key") {
          val signature = KeyPair.P384().sign[String, ES384]("data")

          assertTrue(!KeyPair.P384().verify("data", signature))
        }
        test("rejects a DER-encoded signature") {
          val keyPair = KeyPair.P384()

          val signer = JSignature.getInstance("SHA384withECDSA")
          signer.initSign(keyPair.privateKey.asJava)
          signer.update("data".getBytes(UTF_8))

          assertTrue(!keyPair.verify("data", es384Signature(signer.sign())))
        }
        test("rejects a signature of the wrong length or with components outside the curve order") {
          val keyPair   = KeyPair.P384()
          val signature = keyPair.sign[String, ES384]("data").underlying.toByteArray

          val malformed: Seq[Array[Byte]] = Seq(
            signature.dropRight(1),
            signature :+ 0x00.toByte,
            Array.emptyByteArray,
            Array.fill[Byte](96)(0),
            Array.fill[Byte](96)(0xff.toByte)
          )

          checkAll(Gen.fromIterable(malformed)) { malformed =>
            assertTrue(!keyPair.verify("data", es384Signature(malformed)))
          }
        }
        test("verifies an R||S signature from another implementation") {
          val keyPair = KeyPair.P384()

          check(Gen.string) { data =>
            val signer = new ECDSASigner()
            signer.init(true, PrivateKeyFactory.createKey(keyPair.privateKey.asJava.getEncoded))
            val Array(r, s) = signer.generateSignature(sha384(data)): @unchecked

            val joseSignature = BigIntegers.asUnsignedByteArray(48, r) ++ BigIntegers.asUnsignedByteArray(48, s)

            assertTrue(keyPair.verify(data, es384Signature(joseSignature)))
          }
        }
        test("produces a signature another implementation verifies as R||S") {
          val keyPair = KeyPair.P384()

          check(Gen.string) { data =>
            val signature = keyPair.sign[String, ES384](data).underlying.toByteArray
            val (r, s)    = signature.splitAt(48)

            val verifier = new ECDSASigner()
            verifier.init(false, PublicKeyFactory.createKey(keyPair.publicKey.asJava.getEncoded))

            assertTrue(verifier.verifySignature(sha384(data), new BigInteger(1, r), new BigInteger(1, s)))
          }
        }
        test("verifies a signature whose R and S both begin with a zero byte") {
          for {
            publicKey <- ZIO.fromEither(PublicKey.P384(zeroLedPublicKey))
          } yield assertTrue(publicKey.verify("padded", es384Signature(zeroLedSignature)))
        }
        test("rejects a signature shortened by stripping the leading zeros of R and S") {
          val (r, s)    = zeroLedSignature.splitAt(48)
          val shortened = r.drop(1) ++ s.drop(1)

          for {
            publicKey <- ZIO.fromEither(PublicKey.P384(zeroLedPublicKey))
          } yield assertTrue(!publicKey.verify("padded", es384Signature(shortened)))
        }
        test("signs only with a P-384 key") {
          val fitting  = typeChecks("""KeyPair.P384().sign[String, algorithm.ES384]("data")""")
          val mismatch = typeChecks("""KeyPair.RSA().sign[String, algorithm.ES384]("data")""")

          assertTrue(fitting, !mismatch)
        }
      }
    }
  }
}
