package crypto4s

import java.math.BigInteger
import java.security.interfaces.RSAPublicKey
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.engines.RSAEngine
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

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("KeyPairSpec") {
    suiteAll("RSA key generation") {
      test("generates a 3072-bit key by default") {
        assertTrue(modulusBits(KeyPair.RSA()) == 3072)
      }
      test("generates a 2048-bit key when asked for one") {
        assertTrue(modulusBits(KeyPair.RSA(keySize = 2048)) == 2048)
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
    }
  }
}
