package crypto4s

import crypto4s.algorithm.MLKEM1024
import crypto4s.algorithm.MLKEM512
import crypto4s.algorithm.MLKEM768
import crypto4s.algorithm.MLKEMAESGCM
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KEM
import org.bouncycastle.jce.provider.BouncyCastleProvider
import scala.compiletime.testing.typeChecks
import scala.util.Try
import zio.Scope
import zio.ZIO
import zio.test.*

object MLKEMSpec extends ZIOSpecDefault {
  private val parameterSets = Gen.fromIterable(Seq(MLKEM512, MLKEM768, MLKEM1024))

  // The givens read the parameter set from its singleton type, which a generated value widened to MLKEM no longer carries
  private def withParameterSet[A](parameterSet: algorithm.MLKEM)(body: [K <: algorithm.MLKEM] => K => ValueOf[K] ?=> A): A =
    parameterSet match {
      case MLKEM512  => body(MLKEM512)
      case MLKEM768  => body(MLKEM768)
      case MLKEM1024 => body(MLKEM1024)
    }

  private def eachParameterSet(body: [K <: algorithm.MLKEM] => K => ValueOf[K] ?=> TestResult) =
    check(parameterSets)(withParameterSet(_)(body))

  private val distinctContexts = (Gen.string <*> Gen.string).filter((bound, other) => bound != other)

  private def ciphertext(bytes: Array[Byte]) = Encrypted[MLKEMAESGCM, String](Blob.wrap(bytes))

  private val publicKeyLength: Map[algorithm.MLKEM, Int] = Map(MLKEM512 -> 822, MLKEM768 -> 1206, MLKEM1024 -> 1590)

  private val encapsulationLength: Map[algorithm.MLKEM, Int] = Map(MLKEM512 -> 768, MLKEM768 -> 1088, MLKEM1024 -> 1568)

  private val jcaName: Map[algorithm.MLKEM, String] = Map(MLKEM512 -> "ML-KEM-512", MLKEM768 -> "ML-KEM-768", MLKEM1024 -> "ML-KEM-1024")

  private val bouncyCastle = new BouncyCastleProvider()

  private def bouncyCastlePublicKey(key: PublicKey[?]) =
    KeyFactory.getInstance("ML-KEM", bouncyCastle).generatePublic(new X509EncodedKeySpec(key.asJava.getEncoded))

  private def bouncyCastlePrivateKey(key: PrivateKey[?]) =
    KeyFactory.getInstance("ML-KEM", bouncyCastle).generatePrivate(new PKCS8EncodedKeySpec(key.asJava.getEncoded))

  // Every single-byte inversion, every truncation, and one trailing byte
  private def damaged(encoded: Array[Byte]) = Gen.fromIterable(
    encoded.indices.map(i => encoded.updated(i, (encoded(i) ^ 0xff).toByte)) ++ encoded.indices.map(encoded.take) :+ (encoded :+ 0.toByte)
  )

  private def thrown[A](outcome: => A) = Try(outcome).failed.toOption.map(_.toString)

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("ML-KEM") {
    test("generates a key pair of the requested parameter set") {
      check(parameterSets) { parameterSet =>
        val encoded = KeyPair.MLKEM(parameterSet).publicKey.asJava.getEncoded
        val decoded = KeyFactory.getInstance(jcaName(parameterSet)).generatePublic(new X509EncodedKeySpec(encoded))

        assertTrue(encoded.length == publicKeyLength(parameterSet), decoded.getEncoded sameElements encoded)
      }
    }

    suiteAll("key encapsulation") {
      test("decapsulating recovers the encapsulated secret") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val keyPair                                   = KeyPair.MLKEM(parameterSet)
            val Encapsulated(sharedSecret, encapsulation) = keyPair.encapsulate()

            assertTrue(
              keyPair.decapsulate(encapsulation) == sharedSecret,
              encapsulation.blob.length == encapsulationLength(parameterSet)
            )
          }
        )
      }
      test("another key pair's private key does not recover the secret") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val Encapsulated(sharedSecret, encapsulation) = KeyPair.MLKEM(parameterSet).encapsulate()
            val other                                     = KeyPair.MLKEM(parameterSet)

            assertTrue(other.decapsulate(encapsulation) != sharedSecret)
          }
        )
      }
      test("decapsulates an encapsulation made by another implementation") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val keyPair   = KeyPair.MLKEM(parameterSet)
            val theirs    = KEM.getInstance("ML-KEM", bouncyCastle).newEncapsulator(bouncyCastlePublicKey(keyPair.publicKey)).encapsulate()
            val recovered = Encapsulation(parameterSet, theirs.encapsulation).map(keyPair.decapsulate(_).toByteArray)
            val theirSecret = theirs.key.getEncoded

            assertTrue(recovered.map(Blob(_)) == Right(Blob(theirSecret)))
          }
        )
      }
      test("produces an encapsulation another implementation decapsulates") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val keyPair                                   = KeyPair.MLKEM(parameterSet)
            val Encapsulated(sharedSecret, encapsulation) = keyPair.encapsulate()
            val theirSecret                               = KEM
              .getInstance("ML-KEM", bouncyCastle)
              .newDecapsulator(bouncyCastlePrivateKey(keyPair.privateKey))
              .decapsulate(encapsulation.blob.toByteArray)
              .getEncoded

            assertTrue(Blob(theirSecret) == Blob(sharedSecret.toByteArray))
          }
        )
      }
      test("rejects an encapsulation of the wrong length") {
        check(parameterSets, Gen.int(0, 2000)) { (parameterSet, length) =>
          val result = Encapsulation(parameterSet, new Array[Byte](length))

          assertTrue(length == encapsulationLength(parameterSet) || result.is(_.left).isInstanceOf[IllegalArgumentException])
        }
      }
      test("an encapsulation for one parameter set does not compile as decapsulatable by another") {
        val sameSet  = typeChecks("""KeyPair.MLKEM(MLKEM1024).decapsulate(KeyPair.MLKEM(MLKEM1024).encapsulate().encapsulation)""")
        val otherSet = typeChecks("""KeyPair.MLKEM(MLKEM1024).decapsulate(KeyPair.MLKEM(MLKEM768).encapsulate().encapsulation)""")

        assertTrue(sameSet, !otherSet)
      }
      test("does not reveal the secret in its string form") {
        val Encapsulated(sharedSecret, _) = KeyPair.MLKEM(MLKEM1024).encapsulate()

        assertTrue(sharedSecret.toString == "SharedSecret(<redacted>)")
      }
      test("a key of another parameter set wrapped with fromJava is refused with InvalidKeyException") {
        val keyPair                        = KeyPair.MLKEM(MLKEM768)
        val Encapsulated(_, encapsulation) = KeyPair.MLKEM(MLKEM1024).encapsulate()
        def refused(outcome: => Any)       = Try(outcome).failed.toOption.exists(_.isInstanceOf[InvalidKeyException])

        assertTrue(
          refused(PublicKey.fromJava[MLKEM1024](keyPair.publicKey.asJava).encapsulate()),
          refused(PrivateKey.fromJava[MLKEM1024](keyPair.privateKey.asJava).decapsulate(encapsulation))
        )
      }
      test("does not reveal the secret in its hash code") {
        val Encapsulated(sharedSecret, _) = KeyPair.MLKEM(MLKEM1024).encapsulate()
        val Encapsulated(other, _)        = KeyPair.MLKEM(MLKEM1024).encapsulate()

        assertTrue(sharedSecret != other, sharedSecret.hashCode == other.hashCode)
      }
      test("altering the bytes read out of a secret does not alter the secret") {
        val Encapsulated(sharedSecret, _) = KeyPair.MLKEM(MLKEM1024).encapsulate()
        val original                      = Blob(sharedSecret.toByteArray)
        val read                          = sharedSecret.toByteArray
        read(0) = (read(0) ^ 1).toByte

        assertTrue(Blob(sharedSecret.toByteArray) == original)
      }
      test("altering the bytes an encapsulation was built from does not alter it") {
        val keyPair                                   = KeyPair.MLKEM(MLKEM1024)
        val Encapsulated(sharedSecret, encapsulation) = keyPair.encapsulate()
        val bytes                                     = encapsulation.blob.toByteArray
        val rebuilt                                   = Encapsulation(MLKEM1024, bytes)
        bytes(0) = (bytes(0) ^ 1).toByte

        assertTrue(rebuilt.map(keyPair.decapsulate) == Right(sharedSecret))
      }
      test("the secret works as an AES-256 key") {
        val Encapsulated(sharedSecret, _) = KeyPair.MLKEM(MLKEM1024).encapsulate()
        val aesKey                        = sharedSecret.toAESKey.asJava.getEncoded

        assertTrue(aesKey.length == 32, aesKey sameElements sharedSecret.toByteArray)
      }
    }

    suiteAll("ML-KEM keys") {
      test("reads back a generated public key") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val keyPair = KeyPair.MLKEM(parameterSet)
            val result  = PublicKey.MLKEM(parameterSet, keyPair.publicKey.asJava.getEncoded).map { publicKey =>
              val Encapsulated(sharedSecret, encapsulation) = publicKey.encapsulate()
              keyPair.decapsulate(encapsulation) == sharedSecret
            }

            assertTrue(result == Right(true))
          }
        )
      }
      test("reads back a generated private key") {
        eachParameterSet([K <: algorithm.MLKEM] =>
          (parameterSet: K) => {
            val keyPair                                   = KeyPair.MLKEM(parameterSet)
            val Encapsulated(sharedSecret, encapsulation) = keyPair.encapsulate()
            val result = PrivateKey.MLKEM(parameterSet, keyPair.privateKey.asJava.getEncoded).map(_.decapsulate(encapsulation))

            assertTrue(result == Right(sharedSecret))
          }
        )
      }
      test("reads a private key encoded with the expanded key by another implementation") {
        val theirs         = KeyPairGenerator.getInstance("ML-KEM-1024", bouncyCastle).generateKeyPair()
        val encodedPrivate = theirs.getPrivate.getEncoded

        for {
          publicKey  <- ZIO.fromEither(PublicKey.MLKEM(MLKEM1024, theirs.getPublic.getEncoded))
          privateKey <- ZIO.fromEither(PrivateKey.MLKEM(MLKEM1024, encodedPrivate))
        } yield {
          val Encapsulated(sharedSecret, encapsulation) = publicKey.encapsulate()

          assertTrue(encodedPrivate.length == 3266, privateKey.decapsulate(encapsulation) == sharedSecret)
        }
      }
      test("rejects a public key of another parameter set") {
        check(parameterSets, parameterSets) { (parameterSet, other) =>
          val result = PublicKey.MLKEM(parameterSet, KeyPair.MLKEM(other).publicKey.asJava.getEncoded)

          assertTrue(result.isLeft == (parameterSet != other))
        }
      }
      test("rejects a private key of another parameter set") {
        check(parameterSets, parameterSets) { (parameterSet, other) =>
          val result = PrivateKey.MLKEM(parameterSet, KeyPair.MLKEM(other).privateKey.asJava.getEncoded)

          assertTrue(result.isLeft == (parameterSet != other))
        }
      }
      test("rejects an RSA public key") {
        assertTrue(PublicKey.MLKEM(MLKEM1024, KeyPair.RSA(keySize = 2048).publicKey.asJava.getEncoded).isLeft)
      }
      test("rejects an RSA private key") {
        assertTrue(PrivateKey.MLKEM(MLKEM1024, KeyPair.RSA(keySize = 2048).privateKey.asJava.getEncoded).isLeft)
      }
      test("rejects a key whose algorithm identifier names no ML-KEM parameter set") {
        // 2.16.840.1.101.3.4.4.3 (ML-KEM-1024) changed to the unassigned 2.16.840.1.101.3.4.4.9
        def unassignedOid(encoded: Array[Byte]) = {
          val oid = Array[Byte](0x06, 0x09, 0x60, 0x86.toByte, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03)
          encoded.updated(encoded.indexOfSlice(oid) + oid.length - 1, 0x09.toByte)
        }
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        assertTrue(
          PublicKey.MLKEM(MLKEM1024, unassignedOid(keyPair.publicKey.asJava.getEncoded)).isLeft,
          PrivateKey.MLKEM(MLKEM1024, unassignedOid(keyPair.privateKey.asJava.getEncoded)).isLeft
        )
      }
      test("rejects a public key whose coefficients are out of range") {
        val encoded = KeyPair.MLKEM(MLKEM1024).publicKey.asJava.getEncoded
        // FIPS 203 section 7.2: every 12-bit coefficient of the encapsulation key must be below q = 3329; 0xFFF is not
        val coefficients = (encoded.length - 1568) until (encoded.length - 32)
        val outOfRange   = coefficients.foldLeft(encoded)((bytes, i) => bytes.updated(i, 0xff.toByte))

        assertTrue(PublicKey.MLKEM(MLKEM1024, outOfRange).isLeft)
      }
      test("a damaged public key is rejected or encapsulates, never thrown") {
        val encoded = KeyPair.MLKEM(MLKEM1024).publicKey.asJava.getEncoded

        checkAll(damaged(encoded)) { bytes =>
          assertTrue(thrown(PublicKey.MLKEM(MLKEM1024, bytes).map(_.encapsulate())) == None)
        }
      }
      test("a damaged private key is rejected or decapsulates, never thrown") {
        val ours   = KeyPair.MLKEM(MLKEM1024)
        val theirs = KeyPairGenerator.getInstance("ML-KEM-1024", bouncyCastle).generateKeyPair()

        for {
          theirPublicKey <- ZIO.fromEither(PublicKey.MLKEM(MLKEM1024, theirs.getPublic.getEncoded))
          keys = Gen.fromIterable(
            Seq(
              ours.privateKey.asJava.getEncoded -> ours.encapsulate().encapsulation,
              theirs.getPrivate.getEncoded      -> theirPublicKey.encapsulate().encapsulation
            )
          )
          result <- checkAll(keys.flatMap((encoded, encapsulation) => damaged(encoded).map(_ -> encapsulation))) { (bytes, encapsulation) =>
            assertTrue(thrown(PrivateKey.MLKEM(MLKEM1024, bytes).map(_.decapsulate(encapsulation))) == None)
          }
        } yield result
      }
      test("rejects bytes that are not a key") {
        check(Gen.listOf(Gen.byte)) { bytes =>
          assertTrue(PublicKey.MLKEM(MLKEM1024, bytes.toArray).isLeft, PrivateKey.MLKEM(MLKEM1024, bytes.toArray).isLeft)
        }
      }
      test("deserializes an ML-KEM private key") {
        val keyPair                                   = KeyPair.MLKEM(MLKEM1024)
        val Encapsulated(sharedSecret, encapsulation) = keyPair.encapsulate()
        val result = keyPair.privateKey.asJava.getEncoded.deserialize[PrivateKey[MLKEM1024]].map(_.decapsulate(encapsulation))

        assertTrue(result == Right(sharedSecret))
      }
      test("bytes that are not an ML-KEM private key are reported as invalid key bytes") {
        assertTrue(
          "not a key"
            .getBytes("UTF-8")
            .deserialize[PrivateKey[MLKEM1024]]
            .is(_.left)
            .isInstanceOf[DeserializationException.InvalidKeyBytes]
        )
      }
    }

    suiteAll("encrypt and decrypt") {
      test("round-trips data for each parameter set") {
        check(parameterSets, Gen.string) { (parameterSet, data) =>
          withParameterSet(parameterSet)([K <: algorithm.MLKEM] =>
            (parameterSet: K) => {
              val keyPair = KeyPair.MLKEM(parameterSet)

              assertTrue(keyPair.decrypt(keyPair.encrypt(data)) == Right(data))
            }
          )
        }
      }
      test("round-trips an AES key") {
        val dek     = SecretKey.AES()
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.string) { data =>
          val encryptedData      = dek.encrypt(data)
          val encryptedSecretKey = keyPair.encrypt(dek)

          for {
            decryptedSecretKey <- ZIO.fromEither(keyPair.decrypt(encryptedSecretKey))
            decryptedData      <- ZIO.fromEither(decryptedSecretKey.decrypt(encryptedData))
          } yield assertTrue(data == decryptedData)
        }
      }
      test("decrypting with another key pair fails authentication") {
        val encrypted = KeyPair.MLKEM(MLKEM1024).encrypt("secret")

        assertTrue(KeyPair.MLKEM(MLKEM1024).decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
      }
      test("decrypting with a key of another parameter set fails without throwing") {
        check(Gen.string) { data =>
          val encrypted = KeyPair.MLKEM(MLKEM768).encrypt(data)

          assertTrue(KeyPair.MLKEM(MLKEM1024).decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException])
        }
      }
      test("a key of another parameter set fails authentication once the ciphertext is as long as its encapsulation") {
        // ML-KEM-768 ciphertext is 1116 bytes plus the plaintext; from 452 bytes of plaintext it reaches ML-KEM-1024 decapsulation
        val encrypted = KeyPair.MLKEM(MLKEM768).encrypt("x" * 1000)

        assertTrue(KeyPair.MLKEM(MLKEM1024).decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
      }
      test("decrypts with the same context") {
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.string, Gen.string) { (data, context) =>
          assertTrue(keyPair.decrypt(keyPair.encrypt(data, context = context), context = context) == Right(data))
        }
      }
      test("rejects a different context") {
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.string, distinctContexts) { case (data, (bound, other)) =>
          val encrypted = keyPair.encrypt(data, context = bound)

          assertTrue(keyPair.decrypt(encrypted, context = other).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("rejects a missing context") {
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.string, Gen.string1(Gen.unicodeChar)) { (data, context) =>
          val encrypted = keyPair.encrypt(data, context = context)

          assertTrue(keyPair.decrypt(encrypted).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("an altered encapsulation fails authentication") {
        val keyPair   = KeyPair.MLKEM(MLKEM1024)
        val encrypted = keyPair.encrypt("secret").blob.toByteArray

        check(Gen.int(0, 1567)) { index =>
          val altered = encrypted.updated(index, (encrypted(index) ^ 1).toByte)

          assertTrue(keyPair.decrypt(ciphertext(altered)).is(_.left).isInstanceOf[DecryptionException.AuthenticationFailed])
        }
      }
      test("ciphertext shorter than the encapsulation is reported as invalid ciphertext") {
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.int(0, 1567)) { length =>
          val result = keyPair.decrypt(ciphertext(new Array[Byte](length)))

          assertTrue(result.is(_.left).isInstanceOf[DecryptionException.InvalidCiphertext])
        }
      }
      test("the ciphertext is the encapsulation followed by AES-GCM output under the shared secret") {
        val keyPair = KeyPair.MLKEM(MLKEM1024)

        check(Gen.string) { data =>
          val (head, tail) = keyPair.encrypt(data).blob.toByteArray.splitAt(1568)

          for {
            encapsulation <- ZIO.fromEither(Encapsulation(MLKEM1024, head))
            sharedSecret = keyPair.privateKey.decapsulate(encapsulation)
          } yield assertTrue(sharedSecret.toAESKey.decrypt(Encrypted[algorithm.AESGCM, String](Blob(tail))) == Right(data))
        }
      }
    }
  }
}
