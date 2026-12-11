package crypto4s

import crypto4s.algorithm.MLKEM1024
import crypto4s.algorithm.MLKEM512
import crypto4s.algorithm.MLKEM768
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KEM
import org.bouncycastle.jce.provider.BouncyCastleProvider
import scala.compiletime.testing.typeChecks
import zio.Scope
import zio.ZIO
import zio.test.*

object MLKEMSpec extends ZIOSpecDefault {
  private val parameterSets = Gen.fromIterable(Seq(MLKEM512, MLKEM768, MLKEM1024))

  // The givens read the parameter set from its singleton type, which a generated value widened to MLKEM no longer carries
  private def eachParameterSet(body: [K <: algorithm.MLKEM] => K => ValueOf[K] ?=> TestResult) =
    check(parameterSets) {
      case MLKEM512  => body(MLKEM512)
      case MLKEM768  => body(MLKEM768)
      case MLKEM1024 => body(MLKEM1024)
    }

  private val publicKeyLength: Map[algorithm.MLKEM, Int] = Map(MLKEM512 -> 822, MLKEM768 -> 1206, MLKEM1024 -> 1590)

  private val encapsulationLength: Map[algorithm.MLKEM, Int] = Map(MLKEM512 -> 768, MLKEM768 -> 1088, MLKEM1024 -> 1568)

  private val jcaName: Map[algorithm.MLKEM, String] = Map(MLKEM512 -> "ML-KEM-512", MLKEM768 -> "ML-KEM-768", MLKEM1024 -> "ML-KEM-1024")

  private val bouncyCastle = new BouncyCastleProvider()

  private def bouncyCastlePublicKey(key: PublicKey[?]) =
    KeyFactory.getInstance("ML-KEM", bouncyCastle).generatePublic(new X509EncodedKeySpec(key.asJava.getEncoded))

  private def bouncyCastlePrivateKey(key: PrivateKey[?]) =
    KeyFactory.getInstance("ML-KEM", bouncyCastle).generatePrivate(new PKCS8EncodedKeySpec(key.asJava.getEncoded))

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
            val keyPair     = KeyPair.MLKEM(parameterSet)
            val theirs      = KEM.getInstance("ML-KEM", bouncyCastle).newEncapsulator(bouncyCastlePublicKey(keyPair.publicKey)).encapsulate()
            val recovered   = Encapsulation(parameterSet, theirs.encapsulation).map(keyPair.decapsulate(_).toByteArray)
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

        assertTrue(!sharedSecret.toString.contains(Blob(sharedSecret.toByteArray).toHexString))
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
  }
}
