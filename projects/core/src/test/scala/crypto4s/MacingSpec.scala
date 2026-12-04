package crypto4s

import crypto4s.algorithm.HmacSHA1
import crypto4s.algorithm.HmacSHA256
import crypto4s.algorithm.HmacSHA384
import crypto4s.algorithm.HmacSHA512
import java.nio.charset.StandardCharsets.UTF_8
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.KeyParameter
import zio.Scope
import zio.ZIO
import zio.test.Gen
import zio.test.Spec
import zio.test.TestEnvironment
import zio.test.ZIOSpecDefault
import zio.test.assertTrue
import zio.test.checkAll

object MacingSpec extends ZIOSpecDefault {
  private val genKey = Gen.vectorOfBounded(16, 64)(Gen.byte).map(_.toArray)

  private val genHmacSHA1Key   = genKey.mapZIO(key => ZIO.fromEither(MacKey.hmacSHA1(key)).orDie)
  private val genHmacSHA256Key = genKey.mapZIO(key => ZIO.fromEither(MacKey.hmacSHA256(key)).orDie)

  // keys up to 200 bytes cross the 128-byte block size, where HMAC hashes the key first
  private val genAnyKey        = Gen.chunkOfBounded(1, 200)(Gen.byte).map(_.toArray)
  private val genHmacSHA384Key = genAnyKey.mapZIO(key => ZIO.fromEither(MacKey.hmacSHA384(key)).orDie)
  private val genHmacSHA512Key = genAnyKey.mapZIO(key => ZIO.fromEither(MacKey.hmacSHA512(key)).orDie)
  private val genData          = Gen.chunkOfBounded(0, 300)(Gen.byte).map(_.toArray)

  // independent implementation to compare against, so the expected value never comes from crypto4s itself
  private def bouncyCastleHmac(digest: Digest, key: MacKey[?], data: Array[Byte]): Blob = {
    val hmac = new HMac(digest)
    hmac.init(new KeyParameter(key.asJava.getEncoded))
    hmac.update(data, 0, data.length)
    val out = new Array[Byte](hmac.getMacSize)
    hmac.doFinal(out, 0)
    Blob.wrap(out)
  }

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("Macing") {
    test("HmacSHA1: same key and data produce verifiable MAC") {
      checkAll(Gen.string, genHmacSHA1Key) { (string, key) =>
        val mac1 = string.maced[HmacSHA1](key)
        val mac2 = string.maced[HmacSHA1](key)

        assertTrue(
          mac1.mac.length == 20,
          mac1.verify(mac2),
          mac1 == mac2
        )
      }
    }
    test("HmacSHA1: different data produce different MACs") {
      checkAll(Gen.string, genHmacSHA1Key) { (string, key) =>
        val mac1 = string.maced[HmacSHA1](key)
        val mac2 = (string + "a").maced[HmacSHA1](key)

        assertTrue(
          !mac1.verify(mac2),
          mac1 != mac2
        )
      }
    }
    test("HmacSHA1: different keys produce different MACs") {
      val genTwoKeys = for {
        key1 <- genHmacSHA1Key
        key2 <- genHmacSHA1Key if !java.util.Arrays.equals(key1.asJava.getEncoded, key2.asJava.getEncoded)
      } yield (key1, key2)

      checkAll(Gen.string, genTwoKeys) { case (string, (key1, key2)) =>
        val mac1 = string.maced[HmacSHA1](key1)
        val mac2 = string.maced[HmacSHA1](key2)

        assertTrue(!mac1.verify(mac2))
      }
    }
    test("HmacSHA256: same key and data produce verifiable MAC") {
      checkAll(Gen.string, genHmacSHA256Key) { (string, key) =>
        val mac1 = string.maced[HmacSHA256](key)
        val mac2 = string.maced[HmacSHA256](key)

        assertTrue(
          mac1.mac.length == 32,
          mac1.verify(mac2),
          mac1 == mac2
        )
      }
    }
    test("HmacSHA256: different data produce different MACs") {
      checkAll(Gen.string, genHmacSHA256Key) { (string, key) =>
        val mac1 = string.maced[HmacSHA256](key)
        val mac2 = (string + "a").maced[HmacSHA256](key)

        assertTrue(
          !mac1.verify(mac2),
          mac1 != mac2
        )
      }
    }
    test("HmacSHA256: Blob conversion") {
      checkAll(Gen.string, genHmacSHA256Key) { (string, key) =>
        val maced  = string.maced[HmacSHA256](key)
        val asBlob = maced.blob
        val asHex  = maced.blob.toHexString

        assertTrue(
          asBlob == maced.mac,
          asHex.length == 64
        )
      }
    }
    test("MacKey.hmacSHA1() generates a usable key") {
      val key   = MacKey.hmacSHA1()
      val maced = "hello".maced[HmacSHA1](key)

      assertTrue(
        maced.mac.length == 20,
        maced.verify("hello".maced[HmacSHA1](key))
      )
    }
    test("MacKey.hmacSHA256() generates a usable key") {
      val key   = MacKey.hmacSHA256()
      val maced = "hello".maced[HmacSHA256](key)

      assertTrue(
        maced.mac.length == 32,
        maced.verify("hello".maced[HmacSHA256](key))
      )
    }
    test("MacKey.hmacSHA256(size) generates a key with specified size") {
      val key   = MacKey.hmacSHA256(512)
      val maced = "hello".maced[HmacSHA256](key)

      assertTrue(
        key.asJava.getEncoded.length == 64,
        maced.mac.length == 32,
        maced.verify("hello".maced[HmacSHA256](key))
      )
    }
    test("MacKey.hmacSHA256() generates unique keys") {
      val key1 = MacKey.hmacSHA256()
      val key2 = MacKey.hmacSHA256()
      val mac1 = "hello".maced[HmacSHA256](key1)
      val mac2 = "hello".maced[HmacSHA256](key2)

      assertTrue(!mac1.verify(mac2))
    }
    test("MacKey.hmacSHA256(key) returns Left for empty key") {
      assertTrue(MacKey.hmacSHA256(Array.empty[Byte]).isLeft)
    }
    test("MacKey.hmacSHA1(key) returns Left for empty key") {
      assertTrue(MacKey.hmacSHA1(Array.empty[Byte]).isLeft)
    }
    // RFC 4231 Section 4.3 (Test Case 2)
    test("HmacSHA384: RFC 4231 test vector") {
      for {
        key <- ZIO.fromEither(MacKey.hmacSHA384("Jefe".getBytes(UTF_8)))
      } yield assertTrue(
        "what do ya want for nothing?".maced[HmacSHA384](key).mac.toHexString ==
          "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
      )
    }
    // RFC 4231 Section 4.3 (Test Case 2)
    test("HmacSHA512: RFC 4231 test vector") {
      for {
        key <- ZIO.fromEither(MacKey.hmacSHA512("Jefe".getBytes(UTF_8)))
      } yield assertTrue(
        "what do ya want for nothing?".maced[HmacSHA512](key).mac.toHexString ==
          "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
      )
    }
    test("HmacSHA384: matches BouncyCastle for any key and data") {
      checkAll(genHmacSHA384Key, genData) { (key, data) =>
        assertTrue(data.maced[HmacSHA384](key).mac == bouncyCastleHmac(new SHA384Digest(), key, data))
      }
    }
    test("HmacSHA512: matches BouncyCastle for any key and data") {
      checkAll(genHmacSHA512Key, genData) { (key, data) =>
        assertTrue(data.maced[HmacSHA512](key).mac == bouncyCastleHmac(new SHA512Digest(), key, data))
      }
    }
    test("MacKey.hmacSHA384() generates a 384-bit key") {
      assertTrue(MacKey.hmacSHA384().asJava.getEncoded.length == 48)
    }
    test("MacKey.hmacSHA512() generates a 512-bit key") {
      assertTrue(MacKey.hmacSHA512().asJava.getEncoded.length == 64)
    }
    test("MacKey.hmacSHA384(key) returns Left for empty key") {
      assertTrue(MacKey.hmacSHA384(Array.empty[Byte]).isLeft)
    }
    test("MacKey.hmacSHA512(key) returns Left for empty key") {
      assertTrue(MacKey.hmacSHA512(Array.empty[Byte]).isLeft)
    }
    test("equalities") {
      val strings = for {
        str1 <- Gen.string
        str2 <- Gen.string if str1 != str2
      } yield (str1, str2)

      checkAll(strings, genHmacSHA256Key) { case ((str1, str2), key) =>
        val mac1 = str1.maced[HmacSHA256](key)
        val mac2 = str1.maced[HmacSHA256](key)
        val mac3 = str2.maced[HmacSHA256](key)

        assertTrue(
          mac1 == mac2,
          mac1 != mac3,
          mac1.## == mac2.##,
          mac1.## != mac3.##
        )
      }
    }
  }
}
